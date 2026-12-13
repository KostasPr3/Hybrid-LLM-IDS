"""Two optional outputs of the live detector for the dashboard (Phase 4B spec T5, D5, D15). Both off by default.

- `--records-log PATH`: every feature record as one JSON line (the packet rate
  and the features of the live page). Buffered and flushed about once a
  second, never per line: the capture thread must not wait on the disk.
- `--stats-file PATH`: the summary's counters, rewritten atomically (temp
  file + `os.replace`) every ~2 s by a thread of its own, with a heartbeat,
  the age of the last record, the LLM queue depth and whether the LLM is up.
  The health page (D15) reads only this file.

Both are written with the T9 protection (spec T11, approved 03/11/2026), through
the same `SafeDir` helper as the console folder: the detector runs as root and
the folder belongs to the dashboard user. The stats file is a temp file
`O_CREAT|O_EXCL|O_NOFOLLOW` with a random name, then `os.replace`, through the
folder's fd; the records log is opened `O_APPEND|O_NOFOLLOW` through the
folder's fd and must be a regular file of root with one link. Either one that
cannot be opened stops the detector before anything starts.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable

from ptyxiaki.mitigate.safedir import output_dir

logger = logging.getLogger(__name__)

STATS_PERIOD = 2.0
FLUSH_PERIOD = 1.0


class RecordsLog:
    def __init__(self, path: str, clock: Callable[[], float] = time.monotonic) -> None:
        folder, name = output_dir(path)
        try:
            fd = folder.open_append(name)
        finally:
            folder.close()
        self._handle = os.fdopen(fd, "a", encoding="utf-8", buffering=1 << 16, newline="\n")
        self._clock = clock
        self._flushed = clock()
        self.last_record_wall: float | None = None

    def write(self, record: dict) -> None:
        self._handle.write(json.dumps(record) + "\n")
        self.last_record_wall = time.time()
        now = self._clock()
        if now - self._flushed >= FLUSH_PERIOD:
            self._handle.flush()
            self._flushed = now

    def close(self) -> None:
        self._handle.close()


class StatsFile:
    """Rewrites `path` with `collect()` every `period` seconds, and once more at `stop()`."""

    def __init__(self, path: str, collect: Callable[[], dict], period: float = STATS_PERIOD) -> None:
        self.path = path
        self._dir, self._name = output_dir(path)  # opened now: a bad folder stops the detector before it starts
        self.collect = collect
        self.period = period
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="stats-file", daemon=True)
        self.started = time.time()

    def start(self) -> None:
        self.write()
        self._thread.start()

    def stop(self, final: dict | None = None) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
        self.write(final)
        self._dir.close()

    def _run(self) -> None:
        while not self._stop.wait(self.period):
            self.write()

    def write(self, extra: dict | None = None) -> None:
        try:
            body = {"v": 1, "heartbeat": time.time(), "started": self.started, **self.collect(), **(extra or {})}
            self._dir.write_atomic(self._name, json.dumps(body).encode("utf-8"))
        except Exception:  # noqa: BLE001 - a stats file must never stop detection
            logger.exception("stats file %s: write failed", self.path)


def counters(*groups: dict | None) -> dict:
    """Merge counter dicts that other threads may be updating; a dict that changes mid-copy is retried once."""
    merged: dict = {}
    for group in groups:
        if not group:
            continue
        for _ in range(2):
            try:
                merged.update(dict(group))
                break
            except RuntimeError:
                continue
    return merged
