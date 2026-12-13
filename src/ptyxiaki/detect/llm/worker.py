"""Live LLM decisions on a background thread, behind a bounded queue (spec D7).

The capture thread must never wait on the model: a 2 s window that takes
4.6 s to classify would back the sniffer up and lose packets. So `submit`
only enqueues, and one worker thread calls the detector. When the queue is
full the *new* record is dropped and `llm_queue_dropped` is counted - the
oldest queued windows are already being worked through, and dropping is
visible in the summary instead of silently growing latency.

Per decision the worker measures the queue wait (enqueue -> start) and the
inference time, and hands both to `on_decision`. Records from whitelisted
sources (D10) are not queued at all. A transient backend failure (Ollama
unreachable, 5xx) fails open as BENIGN here, since live has no resume, and is
counted as `llm_transient_errors`. A refused backend (HTTP 401/403/404, a bad
key) is counted as `llm_backend_refused`; the worker then abandons the queue
and sets `refused`, so the live runner stops instead of failing every window
open in silence. Any other exception in the detector fails the
record open too and is counted as `llm_worker_errors`; the thread never dies on
one record, so `close()` cannot hang on a queue nobody empties.

A dropped record is handed to `on_drop` on the worker thread, in order: after
the records submitted before it and before the ones submitted after it. The
live runner marks it as an alerted window for the IP-to-MAC table, so a window
the model never saw cannot let a binding be learned across it (as a5587de did
for the rules in Phase 2B.1).

With `coalesce` (the hybrid, Phase 4A spec H6) the queue holds at most one
record per `src_ip`: a record for a source that already has one waiting
replaces it in its place in the queue, the newest wins, and
`llm_coalesced` counts it. So an attack that stays in a zone for many
windows cannot fill the queue. The replaced record is handed to
`on_coalesce` on the submitting thread, at once; it is never decided. A
record already being decided is not replaced. The queue wait of a decision
is that of the record decided, from its own submission. Decisions then
leave the worker in queue order, not submission order, so a caller must not
rely on the decision callbacks for submission order (the hybrid feeds the
IP-to-MAC table on the capture thread instead).

A queued record that is abandoned (after a refused backend, or by
`close(drain=False)`) is counted as `llm_abandoned` and, if given, handed to
`on_abandon` on the worker thread. The hybrid only logs it there: an
abandoned record never takes the rules' decision (amendment of 2026-11-02,
`hybrid.live`). The LLM-only runner gives no `on_abandon` and is unchanged.
"""

from __future__ import annotations

import logging
import math
import queue
import threading
import time
from collections import deque
from collections.abc import Callable

from ptyxiaki.detect.llm.backends import BackendRefused, BackendStop
from ptyxiaki.detect.llm.detector import Decision, LlmDetector

logger = logging.getLogger(__name__)

DEFAULT_QUEUE_SIZE = 64

_STOP = object()

#: Called on the worker thread with (record, decision, queue_wait_ms).
OnDecision = Callable[[dict, Decision, float], None]

#: Called on the worker thread with a record that was dropped on a full queue.
OnDrop = Callable[[dict], None]

#: How long close() waits for room in a full queue before it checks the thread again.
_CLOSE_POLL_SECONDS = 0.2


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile (q in 0..100), or None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


class LlmWorker:
    def __init__(self, detector: LlmDetector, on_decision: OnDecision, queue_size: int = DEFAULT_QUEUE_SIZE,
                 clock: Callable[[], float] = time.monotonic, on_drop: OnDrop | None = None,
                 coalesce: bool = False, on_coalesce: OnDrop | None = None,
                 on_abandon: OnDrop | None = None) -> None:
        if queue_size < 1:
            raise ValueError("the LLM queue size must be at least 1")
        self.detector = detector
        self.on_decision = on_decision
        self.on_drop = on_drop
        self.on_coalesce = on_coalesce
        self.on_abandon = on_abandon
        self._coalesce = coalesce
        self._clock = clock
        # Submission order: a queued item and a dropped record each get the next number.
        self._seq = 0
        self._dropped: deque[tuple[int, dict]] = deque()
        # With `coalesce`: src_ip -> its queued item [seq, record, enqueued], until the worker takes it.
        self._waiting: dict[str | None, list] = {}
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._lock = threading.Lock()
        self.queue_wait_ms: list[float] = []
        self.inference_ms: list[float] = []
        self.stats = {
            "llm_decisions": 0,
            "llm_attack_decisions": 0,
            "llm_parse_failures": 0,
            "llm_transient_errors": 0,
            "llm_skipped_filtered": 0,
            "llm_queue_dropped": 0,
            "llm_abandoned": 0,
            "llm_callback_errors": 0,
            "llm_worker_errors": 0,
            "llm_backend_refused": 0,
        }
        if coalesce:
            self.stats["llm_coalesced"] = 0
        self._discard = threading.Event()
        self.refused = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="llm", daemon=True)
        self._thread.start()

    def submit(self, record: dict) -> bool:
        """Queue one record without blocking. Returns False if it was dropped or skipped."""
        if self.detector.is_skipped(record):
            with self._lock:
                self.stats["llm_skipped_filtered"] += 1
            return False
        # Only the capture thread submits, so the sequence number needs no lock of its own.
        self._seq += 1
        item = [self._seq, record, self._clock()]
        key = record.get("src_ip")
        if self._coalesce:
            with self._lock:
                waiting = self._waiting.get(key)
                if waiting is not None:
                    # Newest wins, in the place of the one it replaces (spec H6).
                    replaced, waiting[1], waiting[2] = waiting[1], record, item[2]
                    self.stats["llm_coalesced"] += 1
                else:
                    # Registered before the put: the worker must find it there when it takes the item.
                    self._waiting[key] = item
            if waiting is not None:
                if self.on_coalesce is not None:
                    self.on_coalesce(replaced)
                return True
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            with self._lock:
                if self._waiting.get(key) is item:
                    del self._waiting[key]
                self.stats["llm_queue_dropped"] += 1
                self._dropped.append((item[0], record))
            return False
        return True

    def _flush_dropped(self, before: float) -> None:
        """Hand `on_drop` every dropped record submitted before sequence number `before`."""
        while True:
            with self._lock:
                if not self._dropped or self._dropped[0][0] >= before:
                    return
                _, record = self._dropped.popleft()
            if self.on_drop is None:
                continue
            try:
                self.on_drop(record)
            except Exception:  # like the decision callback: one bad record must not kill the worker
                logger.exception("LLM drop callback failed")
                with self._lock:
                    self.stats["llm_callback_errors"] += 1

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                self._flush_dropped(math.inf)
                return
            with self._lock:
                # From here a newer record for this source queues anew instead of replacing this one.
                if self._waiting.get(item[1].get("src_ip")) is item:
                    del self._waiting[item[1].get("src_ip")]
                seq, record, enqueued = item
            self._flush_dropped(seq)
            if self._discard.is_set():
                with self._lock:
                    self.stats["llm_abandoned"] += 1
                if self.on_abandon is not None:
                    try:
                        self.on_abandon(record)
                    except Exception:  # like the other callbacks: one bad record must not kill the worker
                        logger.exception("LLM abandon callback failed")
                        with self._lock:
                            self.stats["llm_callback_errors"] += 1
                continue
            started = self._clock()
            wait_ms = (started - enqueued) * 1000
            worker_error = refused = False
            try:
                decision = self.detector.decide(record)
            except BackendRefused as exc:
                # Every further call would be refused too: stop asking, abandon the queue.
                logger.error("LLM backend refused the call, stopping LLM detection: %s", exc)
                decision = self.detector.fail_open("backend_refused")
                refused = True
                self._discard.set()
                self.refused.set()
            except BackendStop as exc:
                # Live has no resume; fail open for this record and keep going.
                logger.warning("LLM backend refused the call: %s", exc)
                decision = self.detector.fail_open("backend_stop")
            except Exception as exc:  # noqa: BLE001 - one bad record must not end live detection
                logger.exception("LLM decision failed; failing the record open")
                decision = self.detector.fail_open(f"worker_exception: {type(exc).__name__}")
                worker_error = True
            inference_ms = (self._clock() - started) * 1000
            with self._lock:
                self.stats["llm_decisions"] += 1
                if refused:
                    self.stats["llm_backend_refused"] += 1
                elif worker_error:
                    self.stats["llm_worker_errors"] += 1
                elif decision.transient_error:
                    # Live has no resume: the record failed open as BENIGN, counted apart.
                    self.stats["llm_transient_errors"] += 1
                elif not decision.parse_ok:
                    self.stats["llm_parse_failures"] += 1
                elif decision.label_pred != "BENIGN":
                    self.stats["llm_attack_decisions"] += 1
                self.queue_wait_ms.append(wait_ms)
                self.inference_ms.append(inference_ms)
            try:
                self.on_decision(record, decision, wait_ms)
            except Exception:  # one bad callback must not kill the worker
                logger.exception("LLM decision callback failed")
                with self._lock:
                    self.stats["llm_callback_errors"] += 1

    def close(self, drain: bool = True) -> None:
        """Stop the worker. With `drain`, finish the queued records first; else count them abandoned."""
        if not drain:
            self._discard.set()
        # Never block on a full queue whose worker is gone: re-check the thread while waiting for room.
        while self._thread.is_alive():
            try:
                self._queue.put(_STOP, timeout=_CLOSE_POLL_SECONDS)
                break
            except queue.Full:
                continue
        self._thread.join()

    def summary(self) -> dict:
        with self._lock:
            return {
                **self.stats,
                "llm_queue_wait_p50_ms": percentile(self.queue_wait_ms, 50),
                "llm_queue_wait_p95_ms": percentile(self.queue_wait_ms, 95),
                "llm_inference_p50_ms": percentile(self.inference_ms, 50),
                "llm_inference_p95_ms": percentile(self.inference_ms, 95),
            }
