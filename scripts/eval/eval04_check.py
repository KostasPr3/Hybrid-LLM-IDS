#!/usr/bin/env python3
"""Phase 5D N9: the technical check of the eval-04 capture for a VM stop (amendment of 2026-11-27 (d)).

    python scripts/eval/eval04_check.py windows ~/captures/eval-04.jsonl ~/captures/eval-04.manifest.jsonl
    python scripts/eval/eval04_check.py vboxlog eval-04.manifest.jsonl VBox.log [VBox.log ...]

Runs after the capture and before any detector. The interval is that of the manifest's parts (first part start
to last part end, the Defender's clock).

- `windows` (on the Defender): the windows of the extractor JSONL must follow each other without a gap, and
  every window wholly inside the interval must hold a record of the benign pool .41-.51. The monitoring address
  .51 sends an HTTP check every 2 s for the whole run, so a window without the pool means the client stopped.
- `vboxlog` (on Windows): the lines of each VirtualBox log whose stop overlaps the interval. VirtualBox writes
  such a line when the VM runs again, so a line at time t with a lag of L covers [t - L, t]. A real stop is a technical failure:
  `Guest seems to be unresponsive`, or `TM: Not bothering to attempt catching up a N ns lag` with N > 2 s (the
  line of the 369 s stop of f2b). The lines `TM: Giving up catch-up attempt at a N ns lag` are listed, not
  counted: in f2d the client wrote eight of them while it ran without a stop (the deadlines held, the Defender
  saw its traffic in every window). A log that does not cover the whole interval is reported, so the rotated
  copy (`VBox.log.1`) can be given too.

Exit codes: 0 pass, 1 technical failure, 2 bad input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone

from ptyxiaki.eval.label import LabelError, load_parts
from ptyxiaki.eval.timeutil import parse_iso, to_iso

POOL = frozenset(f"192.168.56.{n}" for n in range(41, 52))
#: A lag above this, in a `Not bothering` line, is a stop (the user's 2 s, amendment of 2026-11-27 (d)).
STOP_LAG_NS = 2_000_000_000

_ELAPSED = re.compile(r"^(\d+):(\d{2}):(\d{2}\.\d+) ")
_OPENED = re.compile(r"Log opened (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)Z")
_NOT_BOTHERING = re.compile(r"TM: Not bothering to attempt catching up a ([\d ]+) ns lag")
_GIVING_UP = re.compile(r"TM: Giving up catch-up attempt at a ([\d ]+) ns lag")
_UNRESPONSIVE = re.compile(r"Guest seems to be unresponsive\. Last heartbeat received (\d+) seconds ago")


def interval(manifest: str) -> tuple[float, float]:
    parts = load_parts(manifest)
    if not parts:
        raise LabelError(f"{manifest}: no part lines")
    return parts[0].t_start, parts[-1].t_end


def check_windows(records: list[dict], start: float, end: float) -> list[str]:
    """The failures: gaps between windows, and full windows inside [start, end] without the pool."""
    windows: dict[float, tuple[float, set[str]]] = {}
    for record in records:
        ts, window_end = parse_iso(record.get("ts")), parse_iso(record.get("window_end"))
        if ts is None or window_end is None:
            raise LabelError(f"record with an unparsable window: {record.get('ts')!r}")
        windows.setdefault(ts, (window_end, set()))[1].add(str(record.get("src_ip")))
    if not windows:
        return ["no records"]
    failures = []
    starts = sorted(windows)
    for before, after in zip(starts, starts[1:]):
        if after != windows[before][0]:
            failures.append(f"gap: no window from {to_iso(windows[before][0])} to {to_iso(after)}")
    if starts[0] > start or windows[starts[-1]][0] < end:
        failures.append(f"the windows ({to_iso(starts[0])} .. {to_iso(windows[starts[-1]][0])}) do not cover "
                        f"the run ({to_iso(start)} .. {to_iso(end)})")
    for ts in starts:
        window_end, sources = windows[ts]
        if start <= ts and window_end <= end and not sources & POOL:
            failures.append(f"window {to_iso(ts)}: no record of the pool .41-.51")
    return failures


def _lag_ns(match: re.Match) -> int:
    return int(match.group(1).replace(" ", ""))


def scan_vbox_log(lines: list[str], start: float, end: float) -> tuple[list[str], list[str], tuple[float, float] | None]:
    """(failures, listed lines, covered wall-clock span) of one VBox.log inside [start, end]."""
    offset = None
    failures: list[str] = []
    listed: list[str] = []
    first = last = None
    for line in lines:
        elapsed_match = _ELAPSED.match(line)
        if not elapsed_match:
            continue
        hours, minutes, seconds = elapsed_match.groups()
        elapsed = int(hours) * 3600 + int(minutes) * 60 + float(seconds)
        if offset is None:
            opened = _OPENED.search(line)
            if not opened:
                continue
            offset = datetime.fromisoformat(opened.group(1)).replace(tzinfo=timezone.utc).timestamp() - elapsed
        wall = offset + elapsed
        first = wall if first is None else first
        last = wall
        # VirtualBox writes these lines when the VM runs again, so the stop is [wall - lag, wall].
        if (match := _UNRESPONSIVE.search(line)):
            lag_s, stop = float(match.group(1)), True
        elif (match := _NOT_BOTHERING.search(line)):
            lag_s = _lag_ns(match) / 1e9
            stop = lag_s * 1e9 > STOP_LAG_NS
        elif (match := _GIVING_UP.search(line)):
            lag_s, stop = _lag_ns(match) / 1e9, False
        else:
            continue
        if wall < start or wall - lag_s > end:
            continue
        text = f"{to_iso(wall)} (from {to_iso(wall - lag_s)}) {line.rstrip()}"
        (failures if stop else listed).append(text)
    span = (first, last) if first is not None else None
    return failures, listed, span


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval04_check", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    windows = sub.add_parser("windows", help="gaps and windows without the pool, from the extractor JSONL")
    windows.add_argument("jsonl")
    windows.add_argument("manifest")
    vbox = sub.add_parser("vboxlog", help="stops of the VMs, from their VirtualBox logs")
    vbox.add_argument("manifest")
    vbox.add_argument("logs", nargs="+")
    args = parser.parse_args(argv)
    try:
        start, end = interval(args.manifest)
        print(f"run interval {to_iso(start)} .. {to_iso(end)}")
        failures: list[str] = []
        if args.cmd == "windows":
            with open(args.jsonl, encoding="utf-8") as handle:
                records = [json.loads(line) for line in handle if line.strip()]
            print(f"{len(records)} records")
            failures = check_windows(records, start, end)
        else:
            for path in args.logs:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    found, listed, span = scan_vbox_log(handle.readlines(), start, end)
                if span is None:
                    print(f"{path}: no 'Log opened' line, not read")
                    failures.append(f"{path}: unreadable")
                    continue
                covers = span[0] <= start and span[1] >= end
                print(f"{path}: {to_iso(span[0])} .. {to_iso(span[1])}"
                      f"{'' if covers else '  (does not cover the whole interval)'}")
                for text in listed:
                    print(f"  listed, not a failure: {text}")
                failures += [f"{path}: {text}" for text in found]
    except (OSError, ValueError, LabelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for failure in failures:
        print(f"TECHNICAL FAILURE: {failure}")
    print("verdict:", "FAIL" if failures else "PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
