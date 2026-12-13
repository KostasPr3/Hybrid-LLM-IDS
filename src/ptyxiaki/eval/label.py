"""Phase 2D labeller (spec R4): fill each record's `label` from source IP + time.

Input: an extractor JSONL (from a `--pcap` replay of an evaluation capture) and
a ground-truth manifest written by the orchestrator (one JSON line per attack
episode: `attack_type`, `src_ip`, `t_start`, `t_end`). Output: the same records
with `label` set.

The rule (spec D2, R4): a record covers the window `[ts, window_end)` for one
source IP. If that source IP is an episode's `src_ip` and the window overlaps
that episode's `[t_start, t_end]`, the record is labelled with that episode's
attack type; otherwise `BENIGN`. Because each record is one `(window, src_ip)`,
a label is never half-benign-half-attack - the realism is in the capture, the
labels stay clean (D3). Victim `.20` reply windows and every benign-client
`.40` window are never an episode source, so they fall through to `BENIGN`.

Boundary (ramp up/down) windows that overlap an episode only partly follow a
documented rule: the side with the majority of the window wins, and an exact
half counts as attack (conservative for recall). So a window labelled with an
attack type overlaps its episode by at least half its length.

Single-attacker assumption: the labeller refuses to run if any record would be
assigned two different attack types (two episodes of the same source overlapping
in time with different types, or - impossible with one attacker - two sources).
That guard documents the assumption rather than silently picking one.

Parts (Phase 4A, eval-03, table T7): a manifest may name time ranges of the
scenario with `{"part", "t_start", "t_end"}` lines. Then every record also
gets a `part`: the part that holds the middle of its window, or null outside
every part (before the benign start, after the end). The label never depends
on the part. Without part lines nothing is added, so eval-01/02 relabel to the
same bytes.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from dataclasses import dataclass

from ptyxiaki.detect.rules.base import record_window_seconds
from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.timeutil import parse_iso


class LabelError(Exception):
    """A record cannot be labelled unambiguously, or the manifest is malformed."""


@dataclass(frozen=True)
class Part:
    """A named time range of the capture, from the manifest."""

    name: str
    t_start: float  # epoch seconds
    t_end: float  # epoch seconds


@dataclass(frozen=True)
class Episode:
    """One attack episode from the manifest."""

    attack_type: str
    src_ip: str
    t_start: float  # epoch seconds
    t_end: float  # epoch seconds

    @classmethod
    def from_dict(cls, raw: dict) -> Episode:
        for key in ("attack_type", "src_ip", "t_start", "t_end"):
            if key not in raw:
                raise LabelError(f"manifest episode missing {key!r}: {raw!r}")
        start = parse_iso(raw["t_start"])
        end = parse_iso(raw["t_end"])
        if start is None or end is None:
            raise LabelError(f"manifest episode has an unparsable timestamp: {raw!r}")
        if end < start:
            raise LabelError(f"manifest episode ends before it starts: {raw!r}")
        return cls(attack_type=str(raw["attack_type"]), src_ip=str(raw["src_ip"]), t_start=start, t_end=end)


def load_manifest(path: str) -> list[Episode]:
    """Read the manifest JSONL into episodes, in file order.

    The orchestrator may write non-episode sentinel lines (e.g. `{"interrupted":
    true, ...}` when a run is stopped with Ctrl+C). Any line that is a JSON
    object without an `attack_type` is such a sentinel: it is skipped, with a
    warning to stderr, so a truncated capture is visible in the label histogram
    and the stored README rather than crashing the labeller. A `partial` episode
    (traffic that ran until the interruption) keeps its `attack_type` and is
    loaded like any other episode.
    """
    episodes: list[Episode] = []
    for number, raw in _manifest_lines(path):
        if _is_part(raw, path, number):
            continue  # a part line (load_parts)
        if isinstance(raw, dict) and "attack_type" not in raw:
            print(f"WARNING: {path} line {number}: skipping non-episode manifest line "
                  f"{raw!r} (run interrupted?)", file=sys.stderr)
            continue
        episodes.append(Episode.from_dict(raw))
    return episodes


def _manifest_lines(path: str):
    """(line number, parsed JSON) of every non-empty manifest line; a corrupt line is a LabelError."""
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield number, json.loads(line)
            except json.JSONDecodeError as exc:
                raise LabelError(f"{path} line {number}: not JSON: {exc}") from exc


def _is_part(raw, path: str, number: int) -> bool:
    """Is this manifest line a part line? One rule for both loaders (review of 2026-11-02, #6)."""
    if not isinstance(raw, dict) or "part" not in raw:
        return False
    if "attack_type" in raw:
        raise LabelError(f"{path} line {number}: a manifest line cannot be both a part and an episode: {raw!r}")
    return True


def load_parts(path: str) -> list[Part]:
    """The part lines of a manifest, in file order (empty for a manifest without parts)."""
    parts: list[Part] = []
    for number, raw in _manifest_lines(path):
        if not _is_part(raw, path, number):
            continue
        start, end = parse_iso(raw.get("t_start")), parse_iso(raw.get("t_end"))
        if start is None or end is None or start >= end:
            raise LabelError(f"manifest part with a bad time range: {raw!r}")
        parts.append(Part(str(raw["part"]), start, end))
    return parts


def part_for_record(record: dict, parts: list[Part]) -> str | None:
    """The part holding the middle of the record's window, or None."""
    ts, end = parse_iso(record.get("ts")), parse_iso(record.get("window_end"))
    if ts is None or end is None:
        raise LabelError(f"record has an unparsable window: ts={record.get('ts')!r} window_end={record.get('window_end')!r}")
    middle = (ts + end) / 2
    return next((part.name for part in parts if part.t_start <= middle < part.t_end), None)


def _overlap_seconds(a_start: float, a_end: float, b_start: float, b_end: float) -> float:
    """Length of the overlap of [a_start, a_end) and [b_start, b_end], >= 0."""
    return max(0.0, min(a_end, b_end) - max(a_start, b_start))


def label_for_record(record: dict, episodes: list[Episode]) -> str:
    """The label for one record: an attack type, or BENIGN.

    Majority-overlap rule: among the episodes whose source matches the record
    and whose window overlaps the record's window by at least half the window,
    the record takes that attack type. Two different attack types qualifying is
    the single-attacker guard tripping, raised as LabelError.
    """
    ts = parse_iso(record.get("ts"))
    end = parse_iso(record.get("window_end"))
    if ts is None or end is None:
        raise LabelError(f"record has an unparsable window: ts={record.get('ts')!r} window_end={record.get('window_end')!r}")

    window_len = record_window_seconds(record)
    if window_len <= 0:
        window_len = end - ts
    src_ip = record.get("src_ip")

    winners: set[str] = set()
    for episode in episodes:
        if episode.src_ip != src_ip:
            continue
        overlap = _overlap_seconds(ts, end, episode.t_start, episode.t_end)
        if overlap <= 0:
            continue
        # Majority of the window inside the episode (tie -> attack). A zero or
        # unknown window length (window_len <= 0) falls back to "any overlap".
        if window_len <= 0 or overlap >= 0.5 * window_len:
            winners.add(episode.attack_type)

    if len(winners) > 1:
        raise LabelError(
            f"record at {record.get('ts')} src {src_ip} overlaps episodes of different types "
            f"{sorted(winners)} - the labeller assumes one attacker and one attack at a time"
        )
    return winners.pop() if winners else BENIGN


def label_records(records: list[dict], episodes: list[Episode], parts: list[Part] | None = None) -> list[dict]:
    """Return copies of `records` with `label` set (and `part`, given parts). Does not mutate the input."""
    labelled = []
    for record in records:
        out = dict(record)
        out["label"] = label_for_record(record, episodes)
        if parts:
            out["part"] = part_for_record(record, parts)
        labelled.append(out)
    return labelled


def label_histogram(records: list[dict]) -> Counter:
    """Count labels across records, so a thin class is caught before measurement."""
    return Counter(record.get("label") for record in records)
