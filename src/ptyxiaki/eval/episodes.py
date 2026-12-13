"""Episode metrics: time to first detection, per attack episode (3A spec D11).

One shared function for every detector (rules now, the LLM in Phase 3B), on
the same inputs: the manifest's episodes, the labelled records, and the
detector's *filtered* per-record predictions (as `predictions_from_alerts`
returns them).

For each episode (attack type A, source S):

- `windows`: records with `src_ip == S` and `label == A` (the labels already
  come from the manifest) whose window overlaps `[t_start, t_end]` - the
  overlap test only matters when one source has two episodes of the same
  type, which the labeller allows; without it their windows would mix;
- `first_detect`: the smallest `window_end` among those windows whose
  prediction is A - a decision can only exist once its window has closed;
- `ttd_s = first_detect - t_start`, in traffic time (seconds); no such window
  means `missed` and `ttd_s` None;
- `windows_before_first`: labelled windows of the episode that closed before
  the first detection (None when missed);
- `recall`: detected windows / windows;
- `tail_fp`: windows of S labelled BENIGN with `ts` in `(t_end, t_end + 60 s]`
  that were predicted as any attack (the 60 s "memory tail" found in 2D).

Offline TTD is traffic time only. In live runs the end-to-end time adds queue
wait and inference; that is reported separately and never mixed into `ttd_s`.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from ptyxiaki.eval import ATTACK_TYPES, BENIGN
from ptyxiaki.eval.label import Episode
from ptyxiaki.eval.timeutil import parse_iso, to_iso

#: How far after an episode's end a benign window still counts as its tail.
TAIL_SECONDS = 60.0


@dataclass(frozen=True)
class EpisodeResult:
    attack_type: str
    src_ip: str
    t_start: str
    t_end: str
    windows: int
    detected: int
    recall: float | None
    first_detect: str | None
    ttd_s: float | None
    windows_before_first: int | None
    tail_fp: int

    @property
    def missed(self) -> bool:
        return self.first_detect is None


@dataclass(frozen=True)
class AttackSummary:
    attack_type: str
    episodes: int
    median_ttd_s: float | None
    missed: int
    tail_fp: int


def episode_metrics(
    episodes: Sequence[Episode],
    records: Sequence[dict],
    y_pred: Sequence[str],
    tail_seconds: float = TAIL_SECONDS,
) -> list[EpisodeResult]:
    """One result per episode, in manifest order. `y_pred` is aligned with `records`."""
    if len(records) != len(y_pred):
        raise ValueError(f"{len(records)} records but {len(y_pred)} predictions")
    results: list[EpisodeResult] = []
    for episode in episodes:
        windows: list[tuple[float, bool]] = []  # (window_end, detected)
        tail_fp = 0
        for record, predicted in zip(records, y_pred):
            if record.get("src_ip") != episode.src_ip:
                continue
            label = record.get("label") or BENIGN
            if label == episode.attack_type:
                start = parse_iso(record.get("ts"))
                end = parse_iso(record.get("window_end"))
                if start is None or end is None or not (start < episode.t_end and end > episode.t_start):
                    continue
                windows.append((end, predicted == episode.attack_type))
            elif label == BENIGN and predicted != BENIGN:
                start = parse_iso(record.get("ts"))
                if start is not None and episode.t_end < start <= episode.t_end + tail_seconds:
                    tail_fp += 1
        windows.sort()
        detected_ends = [end for end, detected in windows if detected]
        first = detected_ends[0] if detected_ends else None
        results.append(EpisodeResult(
            attack_type=episode.attack_type,
            src_ip=episode.src_ip,
            t_start=to_iso(episode.t_start),
            t_end=to_iso(episode.t_end),
            windows=len(windows),
            detected=len(detected_ends),
            recall=(len(detected_ends) / len(windows)) if windows else None,
            first_detect=None if first is None else to_iso(first),
            ttd_s=None if first is None else first - episode.t_start,
            windows_before_first=None if first is None else sum(1 for end, _ in windows if end < first),
            tail_fp=tail_fp,
        ))
    return results


def summarize(results: Sequence[EpisodeResult]) -> list[AttackSummary]:
    """Per attack type, in class order: episodes, median ttd_s, misses, summed tail_fp."""
    summaries: list[AttackSummary] = []
    order = list(ATTACK_TYPES) + sorted({r.attack_type for r in results} - set(ATTACK_TYPES))
    for attack_type in order:
        group = [r for r in results if r.attack_type == attack_type]
        if not group:
            continue
        ttds = [r.ttd_s for r in group if r.ttd_s is not None]
        summaries.append(AttackSummary(
            attack_type=attack_type,
            episodes=len(group),
            median_ttd_s=statistics.median(ttds) if ttds else None,
            missed=sum(1 for r in group if r.missed),
            tail_fp=sum(r.tail_fp for r in group),
        ))
    return summaries


def _num(value: float | None, digits: int = 1) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def episodes_markdown(results: Sequence[EpisodeResult]) -> list[str]:
    """The report's "Episodes" section as Markdown lines."""
    lines = [
        "## Episodes (time to first detection, D11)",
        "",
        ("Traffic time; `ttd_s` = first detected `window_end` - `t_start`. "
         f"Tail FP = benign windows of the source predicted as an attack within {TAIL_SECONDS:.0f} s after `t_end`."),
        "",
        "| attack_type | src_ip | t_start | t_end | windows | detected | recall | first_detect | ttd_s | windows before | tail FP |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r.attack_type} | {r.src_ip} | {r.t_start} | {r.t_end} | {r.windows} | {r.detected} | "
            f"{_num(r.recall, 3)} | {r.first_detect or 'missed'} | {_num(r.ttd_s)} | "
            f"{'n/a' if r.windows_before_first is None else r.windows_before_first} | {r.tail_fp} |"
        )
    lines += [
        "",
        "| attack_type | episodes | median ttd_s | missed | tail FP |",
        "|---|---|---|---|---|",
    ]
    for s in summarize(results):
        lines.append(f"| {s.attack_type} | {s.episodes} | {_num(s.median_ttd_s)} | {s.missed} | {s.tail_fp} |")
    lines.append("")
    return lines
