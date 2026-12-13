"""Phase 4A T7: the scores per part of eval-03 (Σ/Μ/Κ), spec "Μετρικές και πίνακες".

Written before the pre-registration tag `prereg-eval-03` (H11), so the split
by part is fixed before eval-03 is captured.

For each detector row of the eval-03 summary (rules, rules-low (H8), the
LLM-only runs, each hybrid as H1b and as the H1 ablation, Suricata default and
tuned) and each part of the capture, after the shared evaluation filter:

- recall: the part's attack windows predicted as any attack (binary, as T1);
- FPR: the part's BENIGN windows predicted as an attack, all sources, and the
  client's alone (part K is about the client);
- episodes: per episode of the part, `ttd_s` as in T4 (the first window
  predicted as the episode's class), and how many episodes were detected.

The input is what T1-T4 already use: `DetectorResult.filtered` and
`DetectorResult.episodes` of a capture whose manifest has part lines. Nothing
is scored or tuned per part; the same predictions are only split.

- A window's part is its `part` field, from the labeller (`eval.label`: the
  part holding the middle of the window). Windows with no part (before the
  benign start, after the end) are counted in a note, not in a part row; they
  stay in T1.
- An episode's part is the part holding the middle of `[t_start, t_end]`. In
  `scenarios/eval-03.json` every episode lies inside one part.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from ptyxiaki.eval.compare import (
    Binary,
    Capture,
    CompareError,
    DetectorResult,
    Scores,
    binary,
    num,
    rate,
    source_fpr,
)
from ptyxiaki.eval.episodes import EpisodeResult
from ptyxiaki.eval.label import Part
from ptyxiaki.eval.timeutil import parse_iso


@dataclass(frozen=True)
class PartScores:
    """One detector on one part of one capture."""

    part: str
    windows: int
    binary: Binary
    client: tuple[int, int]  # (BENIGN windows of the client that fired, BENIGN windows of the client)
    episodes: list[EpisodeResult]

    @property
    def detected(self) -> int:
        return sum(1 for r in self.episodes if not r.missed)


def record_parts(capture: Capture) -> list[str | None]:
    """The part of every record of the capture, in record order; refuses a capture without parts."""
    if not capture.parts:
        raise CompareError(f"{capture.name}: the manifest has no part lines (T7 is for eval-03)")
    parts = [record.get("part") for record in capture.records]
    if all(part is None for part in parts):
        raise CompareError(f"{capture.name}: no record has a `part`; label it with the manifest that has the parts")
    unknown = {part for part in parts if part is not None} - {part.name for part in capture.parts}
    if unknown:
        raise CompareError(f"{capture.name}: records name parts the manifest does not have: {sorted(unknown)}")
    return parts


def episode_part(result: EpisodeResult, parts: Sequence[Part]) -> str | None:
    """The part holding the middle of the episode, or None."""
    middle = (parse_iso(result.t_start) + parse_iso(result.t_end)) / 2
    return next((part.name for part in parts if part.t_start <= middle < part.t_end), None)


def _subset(scores: Scores, indices: Sequence[int]) -> Scores:
    return Scores([scores.y_true[i] for i in indices], [scores.y_pred[i] for i in indices],
                  [scores.sources[i] for i in indices])


def part_scores(detector: DetectorResult, capture: Capture, client: str) -> list[PartScores]:
    """One `PartScores` per part of the capture, in manifest order (after the filter)."""
    parts = record_parts(capture)
    scores = detector.filtered[capture.name]
    if len(scores.y_pred) != len(parts):
        raise CompareError(f"{detector.name} {capture.name}: {len(scores.y_pred)} predictions for "
                           f"{len(parts)} records")
    rows = []
    for part in capture.parts:
        indices = [i for i, name in enumerate(parts) if name == part.name]
        sub = _subset(scores, indices)
        episodes = [r for r in detector.episodes[capture.name] if episode_part(r, capture.parts) == part.name]
        rows.append(PartScores(part.name, len(indices), binary(sub), source_fpr(sub, client), episodes))
    return rows


def _median_ttd(episodes: Sequence[EpisodeResult]) -> str:
    ttds = [r.ttd_s for r in episodes if r.ttd_s is not None]
    return num(statistics.median(ttds) if ttds else None, 1)


def t7_lines(captures: Sequence[Capture], detectors: Sequence[DetectorResult], client: str) -> list[str]:
    """T7 as Markdown: one row per capture, part and detector, then the episodes of each part."""
    shown = [d for d in detectors if d.run]
    lines = ["| capture | part | detector | windows | recall [95% CI] | FPR [95% CI] | FP | "
             f"FPR client {client} | episodes detected | median ttd_s |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    tables = {}
    for capture in captures:
        tables[capture.name] = {d.name: part_scores(d, capture, client) for d in shown}
        for index, part in enumerate(capture.parts):
            for d in shown:
                row = tables[capture.name][d.name][index]
                b = row.binary
                episodes = f"{row.detected}/{len(row.episodes)}" if row.episodes else "–"
                lines.append(f"| {capture.name} | {part.name} | {d.name} | {row.windows} | "
                             f"{rate(b.tp, b.tp + b.fn)} | {rate(b.fp, b.fp + b.tn)} | {b.fp} | "
                             f"{rate(*row.client)} | {episodes} | {_median_ttd(row.episodes)} |")
        outside = sum(1 for part in record_parts(capture) if part is None)
        lines += ["", f"{capture.name}: {outside} windows outside every part (before the benign start or after "
                  "the end); they are in T1, not in a part row."]
    lines += ["", "`ttd_s` per episode (as in T4; `missed`: no window predicted as the episode's class):", "",
              "| capture | part | episode | " + " | ".join(d.name for d in shown) + " |",
              "|---|---|---|" + "---|" * len(shown)]
    for capture in captures:
        for index, part in enumerate(capture.parts):
            reference = tables[capture.name][shown[0].name][index].episodes if shown else []
            for k, episode in enumerate(reference):
                cells = []
                for d in shown:
                    r = tables[capture.name][d.name][index].episodes[k]
                    cells.append("missed" if r.missed else num(r.ttd_s, 1))
                name = f"{episode.attack_type} {episode.t_start}–{episode.t_end[11:]}"
                lines.append(f"| {capture.name} | {part.name} | {name} | " + " | ".join(cells) + " |")
    return lines
