"""The H13 amendment of 2026-10-28: on eval-03 the Gemini LLM-only run reuses the hybrid run's answers.

For a CONFIRM or ESCALATE window the LLM's input is byte for byte the same in
the hybrid and in the LLM-only run (H4). So the LLM-only Gemini run on eval-03
starts as a resume on the hybrid run's answers for those windows and calls
Gemini only for the rest (`python -m ptyxiaki.detect.llm offline ...
--reuse-hybrid RUN`). It is the H7 synthesis the other way round. The 4b
LLM-only run reuses nothing.

- `hybrid_llm_rows`: the decided LLM rows of a hybrid run (CONFIRM / ESCALATE,
  not transient), each the LLM-only row `prediction_row` wrote, marked
  `reused_from: "hybrid"`.
- `reuse_problems`: why they may not be reused in an LLM-only run; empty if
  they may. The input SHA-256, prompt hash, backend, model, thinking and every
  answer-shaping option (`RESUME_OPTIONS`) must be the same, in the header and
  in every row. Otherwise the run exits 2.
- `estimate`: the cost of what is left before the LLM-only run (H13 point 3).
  Only the records that still need a call count: not the reused ones, not the
  whitelisted ones (never sent). The USD per call is the mean over the hybrid
  run's own calls (usageMetadata) at today's price. Those are the doubtful
  windows, which think more, so the estimate errs high.
- `sample_keys` / `sample_agreement`: the Gemini determinism check on a sample
  (50 CONFIRM / ESCALATE windows, seed 20261030), sent again independently to
  a separate file; the label agreement is reported, nothing is corrected.
"""

from __future__ import annotations

import random
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from ptyxiaki.detect.llm.offline import (
    RESUME_OPTIONS,
    PredictionsFile,
    latest_rows,
    read_predictions,
    record_key,
)
from ptyxiaki.eval import BENIGN

REUSED_FROM = "hybrid"

#: Header fields that must match between the hybrid run and the LLM-only run that reuses it.
MATCH_FIELDS = ("input_sha256", "prompt_hash", "backend", "model", "thinking")

#: The determinism sample of the H13 amendment.
SAMPLE_N = 50
SAMPLE_SEED = 20261030


class ReuseError(ValueError):
    """The hybrid run cannot be reused (not a hybrid run, or another configuration)."""


def read_hybrid_run(path: str | Path) -> tuple[dict, list[dict]]:
    """(header, latest row per key) of a hybrid run file; ReuseError if it is not one."""
    header, _, rows = read_predictions(path)
    if header.get("detector") != "hybrid" or header.get("mode") != "run":
        raise ReuseError(f"{Path(path).name} is not a hybrid run file (header detector / mode)")
    return header, latest_rows(rows)


def hybrid_llm_rows(rows: Iterable[dict]) -> list[dict]:
    """The decided LLM rows of a hybrid run, as LLM-only rows marked `reused_from`."""
    return [{**row["llm"], "reused_from": REUSED_FROM} for row in rows
            if row.get("decided_by") == "llm" and not row.get("transient_error") and row.get("llm")]


def reuse_problems(hybrid_header: dict, llm_rows: Sequence[dict], llm_header: dict) -> list[str]:
    """Why the hybrid's LLM rows may not be reused by the LLM-only run with `llm_header` (empty: they may)."""
    problems = [f"{name}: {hybrid_header.get(name)!r} in the hybrid run, {llm_header.get(name)!r} now"
                for name in MATCH_FIELDS if hybrid_header.get(name) != llm_header.get(name)]
    theirs, mine = hybrid_header.get("options") or {}, llm_header.get("options") or {}
    problems += [f"option {name}: {theirs.get(name)!r} in the hybrid run, {mine.get(name)!r} now"
                 for name in RESUME_OPTIONS if theirs.get(name) != mine.get(name)]
    for name in ("prompt_hash", "model", "backend"):
        differ = sum(1 for row in llm_rows if row.get(name) != llm_header.get(name))
        if differ:
            problems.append(f"{differ} hybrid LLM rows have another {name}")
    for name in RESUME_OPTIONS:
        differ = sum(1 for row in llm_rows if (row.get("options") or {}).get(name) != mine.get(name))
        if differ:
            problems.append(f"{differ} hybrid LLM rows have another option {name}")
    return problems


def reuse_pending(out: PredictionsFile, llm_rows: Iterable[dict], records: Sequence[dict]) -> list[dict]:
    """The reusable rows of keys of `records` that `out` has not decided yet, in their order."""
    keys = {record_key(record) for record in records}
    return [row for row in llm_rows if record_key(row) in keys and record_key(row) not in out.done]


def reuse_into(out: PredictionsFile, llm_rows: Iterable[dict], records: Sequence[dict]) -> int:
    """Write the reusable rows of keys of `records` that `out` has not decided yet; return how many."""
    written = 0
    for row in reuse_pending(out, llm_rows, records):
        out.write(row)
        written += 1
    return written


# --- H13 point 3: the cost of what is left -------------------------------------------------------

@dataclass
class Estimate:
    records: int
    skipped: int  # whitelisted: never sent
    reused: int  # answered by the hybrid run
    remaining: int  # still to call
    calls_measured: int  # hybrid calls the per-call cost is the mean of
    usd_per_call: float | None  # None: not a Gemini run, or no usage
    sample_n: int

    @property
    def llm_only_usd(self) -> float | None:
        return None if self.usd_per_call is None else self.remaining * self.usd_per_call

    @property
    def sample_usd(self) -> float | None:
        return None if self.usd_per_call is None else self.sample_n * self.usd_per_call

    @property
    def total_usd(self) -> float | None:
        return None if self.usd_per_call is None else self.llm_only_usd + self.sample_usd


def estimate(records: Sequence[dict], hybrid_header: dict, hybrid_rows: Sequence[dict], skip_sources: Iterable[str],
             sample_n: int = SAMPLE_N, done: Iterable[tuple] = (), day: date | None = None) -> Estimate:
    """The cost of the LLM-only run that is left (and of the sample), from the hybrid run's usage.

    `done` are keys the LLM-only file has already decided (a resumed run);
    they cost nothing more.
    """
    from ptyxiaki.eval.compare import gemini_prices, gemini_row_cost

    skip = frozenset(skip_sources)
    reused = {record_key(row) for row in hybrid_llm_rows(hybrid_rows)} | set(done)
    skipped = sum(1 for record in records if record.get("src_ip") in skip)
    reused_here = sum(1 for record in records
                      if record.get("src_ip") not in skip and record_key(record) in reused)
    # Real calls only (#7): a transient row has no usage and would pull the mean down.
    calls = [row["llm"] for row in hybrid_rows
             if row.get("decided_by") == "llm" and not row.get("transient_error") and row.get("llm")]
    per_call = None
    if hybrid_header.get("backend") == "gemini" and calls:
        prices = gemini_prices(day or datetime.now(timezone.utc).date())
        per_call = sum(gemini_row_cost(row.get("usage") or {}, prices) for row in calls) / len(calls)
    return Estimate(len(records), skipped, reused_here, len(records) - skipped - reused_here, len(calls), per_call,
                    sample_n)


def estimate_lines(result: Estimate, balance: float | None) -> list[str]:
    def usd(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.2f} $"

    lines = [f"records: {result.records}",
             f"skipped (whitelist, never sent): {result.skipped}",
             f"reused from the hybrid run (or already decided): {result.reused}",
             f"remaining LLM-only calls: {result.remaining}",
             "usd per call (mean of the hybrid run's {} calls, today's price): {}".format(
                 result.calls_measured, "n/a" if result.usd_per_call is None else f"{result.usd_per_call:.5f} $"),
             f"LLM-only estimate: {usd(result.llm_only_usd)}",
             f"determinism sample ({result.sample_n} calls): {usd(result.sample_usd)}",
             f"total: {usd(result.total_usd)}"]
    if balance is not None and result.total_usd is not None:
        verdict = "within" if result.total_usd <= balance else "OVER"
        lines.append(f"balance {balance:.2f} $: {verdict} (H13 point 3: over the balance, stop and ask)")
    return lines


# --- the determinism sample ----------------------------------------------------------------------

def sample_keys(records: Sequence[dict], hybrid_rows: Sequence[dict], n: int = SAMPLE_N,
                seed: int = SAMPLE_SEED) -> list[tuple]:
    """`n` keys of decided CONFIRM / ESCALATE rows, drawn with `seed`, in record order."""
    decided = {record_key(row) for row in hybrid_llm_rows(hybrid_rows)}
    pool = [record_key(record) for record in records if record_key(record) in decided]
    chosen = set(random.Random(seed).sample(pool, min(n, len(pool))))
    return [key for key in pool if key in chosen]


@dataclass
class SampleAgreement:
    windows: int = 0
    same_label: int = 0
    same_binary: int = 0
    differ: list[tuple] = field(default_factory=list)  # (key, hybrid label, sample label)


def sample_agreement(hybrid_rows: Sequence[dict], sample_rows: Sequence[dict]) -> SampleAgreement:
    """The hybrid run's LLM label against the independent sample call, key by key (decided sample rows only)."""
    theirs = {record_key(row): row["label_pred"] for row in hybrid_llm_rows(hybrid_rows)}
    result = SampleAgreement()
    for row in latest_rows(sample_rows):
        if row.get("transient_error") or record_key(row) not in theirs:
            continue
        key, hybrid_label, label = record_key(row), theirs[record_key(row)], row["label_pred"]
        result.windows += 1
        result.same_label += hybrid_label == label
        result.same_binary += (hybrid_label == BENIGN) == (label == BENIGN)
        if hybrid_label != label:
            result.differ.append((key, hybrid_label, label))
    return result
