"""The offline hybrid run (Phase 4A spec H7): eval-03 is run, not synthesized.

`run_hybrid` goes through the records in order. For each one it evaluates
the rules and routes the record (`router.Router`, frozen zones). A CLEAR
record gets the rules' decision; a CONFIRM / ESCALATE record is sent to the
LLM through the same `LlmDetector` as the LLM-only run (H4: the same prompt,
byte for byte). Each record gives one row, written at once and flushed, so an
interrupted run resumes like an LLM-only run (`PredictionsFile`).

A row is the synthesis row (`synthesis.hybrid_row`: route, reason, who
decided, label, rule classes, the LLM's answer, the alerts before the filter)
plus the run's fields that E2 reads (and, in `llm`, the whole LLM-only row
of `prediction_row` instead of the synthesis subset): `transient_error`, `error`, `parse_ok`,
`skipped_filtered`, `prompt_hash`, `model`, `backend`, `options`. A CLEAR row
carries the run's prompt hash, model and options too (no call was made; they
name the run). An LLM call that fails transiently gives a `transient_error`
row with `label_pred` null and no alerts; it is retried on resume, and the
latest row of a key is the one that counts.

The header: `detector` hybrid, `mode` run, the input and its SHA-256, the
zone file and its SHA-256, the code commit, the prompt version and hash,
backend, model, thinking and options. A resume refuses a file whose header
differs in any of `RESUME_FIELDS` (the LLM's and the zones').

`check_hybrid_run` is E2 for such a file (`eval.completeness.check_run`:
every record has a row, transient 0, http_400 0, the frozen prompt, the
input's SHA-256, the same options in every row, committed), plus: the
frozen zone file (H2); a fresh routing gives the same route for every row,
and every CLEAR row is exactly what the rules give now. Answers cut at
`max_output_tokens` (`truncated`, Gemini) are counted, not refused: they are
fail-open BENIGN rows and are reported with their number and source, as in 3B,
and not re-run (A5, amended 2026-10-28).

`agreement` is the determinism check of H7: the run's label against the
synthesis from the LLM-only run of the same model on the same windows.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ptyxiaki.detect.hybrid.router import ROUTES, Router
from ptyxiaki.detect.hybrid.synthesis import _shown, hybrid_row, synthesize
from ptyxiaki.detect.hybrid.zones import FROZEN_ZONES_SHA256, Zones
from ptyxiaki.detect.llm.detector import LlmDetector
from ptyxiaki.detect.llm.offline import RESUME_FIELDS as LLM_RESUME_FIELDS
from ptyxiaki.detect.llm.offline import PredictionsFile, prediction_row, record_key
from ptyxiaki.detect.llm.prompt import PromptBuilder
from ptyxiaki.detect.rules.engine import RuleEngine
from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.completeness import RunCheck, check_run

#: Header fields a resume must find unchanged.
RESUME_FIELDS = (*LLM_RESUME_FIELDS, "detector", "mode", "zones_sha256")


def run_header(input_path: str | Path, input_sha256: str, zones: Zones, builder: PromptBuilder, backend,
               thinking: str | None, commit: str) -> dict:
    return {
        "detector": "hybrid",
        "mode": "run",
        "input": str(input_path),
        "input_sha256": input_sha256,
        "zones": _shown(zones.path),
        "zones_sha256": zones.sha256,
        "code_commit": commit,
        "prompt_version": builder.version,
        "prompt_hash": builder.prompt_hash,
        "backend": backend.name,
        "model": backend.model,
        "thinking": thinking,
        "options": backend.options(),
    }


def open_run(path: str | Path, header: dict) -> PredictionsFile:
    """The run's predictions file: new, or resumed if its header matches (`RESUME_FIELDS`, options)."""
    return PredictionsFile(path, header, resume_fields=RESUME_FIELDS)


def run_hybrid(records: Iterable[dict], router: Router, engine: RuleEngine, detector: LlmDetector,
               out: PredictionsFile, limit: int | None = None, stats: Counter | None = None,
               on_row: Callable[[dict], None] | None = None) -> Counter:
    """Decide every record not yet in `out`; return the counters (updated in place if `stats` is given).

    `limit` caps the LLM calls of this run (CLEAR rows cost nothing and are
    not counted). `BackendStop` propagates after the rows so far are on disk.
    """
    stats = Counter() if stats is None else stats
    run_fields = {"skipped_filtered": False, "prompt_hash": detector.prompt_hash, "model": detector.backend.model,
                  "backend": detector.backend.name, "options": detector.backend.options()}
    for record in records:
        if record_key(record) in out.done:
            stats["already_done"] += 1
            continue
        rule_alerts = engine.evaluate(record)
        route = router.route(record, rule_alerts)
        if not route.to_llm:
            row = {**hybrid_row(record, route, rule_alerts, None), **run_fields,
                   "transient_error": False, "error": None, "parse_ok": None}
        else:
            if limit is not None and stats["llm_calls"] >= limit:
                break
            decision = detector.decide(record)
            stats["llm_calls"] += 1
            llm_row = prediction_row(record, decision, detector)
            if decision.transient_error:
                stats["transient_errors"] += 1
                row = {**hybrid_row(record, route, rule_alerts, None), "label_pred": None, "confidence": None,
                       "alerts": []}
            else:
                row = hybrid_row(record, route, rule_alerts, llm_row)
                if not decision.parse_ok:
                    stats["parse_failures"] += 1
            # The whole LLM-only row, so the LLM-only run can reuse it (H13 amendment of 2026-10-28).
            row.update(run_fields, llm=llm_row, transient_error=decision.transient_error, error=decision.error,
                       parse_ok=None if decision.transient_error else decision.parse_ok)
        out.write(row)
        stats["written"] += 1
        stats[f"routed_{route.route.lower()}"] += 1
        if on_row is not None:
            on_row(row)
    return stats


# --- E2 for a hybrid run -------------------------------------------------------------------------

def check_hybrid_run(path: str | Path, labelled_path: str | Path, records: Sequence[dict], router: Router,
                     engine: RuleEngine, require_committed: bool = True) -> RunCheck:
    """E2 (`check_run`) on a hybrid run file, plus the hybrid's own checks (module docstring)."""
    check = check_run(path, labelled_path, records, require_committed=require_committed)
    header, problems = check.header, check.problems
    if not header:
        return check
    if header.get("detector") != "hybrid" or header.get("mode") != "run":
        problems.append("not a hybrid run file (header detector / mode)")
    if header.get("zones_sha256") != FROZEN_ZONES_SHA256:
        problems.append(f"zones_sha256 {str(header.get('zones_sha256'))[:12]} is not the frozen "
                        f"{FROZEN_ZONES_SHA256[:12]}")
    by_key = {record_key(row): row for row in check.latest}
    routes: Counter = Counter()
    wrong_route = wrong_rules = 0
    for record in records:
        row = by_key.get(record_key(record))
        rule_alerts = engine.evaluate(record)
        if row is None:
            continue
        route = router.route(record, rule_alerts)
        routes[route.route] += 1
        if row.get("route") != route.route or row.get("route_reason") != route.reason:
            wrong_route += 1
        elif not route.to_llm:
            fresh = json.loads(json.dumps(hybrid_row(record, route, rule_alerts, None)))
            if any(row.get(name) != value for name, value in fresh.items()):
                wrong_rules += 1
    if wrong_route:
        problems.append(f"{wrong_route} rows have another route than the router gives now")
    if wrong_rules:
        problems.append(f"{wrong_rules} CLEAR rows differ from what the rules give now")
    truncated = sum(1 for row in check.latest if row.get("error") == "truncated")
    check.counts.update({f"routed_{name.lower()}": routes[name] for name in ROUTES}, truncated=truncated,
                        llm_rows=sum(1 for row in check.latest if row.get("decided_by") == "llm"))
    # A5 (2026-10-28): reported, never a failure.
    check.counts["truncated_by_source"] = dict(sorted(Counter(
        row.get("src_ip") for row in check.latest if row.get("error") == "truncated").items()))
    return check


# --- H7: determinism check -----------------------------------------------------------------------

@dataclass
class Agreement:
    """Label agreement between a hybrid run and the synthesis from an LLM-only run, per route."""

    windows: Counter = field(default_factory=Counter)  # route -> windows compared
    same_label: Counter = field(default_factory=Counter)  # route -> same label (multiclass)
    same_binary: Counter = field(default_factory=Counter)  # route -> same attack / BENIGN
    differ: list[tuple] = field(default_factory=list)  # (key, route, run label, synthesis label)

    def total(self, counter: Counter, routes: Iterable[str] = ROUTES) -> int:
        return sum(counter[route] for route in routes)


def agreement(records: Sequence[dict], run_rows: Sequence[dict], llm_only_rows: Sequence[dict], router: Router,
              engine: RuleEngine) -> Agreement:
    """Compare the run's label with the synthesis from `llm_only_rows`, window by window (H7).

    Both must be complete for these records (E2). The CLEAR rows agree by
    construction (the same rules); they are counted all the same, as a check.
    """
    synthesis = {record_key(row): row for row in synthesize(records, llm_only_rows, router, engine)}
    run = {record_key(row): row for row in run_rows}
    result = Agreement()
    for record in records:
        key = record_key(record)
        mine, theirs = run[key], synthesis[key]
        route = mine["route"]
        result.windows[route] += 1
        if mine["label_pred"] == theirs["label_pred"]:
            result.same_label[route] += 1
        else:
            result.differ.append((key, route, mine["label_pred"], theirs["label_pred"]))
        if (mine["label_pred"] == BENIGN) == (theirs["label_pred"] == BENIGN):
            result.same_binary[route] += 1
    return result


def agreement_lines(name: str, result: Agreement) -> list[str]:
    """Markdown table rows: per route, the LLM routes together, and all windows."""
    def cell(same: Counter, routes) -> str:
        total = result.total(result.windows, routes)
        hits = result.total(same, routes)
        return f"{hits}/{total} ({100 * hits / total:.1f}%)" if total else "–"

    groups = [(route, (route,)) for route in ROUTES] + [("CONFIRM + ESCALATE", ("CONFIRM", "ESCALATE")),
                                                         ("all windows", ROUTES)]
    return [f"| {name} | {label} | {result.total(result.windows, routes)} | {cell(result.same_label, routes)} | "
            f"{cell(result.same_binary, routes)} |" for label, routes in groups]
