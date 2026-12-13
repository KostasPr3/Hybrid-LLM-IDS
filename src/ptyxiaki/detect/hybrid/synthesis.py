"""The hybrid on the development set by synthesis (Phase 4A spec H7).

On eval-01/02 the hybrid is not run again. It is put together from:

- the router (`router.Router`, frozen zones) on every record;
- the rules' alerts for the CLEAR routes (the same `RuleEngine` as the rule
  baseline, before the filter);
- the existing LLM-only predictions of Phase 3B for the CONFIRM and ESCALATE
  records.

This is valid because the LLM's input for a record is byte-for-byte the same
in the hybrid and in the LLM-only run (H4: the prompt never gets the rule's
decision or the route). So no new LLM call is made and nothing is spent.

The result is a hybrid predictions file, the same format a real hybrid run
writes (H7, eval-03): a header line, then one row per record with the route,
its reason, who decided, the predicted label and the alerts before the filter
(each stamped with the route). The header carries the zone file's SHA-256
(H2), the input and its SHA-256, and the LLM predictions file used with its
SHA-256, prompt hash, backend, model and options.

`replacements` serves the Gemini sensitivity analysis (H7): the rows of a
re-run of only some keys (the maxtok2048 re-run of the parse failures) replace
the main run's rows for those keys, as in `eval.compare.score_sensitivity`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.detect.hybrid.router import Route, Router, confirm_fallback, hybrid_alerts, rejects
from ptyxiaki.detect.hybrid.zones import Zones
from ptyxiaki.detect.llm.detector import decision_alert
from ptyxiaki.detect.llm.fewshot import REPO_ROOT
from ptyxiaki.detect.llm.offline import is_transient, latest_rows, record_key
from ptyxiaki.detect.rules.engine import Alert, RuleEngine
from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.metrics import predictions_from_alerts

#: What a hybrid row keeps of the LLM row it used.
LLM_FIELDS = ("label_pred", "confidence", "reason", "parse_ok", "error", "latency_ms", "usage", "prompt_hash",
              "raw_sha256")


class SynthesisError(ValueError):
    """The LLM predictions cannot supply a decision the router asks for."""


def merge_replacements(rows: Sequence[dict], replacements: Sequence[dict]) -> list[dict]:
    """One row per key: the main run's latest row, or the replacement's for a key it covers."""
    by_key = {record_key(row): row for row in latest_rows(rows)}
    for row in latest_rows(replacements):
        if record_key(row) not in by_key:
            raise SynthesisError(f"replacement row {record_key(row)} is not a key of the main run")
        by_key[record_key(row)] = row
    return list(by_key.values())


def _label(record: dict, alerts: Sequence[dict]) -> tuple[str, float | None]:
    if not alerts:
        return BENIGN, None
    _, predicted, _ = predictions_from_alerts([record], alerts)
    confidence = max(float(a["confidence"]) for a in alerts if a["attack_type"] == predicted[0])
    return predicted[0], confidence


def synthesize(records: Sequence[dict], llm_rows: Sequence[dict], router: Router, engine: RuleEngine) -> list[dict]:
    """One hybrid row per record, in record order (see the module docstring)."""
    by_key = {record_key(row): row for row in latest_rows(llm_rows)}
    rows: list[dict] = []
    for record in records:
        rule_alerts = engine.evaluate(record)
        route = router.route(record, rule_alerts)
        llm_row = None
        if route.to_llm:
            llm_row = by_key.get(record_key(record))
            if llm_row is None:
                raise SynthesisError(f"{record_key(record)} is routed to {route.route} but has no LLM row")
            if is_transient(llm_row) or llm_row.get("skipped_filtered") or llm_row.get("label_pred") is None:
                raise SynthesisError(f"{record_key(record)} is routed to {route.route} but its LLM row is not "
                                     "a decision (transient or skipped)")
        rows.append(hybrid_row(record, route, rule_alerts, llm_row))
    return rows


def hybrid_row(record: dict, route: Route, rule_alerts: Sequence[Alert], llm_row: dict | None) -> dict:
    """One hybrid row: the rules' alerts for a CLEAR route, the decided `llm_row`'s for CONFIRM / ESCALATE.

    The row is the main hybrid, H1b (zone consistency). An LLM answer it
    rejects is kept in `rejected_alerts` (stamped like any hybrid alert), so
    the original H1 of the same row is `alerts + rejected_alerts` (`h1_alerts`).

    A CONFIRM whose LLM row failed open (`parse_ok` false) keeps the rules'
    alerts (amendment of 2026-11-02); only then does the row get
    `confirm_fallback_rule: true`, so every decided row stays as before.
    """
    llm_alert = None
    if llm_row is not None:
        llm_alert = decision_alert(record, llm_row["label_pred"], llm_row.get("confidence") or 0.0,
                                   llm_row.get("reason", ""), llm_row.get("model", ""), llm_row.get("prompt_hash", ""))
    undecided = llm_row is not None and llm_row.get("parse_ok") is False
    rejected = rejects(route, llm_alert)
    alerts = [asdict(alert) for alert in hybrid_alerts(route, rule_alerts, llm_alert, undecided=undecided)]
    label, confidence = _label(record, alerts)
    fallback = {"confirm_fallback_rule": True} if confirm_fallback(route, undecided) else {}
    return {
        "ts": record.get("ts"),
        "window_end": record.get("window_end"),
        "src_ip": record.get("src_ip"),
        "route": route.route,
        "route_reason": route.reason,
        "route_zones": list(route.zones),
        "rejected_inconsistent": rejected,
        "decided_by": "llm" if route.to_llm else "rules",
        "label_pred": label,
        "confidence": confidence,
        "rule_attack_types": sorted({alert.attack_type for alert in rule_alerts}),
        "llm": {field: llm_row.get(field) for field in LLM_FIELDS} if llm_row is not None else None,
        "alerts": alerts,
        "rejected_alerts": [asdict(alert) for alert in hybrid_alerts(route, [], llm_alert, consistency=False)]
                           if rejected else [],
        **fallback,
    }


def h1_alerts(row: dict) -> list[dict]:
    """The original H1 (the ablation) of a hybrid row: its alerts and the LLM answer H1b rejected."""
    return [*row["alerts"], *row["rejected_alerts"]]


def _shown(path: Path) -> str:
    """A path relative to the repository when it is inside it (a header must not name one machine's layout)."""
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def synthesis_header(input_path: str | Path, input_sha256: str, zones: Zones, llm_path: str | Path,
                     llm_sha256: str, llm_header: dict, commit: str, replacements_path: str | Path | None = None,
                     replacements_sha256: str | None = None, replacements_input: str | Path | None = None) -> dict:
    return {
        "header": True,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "detector": "hybrid",
        "mode": "synthesis",
        "input": str(input_path),
        "input_sha256": input_sha256,
        "zones": _shown(zones.path),
        "zones_sha256": zones.sha256,
        "code_commit": commit,
        "llm_predictions": str(llm_path),
        "llm_predictions_sha256": llm_sha256,
        "llm_replacements": str(replacements_path) if replacements_path else None,
        "llm_replacements_sha256": replacements_sha256,
        "llm_replacements_input": str(replacements_input) if replacements_input else None,
        "llm_created": llm_header.get("created"),
        "prompt_hash": llm_header.get("prompt_hash"),
        "backend": llm_header.get("backend"),
        "model": llm_header.get("model"),
        "thinking": llm_header.get("thinking"),
        "options": llm_header.get("options"),
    }


def write_predictions(path: str | Path, header: dict, rows: Sequence[dict]) -> None:
    """Write a whole hybrid predictions file (a synthesis is cheap and deterministic: no resume)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for line in (header, *rows):
            handle.write(json.dumps(line) + "\n")


def read_predictions(path: str | Path) -> tuple[dict, list[dict]]:
    """A hybrid predictions file as (header, rows)."""
    header: dict = {}
    rows: list[dict] = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path} line {number}: not JSON: {exc}") from exc
            if item.get("header") is True:
                header = item
            else:
                rows.append(item)
    return header, rows
