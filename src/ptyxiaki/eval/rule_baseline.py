"""Run the rule baseline over labelled records, for the Phase 2D evaluation (R7).

This is the in-process equivalent of
`python -m ptyxiaki.detect.rules --records eval.labelled.jsonl --cooldown 0`:
it feeds each record through the same `RuleEngine` and `AlertFilter` the live
detector uses, with the default protected-host and whitelist sets and the
cooldown off (every window counts; nothing is silenced by a recent earlier
alert). It returns the surviving alerts as plain dicts, which the metrics
helper joins back to the records. Keeping it here, not reimplementing the
detector, is what guarantees the evaluation measures the real baseline.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import asdict

from ptyxiaki.detect.rules.base import record_window_seconds
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import (
    DEFAULT_PROTECTED_HOSTS,
    DEFAULT_WHITELIST,
    AlertFilter,
)

DEFAULT_WINDOW_SECONDS = 2.0

# The evaluation protocol's filter settings. Every decision layer scored on the
# evaluation captures (the rules here, the LLM in Phase 3) builds its filter
# with `evaluation_filter`, so the two paths cannot drift apart (3A spec D10).
EVAL_COOLDOWN_SECONDS = 0.0
EVAL_MIN_CONFIDENCE = 0.5


def _window_seconds(records: Sequence[dict]) -> float:
    for record in records:
        seconds = record_window_seconds(record)
        if seconds > 0:
            return seconds
    return DEFAULT_WINDOW_SECONDS


def evaluation_filter(
    cooldown_seconds: float = EVAL_COOLDOWN_SECONDS,
    min_confidence: float = EVAL_MIN_CONFIDENCE,
    whitelist=DEFAULT_WHITELIST,
    protected_hosts=DEFAULT_PROTECTED_HOSTS,
) -> AlertFilter:
    """The `AlertFilter` of the evaluation protocol: cooldown off, 0.5 floor, lab sets."""
    return AlertFilter(
        min_confidence=min_confidence,
        whitelist=whitelist,
        cooldown_seconds=cooldown_seconds,
        protected_hosts=protected_hosts,
    )


def run_rules(
    records: Sequence[dict],
    cooldown_seconds: float = EVAL_COOLDOWN_SECONDS,
    min_confidence: float = EVAL_MIN_CONFIDENCE,
    whitelist=DEFAULT_WHITELIST,
    protected_hosts=DEFAULT_PROTECTED_HOSTS,
    apply_filter: bool = True,
    timings_ms: list[float] | None = None,
    thresholds: dict | None = None,
) -> list[dict]:
    """Return the rule baseline's surviving alerts (as dicts) for these records.

    Defaults match the evaluation protocol: cooldown off, the detector's own
    0.5 confidence floor, the lab whitelist and protected-host sets. The
    records must carry the extractor's features (they come straight from a
    `--pcap` extract); the engine reads them exactly as the live path does.

    `apply_filter=False` returns every alert the engine raised, before the
    filter (the "unfiltered" column of the 3B report, spec E3). A list passed
    as `timings_ms` gets one entry per record: the engine (and filter) time in
    milliseconds, the rules' latency for the 3B cost table (E3.7).

    `thresholds` ({rule: {key: value}}) overrides rule thresholds, for the
    Phase 4A "rules with a lower threshold" check (spec H8); None runs the
    calibrated rules.
    """
    records = list(records)
    engine = RuleEngine(load_rules(thresholds), window_seconds=_window_seconds(records))
    alert_filter = evaluation_filter(cooldown_seconds, min_confidence, whitelist, protected_hosts)
    alerts: list[dict] = []
    for record in records:
        start = time.perf_counter()
        raised = engine.evaluate(record)
        kept = alert_filter.apply(raised) if apply_filter else raised
        if timings_ms is not None:
            timings_ms.append((time.perf_counter() - start) * 1000)
        alerts.extend(asdict(alert) for alert in kept)
    return alerts
