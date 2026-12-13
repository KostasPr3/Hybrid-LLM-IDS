"""One LLM decision per record, and decision -> alert (spec D4, D5, D10).

`LlmDetector.decide` renders the record, calls the backend and parses the
answer. Every failure of the model fails open: the decision is BENIGN with
`parse_ok` false and an `error` naming the cause, so it is counted, and a
failure never blocks anything (D4).

A *transient* failure - the backend could not be reached or kept failing
(5xx, timeout, network error) after its retries - is different: there is no
answer to score. The decision carries `transient_error` true. Live, it is
still treated as BENIGN (nothing waits for a retry); offline it is written as
a `transient_error` row without a label and retried on resume (D12, amended
2026-10-18). The only exception that escapes is `BackendStop`, which ends an
offline run cleanly (D13).

Only whitelisted sources are not sent to the model (D10, amended
2026-10-18): they get `label_pred` BENIGN and `skipped_filtered` true, which
is exactly what the filter would do with any alert on them. A protected host
(the Victim) IS sent; its alerts then go through the same `AlertFilter` as the
rule alerts, which drops only the reply-shaped ones (`port_scan`,
`icmp_flood`). So an LLM SYN_FLOOD on a Victim window passes, and an LLM
PORT_SCAN on one is dropped, exactly as for a rule alert.

`to_alert` turns an attack decision into the same `Alert` the rules emit. The
`src_ip`, timestamps and MACs come from the record, never from the model's
text (D5). The alert's `rule` is the attack type in lower case, the name of
the rule for that class, so the filter's reply-shaped check treats an LLM
alert exactly like the rule alert for the same class.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field

from ptyxiaki.detect.llm import BENIGN
from ptyxiaki.detect.llm.backends import Backend, BackendStop
from ptyxiaki.detect.llm.prompt import PromptBuilder, PromptTooLong
from ptyxiaki.detect.llm.schema import InvalidRecord, ParseError, parse_answer
from ptyxiaki.detect.rules.engine import Alert, record_src_macs
from ptyxiaki.detect.rules.filters import AlertFilter

logger = logging.getLogger(__name__)

#: The severity each class gets, the same as the rule for that class.
SEVERITY = {
    "PORT_SCAN": "medium",
    "SYN_FLOOD": "high",
    "UDP_FLOOD": "high",
    "ICMP_FLOOD": "medium",
    "HTTP_FLOOD": "high",
    "SSH_BRUTEFORCE": "high",
}


@dataclass
class Decision:
    """The LLM's decision on one record (after fail-open)."""

    label_pred: str
    confidence: float
    reason: str
    parse_ok: bool
    prompt_hash: str
    latency_ms: float | None = None
    error: str | None = None
    raw_sha256: str | None = None
    skipped_filtered: bool = False
    transient_error: bool = False
    reason_truncated: bool = False
    usage: dict = field(default_factory=dict)


class LlmDetector:
    def __init__(self, backend: Backend, builder: PromptBuilder, skip_sources: Iterable[str] = ()) -> None:
        """`skip_sources` is the whitelist: those sources are never sent to the model (D10)."""
        self.backend = backend
        self.builder = builder
        self.skip_sources = frozenset(skip_sources)
        self.num_ctx = getattr(backend, "num_ctx", None)
        self.num_predict = getattr(backend, "num_predict", None) or getattr(backend, "max_output_tokens", 64)

    @property
    def prompt_hash(self) -> str:
        return self.builder.prompt_hash

    def is_skipped(self, record: dict) -> bool:
        return record.get("src_ip") in self.skip_sources

    def fail_open(self, error: str, latency_ms: float | None = None, raw_sha256: str | None = None,
                   usage: dict | None = None) -> Decision:
        return Decision(BENIGN, 0.0, "", False, self.prompt_hash, latency_ms=latency_ms, error=error,
                        raw_sha256=raw_sha256, usage=usage or {})

    def decide(self, record: dict) -> Decision:
        if self.is_skipped(record):
            return Decision(BENIGN, 0.0, "", True, self.prompt_hash, skipped_filtered=True)
        try:
            prompt = self.builder.build(record)
            if self.num_ctx is not None:
                self.builder.check_size(prompt, self.num_ctx, self.num_predict)
        except InvalidRecord as exc:
            return self.fail_open(f"invalid_record: {exc}")
        except PromptTooLong as exc:
            logger.warning("not sent: %s", exc)
            return self.fail_open("prompt_too_long")
        try:
            result = self.backend.complete(prompt.system, prompt.user)
        except BackendStop:
            raise
        except Exception as exc:  # noqa: BLE001 - a backend bug must fail open, not stop the detector
            logger.warning("backend raised %s; failing open", type(exc).__name__)
            return self.fail_open(f"backend_exception: {type(exc).__name__}")
        if result.error is not None:
            decision = self.fail_open(result.error, result.latency_ms, result.raw_sha256, result.usage)
            decision.transient_error = result.transient
            return decision
        try:
            answer = parse_answer(result.text)
        except ParseError as exc:
            return self.fail_open(f"parse: {exc}", result.latency_ms, result.raw_sha256, result.usage)
        return Decision(answer.label, answer.confidence, answer.reason, True, self.prompt_hash,
                        latency_ms=result.latency_ms, raw_sha256=result.raw_sha256,
                        reason_truncated=answer.reason_truncated, usage=result.usage)

    def to_alert(self, record: dict, decision: Decision) -> Alert | None:
        return decision_alert(record, decision.label_pred, decision.confidence, decision.reason,
                              model=getattr(self.backend, "model", ""), prompt_hash=decision.prompt_hash)


def decision_alert(record: dict, label: str, confidence: float, reason: str, model: str = "",
                   prompt_hash: str = "") -> Alert | None:
    """The alert for one attack decision, or None for BENIGN. Identity comes from the record (D5)."""
    if label == BENIGN or label not in SEVERITY:
        return None
    return Alert(
        ts=record.get("ts"),
        window_end=record.get("window_end"),
        src_ip=record.get("src_ip"),
        rule=label.lower(),
        attack_type=label,
        severity=SEVERITY[label],
        confidence=float(confidence),
        evidence={"detector": "llm", "model": model, "prompt_hash": prompt_hash, "reason": reason},
        description=f"LLM: {reason}",
        src_macs=record_src_macs(record),
    )


def prediction_alerts(
    records: Sequence[dict],
    predictions: Sequence[dict],
    alert_filter: AlertFilter | None,
) -> list[dict]:
    """Turn a predictions file's rows into alerts (as dicts), filtered if a filter is given.

    Rows are joined to records on (ts, window_end, src_ip), so the identity of
    every alert comes from the record. Records are visited in their own order,
    which is the order the filter expects. A record with no prediction row
    yields no alert, i.e. an implicit BENIGN. When a key has several rows (a
    retried transient error), the last one counts; a transient row has no
    label, so it yields no alert either - the report counts those separately.
    """
    by_key = {(row.get("ts"), row.get("window_end"), row.get("src_ip")): row for row in predictions}
    alerts: list[dict] = []
    for record in records:
        row = by_key.get((record.get("ts"), record.get("window_end"), record.get("src_ip")))
        if row is None:
            continue
        alert = decision_alert(record, row.get("label_pred", BENIGN), row.get("confidence", 0.0),
                               row.get("reason", ""), row.get("model", ""), row.get("prompt_hash", ""))
        if alert is None:
            continue
        kept = alert_filter.apply([alert]) if alert_filter is not None else [alert]
        alerts.extend(asdict(item) for item in kept)
    return alerts
