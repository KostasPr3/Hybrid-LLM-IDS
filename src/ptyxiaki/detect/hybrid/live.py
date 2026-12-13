"""The live hybrid (Phase 4A spec H6): the rules at once, the LLM only for CONFIRM / ESCALATE.

`HybridLive.submit` runs on the capture thread. It evaluates the rules and
routes the record (`router.Router`):

- CLEAR_ATTACK / CLEAR_BENIGN: the rules' alerts go out at once, on the
  capture thread, with no LLM;
- CONFIRM / ESCALATE: the record goes to the existing bounded LLM queue
  (`LlmWorker`, size 64) with `coalesce`: one waiting record per `src_ip`,
  the newest wins, counted as `hybrid_coalesced`. A long attack in a zone
  therefore holds one place in the queue, not one per window.

The IP-to-MAC table sees every record, on the capture thread, in submission
order, as soon as it is routed (H6, 3A review #2). A CLEAR record is alerted
when a rule fired, as for the rules alone. Every CONFIRM and ESCALATE record
is alerted, whatever the LLM answers later, and so are the coalesced and the
dropped ones: a window in a zone is a suspect window and must not teach a
binding (the lesson of a5587de). So nothing waits for the LLM, and no
observation depends on which thread finishes first. The price: a source that
is often in a zone (the client .40 in eval-01/02) rarely has the two quiet
windows in a row that a learned binding needs, so live mitigation with the
hybrid requires static `--mac-bindings` (spec, known issue K12).

Both threads emit alerts through one lock, so the filter, the counters,
stdout and the mitigation queue see one alert list at a time. A record from
a skipped (whitelisted) source would never be decided, so the router's
trusted set must contain the detector's skipped sources; the constructor
checks it (H3 makes it so).

With a `record_log` (`--hybrid-log`, decided 30/10/2026, for T8 in A7 and
the 4B dashboard) every CONFIRM / ESCALATE record gets one line when its
fate is known: `decided` (the LLM's class, confidence, `rejected_inconsistent`
when H1b turned the answer into BENIGN, the queue wait and the backend latency), `coalesced` (and the newer record of the same source
that replaced it), `dropped` on a full queue, or `abandoned` at shutdown.
CLEAR records get no line: the rules' alerts already say what happened.
The lines leave in the order the fates are known, not in submission order.

Amendment of 2026-11-02 (after the experiments), the fallback rule. A
CONFIRM record keeps the rules' alerts, marked `confirm_fallback_rule` (its
log line too; counted as `hybrid_confirm_fallback`), in exactly three cases:

- the queue refuses it (full): at once, on the capture thread;
- it is submitted after a refused backend: at once, on the capture thread,
  never queued (an ESCALATE submitted then is BENIGN). Both are logged as
  `abandoned` and counted in `llm_abandoned`;
- the LLM's answer fails open (transient error, parse failure, the refused
  call itself): on the worker thread, when the answer comes.

No fallback from the start of the shutdown: once `close()` begins (Ctrl+C or
the normal end), nothing falls back for any reason, not even a fail-open
answer that arrives in the drain. A stopping detector starts no new block;
what is left is counted as `llm_abandoned`. So is a record that waited in
the queue when the backend refused: the worker discards it without a
fallback. An undecided ESCALATE stays BENIGN. A coalesced record is not
undecided: the newer record of its source takes its place and is decided.
After a refused backend the hybrid keeps going on the rules (the CLEAR routes
need no LLM); the live runner warns, and exits non-zero at the end.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from ptyxiaki.detect.hybrid.router import (
    CLEAR_ATTACK,
    CLEAR_BENIGN,
    CONFIRM,
    ESCALATE,
    Route,
    Router,
    confirm_fallback,
    hybrid_alerts,
    rejects,
)
from ptyxiaki.detect.llm.detector import Decision, LlmDetector
from ptyxiaki.detect.llm.worker import DEFAULT_QUEUE_SIZE, LlmWorker
from ptyxiaki.detect.rules.engine import Alert, RuleEngine

#: Called with (record, alerted), in submission order, for every record.
Observe = Callable[[dict, bool], None]

#: Called with the hybrid's alerts for one record (before the filter).
Emit = Callable[[list[Alert]], None]

#: Called with one line of the per-record log (`--hybrid-log`), from either thread, one call at a time.
RecordLog = Callable[[dict], None]

#: The summary counters, in the order of spec H6.
ROUTE_COUNTERS = tuple(f"routed_{route.lower()}" for route in (CLEAR_ATTACK, CONFIRM, ESCALATE, CLEAR_BENIGN))


class HybridLive:
    def __init__(self, engine: RuleEngine, router: Router, detector: LlmDetector, emit: Emit,
                 observe: Observe | None = None, queue_size: int = DEFAULT_QUEUE_SIZE,
                 clock: Callable[[], float] = time.monotonic, record_log: RecordLog | None = None,
                 wall: Callable[[], float] = time.time) -> None:
        unrouted = set(detector.skip_sources) - router.trusted
        if unrouted:
            raise ValueError(f"skipped sources {', '.join(sorted(unrouted))} are not trusted by the router; "
                             "their records would never be decided")
        self.engine = engine
        self.router = router
        self.detector = detector
        self._emit = emit
        self._observe = observe
        self._emit_lock = threading.Lock()
        # id(record) -> (record, route, rule alerts) of a record in the LLM queue, until decided or replaced.
        self._waiting: dict[int, tuple[dict, Route, list[Alert]]] = {}
        self._waiting_lock = threading.Lock()
        self._record_log = record_log
        self._wall = wall
        self._log_lock = threading.Lock()
        # The record being submitted (capture thread only): the one that replaces a coalesced record.
        self._submitting: dict | None = None
        self.routed = dict.fromkeys(ROUTE_COUNTERS, 0)
        self.confirm_fallbacks = 0  # both threads, under _emit_lock
        self._closing = False  # set by close(): the shutdown abandons records, it does not fall back
        self._unsent = 0  # zone records the capture thread decided itself after a refusal (in llm_abandoned)
        self.worker = LlmWorker(detector, self._on_decision, queue_size=queue_size, clock=clock,
                                on_drop=self._dropped, coalesce=True, on_coalesce=self._coalesced,
                                on_abandon=self._abandoned)
        self.refused = self.worker.refused

    def submit(self, record: dict) -> Route:
        """Route one record (capture thread): emit a CLEAR decision now, queue a CONFIRM / ESCALATE one."""
        rule_alerts = self.engine.evaluate(record)
        route = self.router.route(record, rule_alerts)
        self.routed[f"routed_{route.route.lower()}"] += 1
        if self._observe is not None:
            self._observe(record, route.to_llm or bool(rule_alerts))
        if not route.to_llm:
            self._send(hybrid_alerts(route, rule_alerts, None))
            return route
        if self.refused.is_set():
            # Rule (a): after a refused backend nothing is queued. The capture thread decides now:
            # a CONFIRM keeps the rule, an ESCALATE is BENIGN; both count as abandoned.
            with self._waiting_lock:
                self._waiting[id(record)] = (record, route, rule_alerts)
            self._unsent += 1
            self._undecided(record, "abandoned", fall_back=True)
            return route
        # Registered before the submit: the worker may decide it before submit returns.
        with self._waiting_lock:
            self._waiting[id(record)] = (record, route, rule_alerts)
        self._submitting = record
        try:
            queued = self.worker.submit(record)
        finally:
            self._submitting = None
        if not queued:
            # Dropped on a full queue (review of 2026-11-02, #1): the capture thread has the rule's
            # alerts now, so a CONFIRM falls back at once instead of after the queue backlog. The
            # worker's later `on_drop` finds the record gone and does nothing.
            self._dropped(record)
        return route

    def _on_decision(self, record: dict, decision: Decision, queue_wait_ms: float) -> None:
        with self._waiting_lock:
            _, route, rule_alerts = self._waiting.pop(id(record))
        llm_alert = self.detector.to_alert(record, decision)
        # Every fail-open answer (transient error, parse failure, refused backend) has parse_ok false.
        # Rule (b): none falls back once the shutdown began.
        undecided = not decision.parse_ok and not self._closing
        self._log(record, route, "decided", label_pred=decision.label_pred, confidence=decision.confidence,
                  rejected_inconsistent=rejects(route, llm_alert),
                  parse_ok=decision.parse_ok, transient_error=decision.transient_error, error=decision.error,
                  queue_wait_ms=round(queue_wait_ms, 1),
                  latency_ms=None if decision.latency_ms is None else round(decision.latency_ms, 1),
                  **_fallback_field(route, undecided))
        # H1b: an answer outside the window's zones gives no alert (BENIGN).
        self._send(hybrid_alerts(route, rule_alerts, llm_alert, undecided=undecided),
                   fallback=confirm_fallback(route, undecided))

    def _undecided(self, record: dict, outcome: str, fall_back: bool) -> None:
        """A record with no decision: log it; with `fall_back`, a CONFIRM keeps the rule (never once closing)."""
        waiting = self._forget(record)
        if waiting is None:
            return
        fall_back = fall_back and not self._closing
        _, route, rule_alerts = waiting
        self._log(record, route, outcome, **_fallback_field(route, fall_back))
        self._send(hybrid_alerts(route, rule_alerts, None, undecided=fall_back),
                   fallback=confirm_fallback(route, fall_back))

    def _forget(self, record: dict) -> tuple[dict, Route, list[Alert]] | None:
        # Coalesced (capture thread), dropped (worker thread) or abandoned: never decided.
        with self._waiting_lock:
            return self._waiting.pop(id(record), None)

    def _coalesced(self, record: dict) -> None:
        waiting = self._forget(record)
        if waiting is not None:
            newer = self._submitting or {}
            self._log(record, waiting[1], "coalesced",
                      replaced_by={"ts": newer.get("ts"), "window_end": newer.get("window_end")})

    def _dropped(self, record: dict) -> None:
        self._undecided(record, "dropped", fall_back=True)

    def _abandoned(self, record: dict) -> None:
        # Discarded by the worker (after a refusal, or by close(drain=False)): logged, never a fallback.
        self._undecided(record, "abandoned", fall_back=False)

    def _log(self, record: dict, route: Route, outcome: str, **fields) -> None:
        if self._record_log is None:
            return
        line = {"ts": record.get("ts"), "window_end": record.get("window_end"), "src_ip": record.get("src_ip"),
                "route": route.route, "route_reason": route.reason, "route_zones": list(route.zones),
                "outcome": outcome, "replaced_by": None, "label_pred": None, "confidence": None,
                "rejected_inconsistent": None, "parse_ok": None, "transient_error": None, "error": None,
                "queue_wait_ms": None, "latency_ms": None, **fields, "logged_at": round(self._wall(), 3)}
        with self._log_lock:
            self._record_log(line)

    def _send(self, alerts: list[Alert], fallback: bool = False) -> None:
        if not alerts:
            return
        with self._emit_lock:
            if fallback:
                self.confirm_fallbacks += 1
            self._emit(alerts)

    def close(self, drain: bool = True) -> None:
        """Stop the worker (see `LlmWorker.close`). Rule (b): from here on nothing falls back."""
        self._closing = True
        self.worker.close(drain)
        with self._waiting_lock:
            left = list(self._waiting.values())
        # Normally empty: the worker hands every discarded record to `_abandoned`. Kept as a safety net.
        for record, _, _ in left:
            self._abandoned(record)

    def summary(self) -> dict:
        stats = self.worker.summary()
        coalesced = stats.pop("llm_coalesced")
        # The records never queued after a refusal are abandoned too (one `abandoned` log line each).
        stats["llm_abandoned"] += self._unsent
        with self._emit_lock:
            fallbacks = self.confirm_fallbacks
        return {**self.routed, "hybrid_coalesced": coalesced, "hybrid_confirm_fallback": fallbacks, **stats}


def _fallback_field(route: Route, undecided: bool) -> dict:
    """The log field of a CONFIRM fallback; only on such a line, so a run without one logs as before."""
    return {"confirm_fallback_rule": True} if confirm_fallback(route, undecided) else {}
