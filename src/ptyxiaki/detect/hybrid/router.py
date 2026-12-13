"""The three-zone router of the hybrid detector (Phase 4A spec H1, H3).

For one record and the alerts the rule engine raised on it (before any
filter), `Router.route` returns where the record goes:

1. CLEAR_ATTACK: a rule fires with a value at or above its zone's
   `confirm_max`, or a rule without a zone fires (floods, port scan). The
   rules' alerts stand; no LLM.
2. CONFIRM: only zoned rules fire, each inside [threshold, confirm_max). The
   LLM confirms or rejects, and its answer is the decision.
3. ESCALATE: no rule fires, but a zoned value is in [escalate_min, threshold).
   The LLM decides.
4. CLEAR_BENIGN: everything else. BENIGN, no LLM.

H3: a whitelisted source (.1, .30) or a protected host (.20) is never sent to
the LLM. The record says nothing about which host is the server; the rules
know it from the config. So such a record is CLEAR_ATTACK if a rule fired and
CLEAR_BENIGN otherwise, and the filter downstream treats it as it does now.
The trusted set is always at least the firewall's never-block floor
(`rules.filters.DEFAULT_NEVER_BLOCK`, which the firewall uses too); the live CLI's `--whitelist` and
`--protected-hosts` add to it, never remove from it (review of 2026-11-02),
as they do for the firewall.

The router is a pure function of the record, the alerts, the zones and the
trusted set: the same input always gives the same route and reason. It never
calls the LLM. `hybrid_alerts` then joins the decision: the rules' alerts for
a CLEAR route, the LLM's alert (or none for BENIGN) for CONFIRM and ESCALATE.
Every alert it returns carries `route`, `route_reason` and `route_zones` in
its evidence.

H1b, zone consistency (2026-10-30, the main hybrid from eval-03 on): a
CONFIRM / ESCALATE route also carries `zones`, every zone whose range
[escalate_min, confirm_max) holds the record's value, from the features (for
an ESCALATE window in both bands, `reason` names only the first zone checked).
The LLM's attack answer stands only if its class is the class of one of those
zones (`ZONE_CLASSES`: SSH zone -> SSH_BRUTEFORCE, web zone -> HTTP_FLOOD);
any other answer is rejected as BENIGN (`rejects`). The CLEAR routes and the
zone bounds do not change. `consistency=False` gives the original H1, the
ablation.

Amendment of 2026-11-02, after the experiments: `hybrid_alerts(...,
undecided=True)` on a CONFIRM keeps the rules' alerts, marked
`confirm_fallback_rule: true`; on an ESCALATE it gives none (fail-open
BENIGN). A real BENIGN answer still rejects a CONFIRM. Offline and in the
synthesis, a CONFIRM whose LLM answer failed open (`parse_ok` false) is
undecided. Live (`live` module docstring) a CONFIRM falls back in exactly
three cases: the full queue refuses it, it comes after a refused backend, or
its answer fails open. No fallback from the start of the shutdown: once the
live detector begins to close, nothing falls back for any reason. None of
this happened in eval-03 (25/25 CONFIRM decided) or in A7 (no CONFIRM), so
no reported number changes.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from dataclasses import replace as dataclass_replace

from ptyxiaki.detect.hybrid.zones import ZONE_CLASSES, Zones, check_rule_thresholds
from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.detect.rules.filters import DEFAULT_NEVER_BLOCK

CLEAR_BENIGN = "CLEAR_BENIGN"
ESCALATE = "ESCALATE"
CONFIRM = "CONFIRM"
CLEAR_ATTACK = "CLEAR_ATTACK"

#: In reporting order.
ROUTES = (CLEAR_BENIGN, ESCALATE, CONFIRM, CLEAR_ATTACK)

#: The routes whose decision is the LLM's.
LLM_ROUTES = frozenset({CONFIRM, ESCALATE})


@dataclass(frozen=True)
class Route:
    route: str
    reason: str
    zones: tuple[str, ...] = ()  # CONFIRM / ESCALATE: every zone that holds the record (H1b)

    @property
    def to_llm(self) -> bool:
        return self.route in LLM_ROUTES

    def accepts(self, attack_type: str) -> bool:
        """H1b: is `attack_type` the class of one of the zones that sent this window to the LLM?"""
        return attack_type in {ZONE_CLASSES[name] for name in self.zones}


def _rule_name(alert: Alert | dict) -> str:
    return alert["rule"] if isinstance(alert, dict) else alert.rule


def _num(value: float) -> str:
    return f"{value:g}"


class Router:
    """Routes records by the frozen zones; checks at start that the zones match the loaded rules."""

    def __init__(self, zones: Zones, rules: Sequence, trusted: Iterable[str] | None = None) -> None:
        check_rule_thresholds(zones, rules)
        self.zones = zones
        # The floor is always there: an empty --whitelist must not send the Victim to the LLM.
        self.trusted = frozenset(DEFAULT_NEVER_BLOCK | set(trusted or ()))
        self._order = sorted(zones.zones)

    def route(self, record: dict, alerts: Sequence[Alert | dict]) -> Route:
        fired = sorted({_rule_name(alert) for alert in alerts})
        if record.get("src_ip") in self.trusted:
            if fired:
                return Route(CLEAR_ATTACK, f"trusted source (H3): {', '.join(fired)} fired")
            return Route(CLEAR_BENIGN, "trusted source (H3)")
        confirm: list[str] = []
        for name in fired:
            zone = self.zones.zones.get(name)
            if zone is None:
                return Route(CLEAR_ATTACK, f"{name} fired (no zone)")
            value = zone.value(record)
            if value >= zone.confirm_max:
                return Route(CLEAR_ATTACK, f"{name}={_num(value)} >= {_num(zone.confirm_max)}")
            confirm.append(f"{name}={_num(value)} in [{_num(zone.threshold)}, {_num(zone.confirm_max)})")
        if confirm:
            return Route(CONFIRM, "; ".join(confirm), self._zones_of(record))
        for name in self._order:
            zone = self.zones.zones[name]
            value = zone.value(record)
            if zone.escalate_min <= value < zone.threshold:
                return Route(ESCALATE, f"{name}={_num(value)} in [{_num(zone.escalate_min)}, {_num(zone.threshold)})",
                             self._zones_of(record))
        return Route(CLEAR_BENIGN, "")

    def _zones_of(self, record: dict) -> tuple[str, ...]:
        """Every zone whose range [escalate_min, confirm_max) holds the record's value (H1b)."""
        return tuple(name for name in self._order
                     if self.zones.zones[name].escalate_min <= self.zones.zones[name].value(record)
                     < self.zones.zones[name].confirm_max)


def _stamped(alert: Alert, route: Route) -> Alert:
    return dataclass_replace(alert, evidence={**alert.evidence, "route": route.route, "route_reason": route.reason,
                                              "route_zones": list(route.zones)})


def rejects(route: Route, llm_alert: Alert | None) -> bool:
    """H1b: is the LLM's attack answer on this CONFIRM / ESCALATE window outside its zones?"""
    return route.to_llm and llm_alert is not None and not route.accepts(llm_alert.attack_type)


def confirm_fallback(route: Route, undecided: bool) -> bool:
    """Amendment of 2026-11-02: does this window keep the rules' decision for lack of an LLM decision?"""
    return undecided and route.route == CONFIRM


def hybrid_alerts(route: Route, rule_alerts: Sequence[Alert], llm_alert: Alert | None,
                  consistency: bool = True, undecided: bool = False) -> list[Alert]:
    """The hybrid's alerts for one record: the rules' for a CLEAR route, the LLM's for CONFIRM / ESCALATE.

    With `consistency` (H1b, the default) an LLM answer that the route's zones
    do not accept gives no alert (BENIGN); without it, the original H1.
    `undecided`: the LLM gave no real decision on this window (see the module
    docstring); a CONFIRM then keeps the rules' alerts, marked
    `confirm_fallback_rule`, and an ESCALATE gives none.
    """
    if confirm_fallback(route, undecided):
        return [dataclass_replace(alert, evidence={**alert.evidence, "confirm_fallback_rule": True})
                for alert in (_stamped(alert, route) for alert in rule_alerts)]
    if not route.to_llm:
        chosen = list(rule_alerts)
    elif llm_alert is None or (consistency and rejects(route, llm_alert)):
        chosen = []
    else:
        chosen = [llm_alert]
    return [_stamped(alert, route) for alert in chosen]
