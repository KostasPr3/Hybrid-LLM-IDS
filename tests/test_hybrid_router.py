"""Phase 4A A1: the frozen zone file (H2) and the three-zone router (H1, H3).

Records come from the real extractor (helpers.records_for), as in the rule
tests, so a zone value cannot silently detach from the feature the rule reads.
"""

import json
import shutil

import pytest
from helpers import (
    ATTACKER_IP,
    DEFENDER_IP,
    INNOCENT_IP,
    VICTIM_IP,
    http_flood_packets,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
)

from ptyxiaki.detect.hybrid import zones as zones_module
from ptyxiaki.detect.hybrid.router import (
    CLEAR_ATTACK,
    CLEAR_BENIGN,
    CONFIRM,
    ESCALATE,
    Route,
    Router,
    hybrid_alerts,
    rejects,
)
from ptyxiaki.detect.hybrid.zones import (
    FROZEN_ZONES_SHA256,
    ZONES_PATH,
    ZonesError,
    ZonesNotFrozen,
    check_frozen_for_evaluation,
    load_zones,
)
from ptyxiaki.detect.llm.detector import decision_alert
from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.engine import RuleEngine

WINDOW = 2.0


@pytest.fixture(scope="module")
def zones():
    return load_zones()


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(load_rules(), window_seconds=WINDOW)


@pytest.fixture(scope="module")
def router(zones):
    return Router(zones, load_rules())


def _attacker_record(packets, value_of=None, expected=None) -> dict:
    """The attacker's record with the largest zone value (the window that holds the burst)."""
    records = [r for r in records_for(packets) if r["src_ip"] == ATTACKER_IP]
    record = max(records, key=value_of) if value_of else records[0]
    if expected is not None:
        assert value_of(record) == expected, "test setup: the burst did not land in one window"
    return record


def ssh_record(attempts: int) -> dict:
    # All sessions inside one 2 s window, so the 60 s memory holds exactly `attempts`.
    return _attacker_record(ssh_bruteforce_packets(100.05, attempts, 1.5 / max(attempts, 1)),
                            zones_module.ZONE_VALUES["ssh_bruteforce"], attempts)


def http_record(rate: float) -> dict:
    requests = int(rate * WINDOW)
    return _attacker_record(http_flood_packets(100.05, requests, 1.8, keepalive=True),
                            zones_module.ZONE_VALUES["http_flood"], rate)


def _route(router, engine, record) -> Route:
    return router.route(record, engine.evaluate(record))


# --- the frozen zone file (H2) -------------------------------------------------------------------

def test_zones_file_is_frozen(zones):
    assert zones.sha256 == FROZEN_ZONES_SHA256 == "81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc"
    document = json.loads(ZONES_PATH.read_text(encoding="utf-8"))
    assert document["status"] == "frozen" and document["frozen"] == "2026-10-26"
    bounds = {name: (z.escalate_min, z.threshold, z.confirm_max) for name, z in zones.zones.items()}
    assert bounds == {"ssh_bruteforce": (3, 9, 12), "http_flood": (45, 78, 98)}


def test_zone_thresholds_are_the_rules_thresholds(zones):
    zones_module.check_rule_thresholds(zones, load_rules())
    with pytest.raises(ZonesError, match="not the rule's min_attempts 10"):
        zones_module.check_rule_thresholds(zones, load_rules({"ssh_bruteforce": {"min_attempts": 10}}))
    with pytest.raises(ZonesError, match="port 2222"):
        Router(zones, load_rules({"ssh_bruteforce": {"port": 2222}}))


def test_an_evaluation_input_needs_the_frozen_zones(tmp_path, zones):
    check_frozen_for_evaluation("eval-03.parquet", zones)
    check_frozen_for_evaluation("ssh_bruteforce_t4.pcap", zones)
    changed = tmp_path / "hybrid-zones.json"
    changed.write_text(ZONES_PATH.read_text(encoding="utf-8").replace('"escalate_min": 45', '"escalate_min": 44'),
                       encoding="utf-8", newline="\n")
    other = load_zones(changed)
    assert other.sha256 != FROZEN_ZONES_SHA256
    check_frozen_for_evaluation("ssh_bruteforce_t4.pcap", other)  # calibration / lab: any zones
    for name in ("eval-03.parquet", "data/evaluation/eval-01.labelled.jsonl", "eval-01.pcap"):
        with pytest.raises(ZonesNotFrozen, match="frozen zone file 81cb65316363"):
            check_frozen_for_evaluation(name, other)


def test_the_hash_is_of_the_file_bytes(tmp_path):
    copy = tmp_path / "zones.json"
    shutil.copyfile(ZONES_PATH, copy)
    assert load_zones(copy).sha256 == FROZEN_ZONES_SHA256
    copy.write_bytes(ZONES_PATH.read_bytes().replace(b"\n", b"\r\n"))
    assert load_zones(copy).sha256 != FROZEN_ZONES_SHA256


@pytest.mark.parametrize("entry, message", [
    ({"escalate_min": 9, "threshold": 9, "confirm_max": 12}, "escalate_min < threshold < confirm_max"),
    ({"escalate_min": 3, "threshold": 9, "confirm_max": 9}, "escalate_min < threshold < confirm_max"),
    ({"escalate_min": 0, "threshold": 9, "confirm_max": 12}, "0 < escalate_min"),
    ({"escalate_min": "3", "threshold": 9, "confirm_max": 12}, "must be a number"),
    ({"escalate_min": True, "threshold": 9, "confirm_max": 12}, "must be a number"),
    ({"threshold": 9, "confirm_max": 12}, "must be a number"),
])
def test_a_malformed_zone_is_refused(tmp_path, entry, message):
    path = tmp_path / "zones.json"
    path.write_text(json.dumps({"zones": {"ssh_bruteforce": entry}}), encoding="utf-8")
    with pytest.raises(ZonesError, match=message):
        load_zones(path)


def test_a_zone_for_an_unknown_rule_is_refused(tmp_path):
    path = tmp_path / "zones.json"
    path.write_text(json.dumps({"zones": {"syn_flood": {"escalate_min": 1, "threshold": 2, "confirm_max": 3}}}),
                    encoding="utf-8")
    with pytest.raises(ZonesError, match="no zone value is defined for rule 'syn_flood'"):
        load_zones(path)
    with pytest.raises(ZonesError, match="cannot read"):
        load_zones(tmp_path / "missing.json")


# --- zone bounds (H1) ----------------------------------------------------------------------------

@pytest.mark.parametrize("attempts, route", [
    (1, CLEAR_BENIGN), (2, CLEAR_BENIGN), (3, ESCALATE), (8, ESCALATE),
    (9, CONFIRM), (11, CONFIRM), (12, CLEAR_ATTACK), (14, CLEAR_ATTACK),
])
def test_ssh_zone_bounds(router, engine, attempts, route):
    decision = _route(router, engine, ssh_record(attempts))
    assert decision.route == route
    if route != CLEAR_BENIGN:
        assert decision.reason.startswith(f"ssh_bruteforce={attempts}")


@pytest.mark.parametrize("rate, route", [
    (20, CLEAR_BENIGN), (44.5, CLEAR_BENIGN), (45, ESCALATE), (77.5, ESCALATE),
    (78, CONFIRM), (97.5, CONFIRM), (98, CLEAR_ATTACK), (150, CLEAR_ATTACK),
])
def test_http_zone_bounds(router, engine, rate, route):
    decision = _route(router, engine, http_record(rate))
    assert decision.route == route
    if route != CLEAR_BENIGN:
        assert decision.reason.startswith(f"http_flood={rate:g}")


def test_reasons_name_the_band(router, engine):
    assert _route(router, engine, ssh_record(5)).reason == "ssh_bruteforce=5 in [3, 9)"
    assert _route(router, engine, ssh_record(10)).reason == "ssh_bruteforce=10 in [9, 12)"
    assert _route(router, engine, ssh_record(13)).reason == "ssh_bruteforce=13 >= 12"
    assert _route(router, engine, http_record(50)).reason == "http_flood=50 in [45, 78)"


def test_a_rule_without_a_zone_is_clear_attack(router, engine):
    flood = [tcp_packet(100.0 + i * 0.001, dst=VICTIM_IP, dport=80, sport=10000 + i, flags="S") for i in range(1500)]
    record = _attacker_record(flood)
    alerts = engine.evaluate(record)
    assert {alert.rule for alert in alerts} == {"syn_flood"}
    assert router.route(record, alerts) == Route(CLEAR_ATTACK, "syn_flood fired (no zone)")


def test_a_clear_hit_wins_over_a_confirm_hit(router, engine):
    record = ssh_record(10)
    alerts = engine.evaluate(record)
    other = {"rule": "port_scan"}
    assert router.route(record, alerts).route == CONFIRM
    assert router.route(record, [*alerts, other]).route == CLEAR_ATTACK


def test_confirm_beats_escalate(router, engine):
    # SSH in CONFIRM and HTTP in ESCALATE on the same record: a rule fired, so it is CONFIRM.
    record = ssh_record(10)
    record = {**record, "features": {**record["features"], "http_requests": 100}}
    assert _route(router, engine, record).route == CONFIRM


# --- H3: trusted sources never go to the LLM -----------------------------------------------------

@pytest.mark.parametrize("src", [VICTIM_IP, DEFENDER_IP, "192.168.56.1"])
@pytest.mark.parametrize("attempts", [5, 10])
def test_a_trusted_source_never_goes_to_the_llm(router, engine, src, attempts):
    record = {**ssh_record(attempts), "src_ip": src}
    decision = _route(router, engine, record)
    assert not decision.to_llm
    assert decision.route == (CLEAR_ATTACK if attempts >= 9 else CLEAR_BENIGN)
    assert decision.reason.startswith("trusted source (H3)")


def test_the_client_is_routed_like_the_attacker(router, engine):
    record = {**ssh_record(5), "src_ip": INNOCENT_IP}
    assert _route(router, engine, record).route == ESCALATE


# --- determinism ---------------------------------------------------------------------------------

def test_routing_is_deterministic_and_order_free(zones, engine):
    records = [ssh_record(n) for n in (2, 5, 10, 13)] + [http_record(r) for r in (30, 50, 80, 120)]
    first = [Router(zones, load_rules()).route(r, engine.evaluate(r)) for r in records]
    again = Router(zones, load_rules())
    backwards = [again.route(r, engine.evaluate(r)) for r in reversed(records)]
    assert first == list(reversed(backwards))
    assert [d.route for d in first] == [CLEAR_BENIGN, ESCALATE, CONFIRM, CLEAR_ATTACK,
                                        CLEAR_BENIGN, ESCALATE, CONFIRM, CLEAR_ATTACK]


# --- joining the decision ------------------------------------------------------------------------

def test_hybrid_alerts_take_the_rules_or_the_llm(router, engine):
    record = ssh_record(10)
    rule_alerts = engine.evaluate(record)
    llm = decision_alert(record, "SSH_BRUTEFORCE", 0.9, "repeated logins", model="m")
    confirm = router.route(record, rule_alerts)
    joined = hybrid_alerts(confirm, rule_alerts, llm)
    assert [a.evidence["detector"] for a in joined] == ["llm"]
    assert joined[0].evidence["route"] == CONFIRM
    assert joined[0].evidence["route_reason"] == "ssh_bruteforce=10 in [9, 12)"
    assert hybrid_alerts(confirm, rule_alerts, None) == []  # the LLM said BENIGN: the rule hit is rejected

    clear = Route(CLEAR_ATTACK, "ssh_bruteforce=13 >= 12")
    joined = hybrid_alerts(clear, rule_alerts, llm)
    assert [a.rule for a in joined] == ["ssh_bruteforce"]
    assert joined[0].evidence["route"] == CLEAR_ATTACK
    assert "detector" not in joined[0].evidence
    assert hybrid_alerts(Route(CLEAR_BENIGN, ""), [], llm) == []


# --- H1b: zone consistency (2026-10-30) ----------------------------------------------------------

def _both(router, engine, ssh: int, http_rate: float) -> tuple[dict, Route]:
    """A record with both zone values set, so the router sees the two zones at once."""
    record = ssh_record(ssh)
    web = http_record(http_rate)
    record = {**record, "features": {**record["features"], "http_requests": web["features"]["http_requests"]}}
    return record, router.route(record, engine.evaluate(record))


def test_a_route_carries_every_zone_that_holds_the_record(router, engine):
    assert _route(router, engine, ssh_record(5)).zones == ("ssh_bruteforce",)
    assert _route(router, engine, ssh_record(10)).zones == ("ssh_bruteforce",)       # CONFIRM
    assert _route(router, engine, http_record(50)).zones == ("http_flood",)
    assert _route(router, engine, ssh_record(13)).zones == ()                         # CLEAR_ATTACK
    assert _route(router, engine, ssh_record(2)).zones == ()                          # CLEAR_BENIGN
    # ESCALATE in both bands: the reason names the first zone checked, the zones name both.
    _, route = _both(router, engine, 5, 50)
    assert route.route == ESCALATE and route.reason.startswith("http_flood=")
    assert route.zones == ("http_flood", "ssh_bruteforce")
    # CONFIRM by one rule, the other value in its ESCALATE band: both zones.
    _, route = _both(router, engine, 10, 50)
    assert route.route == CONFIRM and route.zones == ("http_flood", "ssh_bruteforce")


@pytest.mark.parametrize("ssh, rate, answer, kept", [
    (5, 0, "SSH_BRUTEFORCE", True),
    (5, 0, "HTTP_FLOOD", False),       # the E7 case: SSH zone, web answer
    (10, 0, "PORT_SCAN", False),       # CONFIRM: only the zone's class confirms
    (0, 50, "HTTP_FLOOD", True),
    (0, 50, "SSH_BRUTEFORCE", False),
    (5, 50, "SSH_BRUTEFORCE", True),   # both zones: either class
    (5, 50, "HTTP_FLOOD", True),
])
def test_h1b_keeps_only_an_answer_of_the_windows_zones(router, engine, ssh, rate, answer, kept):
    if rate:
        record, route = _both(router, engine, ssh, rate) if ssh else (http_record(rate), None)
        route = route or router.route(record, engine.evaluate(record))
    else:
        record = ssh_record(ssh)
        route = router.route(record, engine.evaluate(record))
    assert route.to_llm
    llm = decision_alert(record, answer, 0.9, "r", model="m")
    joined = hybrid_alerts(route, engine.evaluate(record), llm)
    assert rejects(route, llm) is not kept
    assert [a.attack_type for a in joined] == ([answer] if kept else [])
    # The original H1 (the ablation) keeps every answer.
    h1 = hybrid_alerts(route, engine.evaluate(record), llm, consistency=False)
    assert [a.attack_type for a in h1] == [answer]
    assert h1[0].evidence["route_zones"] == list(route.zones)
    assert not rejects(route, None)  # a BENIGN answer is never "rejected"


# --- review 2026-11-02: the trusted set always holds the firewall's floor -----------------------

@pytest.mark.parametrize("src", [VICTIM_IP, DEFENDER_IP, "192.168.56.1"])
def test_the_trusted_set_always_holds_the_never_block_floor(zones, engine, src):
    from ptyxiaki.mitigate.firewall import DEFAULT_NEVER_BLOCK

    # As with `--whitelist '' --protected-hosts ''`: the CLI can add to the floor, never remove from it.
    router = Router(zones, load_rules(), trusted=set())
    assert DEFAULT_NEVER_BLOCK <= router.trusted
    assert not _route(router, engine, {**ssh_record(5), "src_ip": src}).to_llm


def test_cli_trusted_hosts_add_to_the_floor(zones, engine):
    from ptyxiaki.mitigate.firewall import DEFAULT_NEVER_BLOCK

    router = Router(zones, load_rules(), trusted={"192.168.56.77"})
    assert router.trusted == DEFAULT_NEVER_BLOCK | {"192.168.56.77"}
    assert not _route(router, engine, {**ssh_record(5), "src_ip": "192.168.56.77"}).to_llm


# --- amendment of 2026-11-02: an undecided CONFIRM keeps the rule's decision ---------------------

def test_an_undecided_confirm_keeps_the_rule_decision(router, engine):
    record = ssh_record(10)
    rule_alerts = engine.evaluate(record)
    confirm = router.route(record, rule_alerts)
    assert confirm.route == CONFIRM
    joined = hybrid_alerts(confirm, rule_alerts, None, undecided=True)
    assert [a.rule for a in joined] == ["ssh_bruteforce"]
    assert "detector" not in joined[0].evidence  # the rule's own alert
    assert joined[0].evidence["route"] == CONFIRM
    assert joined[0].evidence["confirm_fallback_rule"] is True


def test_an_undecided_escalate_stays_benign(router, engine):
    record = ssh_record(5)
    escalate = router.route(record, engine.evaluate(record))
    assert escalate.route == ESCALATE
    assert hybrid_alerts(escalate, [], None, undecided=True) == []


def test_a_decided_confirm_carries_no_fallback_mark(router, engine):
    record = ssh_record(10)
    rule_alerts = engine.evaluate(record)
    confirm = router.route(record, rule_alerts)
    llm = decision_alert(record, "SSH_BRUTEFORCE", 0.9, "repeated logins", model="m")
    assert all("confirm_fallback_rule" not in a.evidence for a in hybrid_alerts(confirm, rule_alerts, llm))
    assert hybrid_alerts(confirm, rule_alerts, None) == []  # a real BENIGN answer still rejects the rule hit


def test_the_never_block_floor_lives_in_the_rules_filters():
    """Review of 2026-11-02 #7: the pure router must not load the mitigation stack for one constant."""
    import subprocess
    import sys

    from ptyxiaki.detect.rules import filters
    from ptyxiaki.mitigate import firewall

    assert firewall.DEFAULT_NEVER_BLOCK is filters.DEFAULT_NEVER_BLOCK
    assert filters.DEFAULT_NEVER_BLOCK == {"192.168.56.1", "192.168.56.20", "192.168.56.30"}
    code = ("import sys, ptyxiaki.detect.hybrid.router; "
            "print(sorted(m for m in sys.modules if m.startswith('ptyxiaki.mitigate')))")
    loaded = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert loaded == "[]"
