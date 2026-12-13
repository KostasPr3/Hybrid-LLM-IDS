"""Protected-host suppression against the real reply-traffic captures.

Two lab captures exposed reply-traffic false positives (written up in
experiments/calibration-2026-09-27.md): during a SYN flood the Victim's
RST/ACK replies fan out over the attacker's randomised source ports, so
port_scan fired on the Victim (192.168.56.20); during an ICMP flood the
Victim's echo replies crossed icmp_flood. Marking the Victim a protected host
drops both, while the real attacker's alerts are untouched - and a SYN flood
spoofed from the Victim's address still fires, since it cannot be a reply.

The fixtures are the real extractor JSONL from those captures (the same records
the live detector would have produced), fed through the engine and the filter -
so this exercises the actual reply records, not a hand-built approximation.
"""

import json
from pathlib import Path

import pytest

from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import AlertFilter

FIXTURES = Path(__file__).parent / "fixtures"
ATTACKER_IP = "192.168.56.10"
VICTIM_IP = "192.168.56.20"
WINDOW = 2.0


def _records(name: str) -> list[dict]:
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"missing {path.name}: copy it from a lab capture (see the module docstring)")
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _alerts(records: list[dict], protected: set[str]) -> list:
    """Every alert the pipeline emits, with the whitelist off so the only
    suppression under test is the protected-host set."""
    engine = RuleEngine(load_rules(), WINDOW)
    alert_filter = AlertFilter(min_confidence=0.5, whitelist=set(), protected_hosts=protected)
    return [alert for record in records for alert in alert_filter.apply(engine.evaluate(record))]


def test_syn_flood_victim_replies_do_not_trip_port_scan_when_protected():
    records = _records("syn_flood_lab.jsonl")

    # Control: with no protection the Victim IS mislabelled a port scanner -
    # this is the false positive the feature exists to remove.
    raw = _alerts(records, protected=set())
    assert any(a.attack_type == "PORT_SCAN" and a.src_ip == VICTIM_IP for a in raw), (
        "fixture should reproduce the victim-reply false positive"
    )

    # Protected: no alert of any kind names the Victim as the source.
    protected = _alerts(records, protected={VICTIM_IP})
    assert not any(a.src_ip == VICTIM_IP for a in protected)
    # And the real attacker still fires SYN_FLOOD - protecting the Victim does
    # not blind the detector to the attack aimed at it.
    assert any(a.attack_type == "SYN_FLOOD" and a.src_ip == ATTACKER_IP for a in protected)


def test_icmp_flood_victim_replies_do_not_trip_icmp_flood_when_protected():
    records = _records("icmp_flood_lab.jsonl")

    raw = _alerts(records, protected=set())
    assert any(a.attack_type == "ICMP_FLOOD" and a.src_ip == VICTIM_IP for a in raw), (
        "fixture should reproduce the victim-reply false positive"
    )

    protected = _alerts(records, protected={VICTIM_IP})
    assert not any(a.src_ip == VICTIM_IP for a in protected)
    assert any(a.attack_type == "ICMP_FLOOD" and a.src_ip == ATTACKER_IP for a in protected)


def test_a_syn_flood_spoofed_from_the_victim_still_fires_when_protected():
    """hping3 -a 192.168.56.20: the attacker's real flood records, relabelled
    with the Victim as the source. Protection must not hide it - the Victim's
    genuine replies carry no SYN (syn_count 0), so SYN_FLOOD from it is never
    reply traffic."""
    records = _records("syn_flood_lab.jsonl")
    spoofed = [
        {**record, "src_ip": VICTIM_IP} for record in records if record["src_ip"] == ATTACKER_IP
    ]

    alerts = _alerts(spoofed, protected={VICTIM_IP})
    assert any(a.attack_type == "SYN_FLOOD" and a.src_ip == VICTIM_IP for a in alerts)
