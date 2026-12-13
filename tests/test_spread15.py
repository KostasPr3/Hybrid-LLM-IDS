"""The spec section 11 boundary against a real lab capture.

tests/fixtures/spread15_lab.jsonl is the extractor output of
`syn_flood.sh --spread 15`: a hping3 SYN flood from the Attacker
(192.168.56.10) cycling over ports 1..15 of the Victim (192.168.56.20). Under
the old port cap (max_unique_ports=10) it raised no alert at all, although the
full windows carry 492-959 SYN. The SYN-per-port split (32.8-63.9 here, against
1.0 for a scan) must label it a SYN flood, and nothing else.
"""

import json
from pathlib import Path

import pytest

from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import AlertFilter

FIXTURE = Path(__file__).parent / "fixtures" / "spread15_lab.jsonl"
ATTACKER_IP = "192.168.56.10"
VICTIM_IP = "192.168.56.20"
WINDOW = 2.0


def _records() -> list[dict]:
    if not FIXTURE.exists():
        pytest.skip(f"missing {FIXTURE.name}: copy it from the spread15 lab capture")
    with FIXTURE.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def test_a_syn_flood_over_fifteen_ports_is_a_syn_flood():
    engine = RuleEngine(load_rules(), WINDOW)
    candidates = [alert for record in _records() for alert in engine.evaluate(record)]
    attacker = [alert for alert in candidates if alert.src_ip == ATTACKER_IP]

    # Every full flood window (492, 933 and 959 SYN) fires; the 76-SYN ramp
    # window stays under min_syn.
    assert sorted(alert.evidence["syn_count"] for alert in attacker) == [492, 933, 959]
    assert {alert.attack_type for alert in attacker} == {"SYN_FLOOD"}


def test_the_spread15_run_emits_only_the_attackers_syn_flood():
    """With the default filter the Victim's RST/ACK replies (port_scan on 30-45
    ports) are dropped, and one SYN_FLOOD survives the cooldown."""
    engine = RuleEngine(load_rules(), WINDOW)
    alert_filter = AlertFilter(min_confidence=0.3, whitelist=set())
    emitted = [
        alert for record in _records() for alert in alert_filter.apply(engine.evaluate(record))
    ]

    assert [(alert.attack_type, alert.src_ip) for alert in emitted] == [("SYN_FLOOD", ATTACKER_IP)]
    assert alert_filter.stats["alerts_protected"] == 3
