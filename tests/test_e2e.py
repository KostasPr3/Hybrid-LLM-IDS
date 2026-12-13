"""End-to-end: a real lab capture, through the extractor, the engine and the filter.

Every other test builds its packets in memory, which proves the logic but not
that the logic matches real traffic. This one replays a capture recorded on
the Defender during an actual nmap run in the isolated lab, so it also checks
the thing no synthetic packet can: that the pipeline finds a real scan.

The fixture is committed on purpose, but it is recorded by hand - see
docs/specs/phase-2a-detection.md section 6. Until it exists this test skips.
"""

import json
from pathlib import Path

import pytest
from scapy.layers.inet import IP
from scapy.utils import PcapReader

from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import AlertFilter
from ptyxiaki.features.extractor import extract_windows

FIXTURE = Path(__file__).parent / "fixtures" / "portscan_lab.pcap"
ATTACKER_IP = "192.168.56.10"
WINDOW = 2.0


@pytest.fixture(scope="module")
def capture_path() -> Path:
    if not FIXTURE.exists():
        pytest.skip(
            f"missing {FIXTURE.relative_to(Path.cwd()) if FIXTURE.is_relative_to(Path.cwd()) else FIXTURE}: "
            "record a port scan in the lab and save it there, see docs/specs/phase-2a-detection.md section 6"
        )
    return FIXTURE


def test_a_real_port_scan_capture_produces_a_port_scan_alert(capture_path):
    engine = RuleEngine(load_rules(), WINDOW)
    # No whitelist or protected hosts here: the point is what the rules see, not
    # what we choose to ignore.
    alert_filter = AlertFilter(whitelist=set(), protected_hosts=set())

    with PcapReader(str(capture_path)) as packets:
        alerts = [
            alert
            for record in extract_windows(packets, WINDOW)
            for alert in alert_filter.apply(engine.evaluate(record))
        ]

    port_scans = [alert for alert in alerts if alert.attack_type == "PORT_SCAN"]
    assert port_scans, f"no PORT_SCAN alert from {capture_path.name}; alerts: {[a.attack_type for a in alerts]}"
    assert any(alert.src_ip == ATTACKER_IP for alert in port_scans)
    # A scan is many unanswered SYNs too; the SYN flood port cap keeps it single-labelled.
    assert not [alert for alert in alerts if alert.attack_type == "SYN_FLOOD"]

    # Every alert must name a host that really sent packets in the capture.
    with PcapReader(str(capture_path)) as packets:
        sources = {packet[IP].src for packet in packets if packet.haslayer(IP)}
    assert {alert.src_ip for alert in alerts} <= sources

    # And every alert must survive the round trip the CLI does.
    for alert in alerts:
        assert json.loads(alert.to_json())["rule"]
