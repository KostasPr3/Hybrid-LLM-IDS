"""Tests for the four Phase 2A baseline rules, and what every rule shares.

Every record here comes out of the real extractor (see tests/helpers.py), so
a change to the feature names or shapes breaks these tests instead of quietly
turning a rule into a no-op.
"""

import json

import pytest
from helpers import (
    http_flood_packets,
    icmp_packet,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
    udp_packet,
)

from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.base import RuleLoadError
from ptyxiaki.detect.rules.icmp_flood import IcmpFloodRule
from ptyxiaki.detect.rules.port_scan import PortScanRule
from ptyxiaki.detect.rules.syn_flood import SynFloodRule
from ptyxiaki.detect.rules.udp_flood import UdpFloodRule

WINDOW = 2.0


def only_record(packets) -> dict:
    """The single record such a packet burst produces (one source, one window)."""
    records = records_for(packets, WINDOW)
    assert len(records) == 1
    return records[0]


def scan_record(port_count: int) -> dict:
    return only_record([tcp_packet(0.1 + i * 0.001, dport=1 + i) for i in range(port_count)])


def syn_record(syn_count: int, ack_count: int = 0) -> dict:
    packets = [tcp_packet(0.1 + i * 0.001, dport=80, flags="S") for i in range(syn_count)]
    packets += [tcp_packet(1.0 + i * 0.001, dport=80, flags="A") for i in range(ack_count)]
    return only_record(packets)


def udp_record(packet_count: int) -> dict:
    return only_record([udp_packet(0.1 + i * 0.001, dport=53) for i in range(packet_count)])


def icmp_record(packet_count: int) -> dict:
    return only_record([icmp_packet(0.1 + i * 0.001) for i in range(packet_count)])


def test_port_scan_fires_at_the_threshold():
    result = PortScanRule().evaluate(scan_record(20))

    assert result.fired
    assert result.attack_type == "PORT_SCAN"
    assert result.confidence == 0.5  # exactly at the threshold
    assert result.evidence["unique_ports"] == 20
    assert "20 distinct destination ports" in result.description


def test_port_scan_stays_quiet_just_below_the_threshold():
    assert not PortScanRule().evaluate(scan_record(19)).fired


def test_port_scan_confidence_reaches_one_at_double_the_threshold():
    assert PortScanRule().evaluate(scan_record(40)).confidence == 1.0


def test_syn_flood_fires_on_many_unanswered_syns():
    result = SynFloodRule().evaluate(syn_record(200))

    assert result.fired
    assert result.attack_type == "SYN_FLOOD"
    assert result.evidence["syn_count"] == 200
    assert result.evidence["ack_count"] == 0


def test_syn_flood_stays_quiet_just_below_the_count_threshold():
    assert not SynFloodRule().evaluate(syn_record(199)).fired


def test_syn_flood_stays_quiet_when_the_syns_are_answered():
    """Volume without the imbalance is a busy server, not a flood."""
    record = syn_record(200, ack_count=60)  # 3.3 SYN per ACK, under the 5.0 threshold

    assert record["features"]["syn_count"] == 200
    assert not SynFloodRule().evaluate(record).fired


def test_syn_flood_stays_quiet_on_a_fast_syn_scan():
    """Many unanswered SYNs across many ports is a scan, not a flood."""
    record = only_record(
        [tcp_packet(0.1 + i * 0.001, dport=1 + i, flags="S") for i in range(200)]
    )

    assert record["features"]["syn_count"] == 200
    assert not SynFloodRule().evaluate(record).fired
    assert PortScanRule().evaluate(record).fired


def spread_record(syn_count: int, port_count: int) -> dict:
    """A SYN flood cycling over `port_count` destination ports."""
    packets = [
        tcp_packet(0.1 + i * 0.001, dport=80 + i % port_count, flags="S") for i in range(syn_count)
    ]
    return only_record(packets)


@pytest.mark.parametrize("port_count", [1, 10, 11, 15, 19, 20, 40])
def test_syn_flood_fires_on_a_flood_spread_over_several_ports(port_count):
    """Spec section 11: the old port cap (10) missed a flood over 11-19 ports.
    At 200 SYN, 40 ports is exactly 5.0 SYN per port - the threshold."""
    record = spread_record(200, port_count)

    assert record["features"]["unique_ports"] == port_count
    assert SynFloodRule().evaluate(record).fired


def test_syn_flood_stays_quiet_just_below_the_syn_per_port_threshold():
    record = spread_record(200, 41)  # 4.9 SYN per port

    assert not SynFloodRule().evaluate(record).fired


def test_a_syn_flood_over_twenty_ports_is_also_a_port_scan():
    """The double label that remains: breadth trips port_scan, density syn_flood."""
    record = spread_record(400, 20)

    assert SynFloodRule().evaluate(record).fired
    assert PortScanRule().evaluate(record).fired


def test_syn_flood_evidence_reports_the_syn_per_port():
    result = SynFloodRule().evaluate(spread_record(300, 15))

    assert result.evidence["syn_per_port"] == 20.0
    assert result.evidence["min_syn_per_port"] == 5.0
    assert "20.0 SYN per port over 15 ports" in result.description


def test_udp_flood_fires_at_the_rate_threshold():
    result = UdpFloodRule().evaluate(udp_record(400))  # 400 packets / 2 s = 200 packets/s

    assert result.fired
    assert result.attack_type == "UDP_FLOOD"
    assert result.evidence["packets_per_second"] == 200.0


def test_udp_flood_stays_quiet_just_below_the_rate_threshold():
    assert not UdpFloodRule().evaluate(udp_record(398)).fired


def test_icmp_flood_fires_at_the_rate_threshold():
    result = IcmpFloodRule().evaluate(icmp_record(200))  # 200 packets / 2 s = 100 packets/s

    assert result.fired
    assert result.attack_type == "ICMP_FLOOD"


def test_icmp_flood_stays_quiet_just_below_the_rate_threshold():
    assert not IcmpFloodRule().evaluate(icmp_record(198)).fired


def test_a_rate_rule_cannot_decide_without_a_usable_window():
    """Rules must not invent a rate when the record's window is unusable.

    Removing features.window_seconds falls back to the timestamps, and those
    are then made unusable too - the shape of a record written before that
    key existed and hand-edited since.
    """
    record = udp_record(400)
    del record["features"]["window_seconds"]
    record["window_end"] = record["ts"]

    assert not UdpFloodRule().evaluate(record).fired


def test_a_count_rule_also_abstains_without_a_usable_window():
    """Its evidence and description quote the window length, so a 0.0 s window
    would ship a confident alert around a number known to be wrong."""
    record = scan_record(60)
    del record["features"]["window_seconds"]
    record["window_end"] = record["ts"]

    assert not PortScanRule().evaluate(record).fired

    flood = syn_record(200)
    del flood["features"]["window_seconds"]
    flood["window_end"] = "not-a-time"
    assert not SynFloodRule().evaluate(flood).fired


def test_a_rate_rule_falls_back_to_the_timestamps_for_an_older_record():
    record = udp_record(400)
    del record["features"]["window_seconds"]

    result = UdpFloodRule().evaluate(record)

    assert result.fired
    assert result.evidence["packets_per_second"] == 200.0


def loud_record() -> dict:
    """One window of traffic loud enough to trip every baseline rule but syn_flood.

    Built from real packets, like every other record in this file: a
    hand-written dict here would keep passing even if the extractor renamed a
    feature and every rule quietly became a no-op. syn_flood is left out on
    purpose: the 400 SYNs here are one per port, a scan, not a flood.
    """
    packets = [tcp_packet(0.1 + i * 0.001, dport=1 + i, flags="S") for i in range(400)]
    packets += [udp_packet(0.6 + i * 0.001, dport=53) for i in range(400)]
    packets += [icmp_packet(1.2 + i * 0.001) for i in range(200)]
    return only_record(packets)


@pytest.mark.parametrize("rule", load_rules(), ids=lambda rule: rule.name)
def test_every_rule_produces_json_serializable_evidence(rule):
    """evidence feeds the dashboard and the Phase 3 LLM prompt, so it must
    survive json.dumps - no sets, no Scapy objects."""
    special = {
        "syn_flood": lambda: syn_record(400),
        "http_flood": lambda: only_record(http_flood_packets(0.1, 200, 1.8)),
        "ssh_bruteforce": lambda: records_for(ssh_bruteforce_packets(0.1, 30, 1.0))[-1],
    }
    record = special.get(rule.name, loud_record)()
    result = rule.evaluate(record)

    assert result.fired, "this worst case should trip the rule"
    json.dumps(result.evidence)


def test_discovery_finds_exactly_the_baseline_rules():
    assert [rule.name for rule in load_rules()] == [
        "http_flood",
        "icmp_flood",
        "port_scan",
        "ssh_bruteforce",
        "syn_flood",
        "udp_flood",
    ]


@pytest.mark.parametrize(
    ("rule_class", "thresholds", "expected"),
    [
        (PortScanRule, {"min_unique_ports": 0}, "between 1 and 65535"),
        (PortScanRule, {"min_unique_ports": 70000}, "between 1 and 65535"),
        (SynFloodRule, {"min_syn": 0}, "min_syn must be at least 1"),
        (SynFloodRule, {"min_syn_ack": 0}, "min_syn_ack must be greater than 0"),
        (SynFloodRule, {"min_syn_per_port": 0}, "min_syn_per_port must be greater than 0"),
        (UdpFloodRule, {"min_udp_rate": 0.4}, "at most one packet"),
        # The exact boundary: 0.5 * 2 s == 1 packet, which one packet reaches.
        (UdpFloodRule, {"min_udp_rate": 0.5}, "at most one packet"),
        (IcmpFloodRule, {"min_icmp_rate": -1}, "must be greater than 0"),
    ],
)
def test_check_config_rejects_impossible_thresholds(rule_class, thresholds, expected):
    problems = rule_class(thresholds).check_config(WINDOW)

    assert len(problems) == 1
    assert expected in problems[0]


def test_check_config_accepts_the_defaults():
    assert all(rule.check_config(WINDOW) == [] for rule in load_rules())


def test_a_typo_in_a_threshold_name_is_refused():
    with pytest.raises(RuleLoadError, match="unknown threshold"):
        load_rules({"port_scan": {"min_uniqe_ports": 5}})
