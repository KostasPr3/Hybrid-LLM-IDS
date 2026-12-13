"""Tests for features/extractor.py: windowing, the live tick/flush path, and
a golden regression on the record shape."""

import json
from pathlib import Path

from helpers import (
    ATTACKER_IP,
    MAC_A,
    MAC_B,
    arp_packet,
    golden_packets,
    icmp_packet,
    on_wire,
    records_for,
    tcp_packet,
    udp_packet,
)
from scapy.utils import PcapReader, wrpcap

from ptyxiaki.detect.rules.__main__ import read_jsonl
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.features.extractor import WindowAggregator, extract_windows, extract_windows_live

GOLDEN_PATH = Path(__file__).parent / "data" / "extractor_golden.json"
WINDOW = 2.0


def test_extract_windows_matches_golden_output():
    """Pin the exact JSON the PCAP path produces.

    Phase 2A refactors the extractor and adds feature keys. The offline record
    shape must not drift while that happens, because the labeled dataset and
    every rule read it, so this test compares against a stored file.
    Regenerate it deliberately, never to make the test pass:
    `python tests/data/regenerate_golden.py`.
    """
    expected = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert records_for(golden_packets()) == expected


def test_packets_either_side_of_a_boundary_make_two_records():
    records = records_for([tcp_packet(0.1), tcp_packet(2.1)], WINDOW)
    assert [r["ts"] for r in records] == ["1970-01-01T00:00:00Z", "1970-01-01T00:00:02Z"]
    assert all(r["features"]["packet_count"] == 1 for r in records)


def test_a_source_with_no_packets_gets_no_record():
    records = records_for([udp_packet(0.1), icmp_packet(0.2)], WINDOW)
    assert [r["src_ip"] for r in records] == [ATTACKER_IP]


def test_tick_seals_only_after_the_window_end_plus_grace():
    aggregator = WindowAggregator(WINDOW, idle_grace=0.5)
    aggregator.add(tcp_packet(100.0))

    assert aggregator.tick(101.9) == []  # window still open
    assert aggregator.tick(102.4) == []  # past the end, inside the grace period

    sealed = aggregator.tick(102.5)  # end (102.0) + grace (0.5)
    assert [r["src_ip"] for r in sealed] == [ATTACKER_IP]
    assert aggregator.tick(200.0) == []  # nothing open any more


def test_tick_with_nothing_open_returns_nothing():
    assert WindowAggregator(WINDOW).tick(12345.0) == []


def test_flush_returns_the_open_window_once():
    aggregator = WindowAggregator(WINDOW)
    aggregator.add(tcp_packet(0.1))

    assert len(aggregator.flush()) == 1
    assert aggregator.flush() == []


def test_a_late_packet_folds_into_the_current_window():
    """Documents a deliberate limitation, see WindowAggregator.add.

    The t=1.9 packet belongs to window 0, but window 0 was already sealed by
    the t=2.1 packet, so it is counted in window 1 instead of reopening a
    closed window.
    """
    records = records_for([tcp_packet(0.1), tcp_packet(2.1), tcp_packet(1.9)], WINDOW)

    assert len(records) == 2
    assert records[0]["features"]["packet_count"] == 1
    assert records[1]["features"]["packet_count"] == 2


def test_extract_windows_live_seals_an_idle_window_on_a_none_tick(monkeypatch):
    """A quiet capture must still produce its last record.

    `None` is what capture_packets(idle_yield=True) yields on an empty poll.
    The clock is faked so the test neither sleeps nor depends on machine speed.
    """
    clock = {"now": 100.0}
    monkeypatch.setattr("ptyxiaki.features.extractor.time.time", lambda: clock["now"])

    def source():
        yield tcp_packet(100.0)
        clock["now"] = 102.4  # inside the grace period: too early
        yield None
        clock["now"] = 102.6  # past end + grace: seal
        yield None
        # ... and then the capture stays quiet forever, which is the point.

    records = list(extract_windows_live(source(), WINDOW, idle_grace=0.5))

    assert [r["features"]["packet_count"] for r in records] == [1]


def test_extract_windows_live_flushes_on_keyboard_interrupt(monkeypatch):
    monkeypatch.setattr("ptyxiaki.features.extractor.time.time", lambda: 100.0)

    def source():
        yield tcp_packet(100.0)
        raise KeyboardInterrupt

    records = list(extract_windows_live(source(), WINDOW))

    assert [r["src_ip"] for r in records] == [ATTACKER_IP]


def test_syn_and_ack_counts_are_reported_raw():
    packets = [tcp_packet(0.1, dport=p, flags="S") for p in range(80, 84)]
    packets.append(tcp_packet(0.5, dport=80, flags="SA"))  # counts as both SYN and ACK

    features = records_for(packets, WINDOW)[0]["features"]

    assert features["syn_count"] == 5
    assert features["ack_count"] == 1


def test_syn_ack_ratio_alone_cannot_tell_two_very_different_windows_apart():
    """Pins the _safe_ratio quirk the raw counters exist to work around.

    Four SYN with no ACK and eight SYN with two ACK both give a ratio of 4.0;
    only syn_count separates a short probe from a flood.
    """
    no_acks = records_for([tcp_packet(0.1, dport=p) for p in range(80, 84)], WINDOW)[0]["features"]

    with_acks = [tcp_packet(0.1, dport=p) for p in range(80, 88)]
    with_acks += [tcp_packet(0.5, dport=80, flags="A"), tcp_packet(0.6, dport=81, flags="A")]
    with_acks = records_for(with_acks, WINDOW)[0]["features"]

    assert no_acks["syn_ack_ratio"] == with_acks["syn_ack_ratio"] == 4.0
    assert (no_acks["syn_count"], no_acks["ack_count"]) == (4, 0)
    assert (with_acks["syn_count"], with_acks["ack_count"]) == (8, 2)


def test_a_late_packet_after_a_tick_does_not_duplicate_the_sealed_window():
    """A sealed window is never reopened.

    On the live path a packet can arrive after tick() has already sealed its
    window (kernel or queue delay over idle_grace). Reopening the window would
    emit a second record with the same ts, window_end and src_ip, which would
    then be counted twice in the dataset the thesis is built on.
    """
    aggregator = WindowAggregator(WINDOW, idle_grace=0.5)
    aggregator.add(tcp_packet(100.0))
    sealed = aggregator.tick(102.6)

    aggregator.add(tcp_packet(101.9))  # belongs to the window just sealed
    late = aggregator.flush()

    assert len(sealed) == len(late) == 1
    assert sealed[0]["ts"] != late[0]["ts"]
    assert late[0]["ts"] == sealed[0]["window_end"]  # folded forward, not reopened


def test_records_carry_the_exact_window_length():
    """Rules read this instead of subtracting two whole-second timestamps."""
    for window in (2.0, 5.0):
        record = records_for([tcp_packet(0.1)], window)[0]
        assert record["features"]["window_seconds"] == window


# --- Phase 2B.1: src_macs and ARP ------------------------------------------


def test_src_macs_come_from_an_ethernet_pcap_lowercase_and_sorted(tmp_path):
    pcap = tmp_path / "eth.pcap"
    wrpcap(str(pcap), [on_wire(tcp_packet(1000.0), "08:00:27:BB:BB:BB", 1000.0)])

    with PcapReader(str(pcap)) as packets:
        (record,) = extract_windows(packets)

    assert record["src_macs"] == [MAC_B]
    assert "src_macs" not in record["features"]


def test_two_macs_for_one_ip_in_a_window_are_both_listed_sorted():
    packets = [on_wire(tcp_packet(1000.0), MAC_B, 1000.0), on_wire(tcp_packet(1000.1), MAC_A, 1000.1)]

    (record,) = records_for(packets)

    assert record["src_macs"] == [MAC_A, MAC_B]


def test_raw_ip_packets_give_an_empty_src_macs():
    (record,) = records_for([tcp_packet(1000.0)])

    assert record["src_macs"] == []


def test_macs_do_not_leak_between_windows():
    packets = [on_wire(tcp_packet(1000.0), MAC_A, 1000.0), on_wire(tcp_packet(1002.5), MAC_B, 1002.5)]

    first, second = records_for(packets)

    assert (first["src_macs"], second["src_macs"]) == ([MAC_A], [MAC_B])


def test_arp_requests_and_replies_go_to_on_arp_and_make_no_record():
    seen = []
    packets = [
        arp_packet(1000.0, ATTACKER_IP, "08:00:27:AA:AA:AA", op=1),
        arp_packet(1000.1, "192.168.56.40", MAC_B, op=2),
        arp_packet(1000.2, "192.168.56.41", MAC_B, op=3),  # RARP: ignored
    ]

    records = list(extract_windows(packets, on_arp=lambda ip, mac: seen.append((ip, mac))))

    assert records == []
    assert seen == [(ATTACKER_IP, MAC_A), ("192.168.56.40", MAC_B)]


def test_arp_is_skipped_without_a_sink():
    assert records_for([arp_packet(1000.0, ATTACKER_IP, MAC_A)]) == []


def test_old_jsonl_without_src_macs_still_loads_and_alerts(tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "syn_flood_lab.jsonl"
    records = list(read_jsonl(str(fixture)))
    assert records and all("src_macs" not in record for record in records)

    engine = RuleEngine(load_rules(), 2.0)
    alerts = [alert for record in records for alert in engine.evaluate(record)]

    assert alerts and all(alert.src_macs == () for alert in alerts)
