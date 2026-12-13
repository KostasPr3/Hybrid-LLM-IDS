"""Phase 2C.1 extractor features: new and completed connections, HTTP requests,
and the 60 s per-source memory behind the recent_* features (spec R1, A1, A4).

Every record here comes from Scapy packets pushed through the real extractor,
like the rest of the suite.
"""

import logging

import pytest
from helpers import (
    ATTACKER_IP,
    DEFENDER_IP,
    HTTP_GET,
    VICTIM_IP,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
    tcp_payload_packet,
    tcp_session,
)

from ptyxiaki.features import extractor
from ptyxiaki.features.extractor import count_http_requests


def _by_window(records: list[dict], src: str = ATTACKER_IP) -> list[dict]:
    return [record["features"] for record in records if record["src_ip"] == src]


def _only(records: list[dict], src: str = ATTACKER_IP) -> dict:
    features = _by_window(records, src)
    assert len(features) == 1, features
    return features[0]


# --- new connections ---------------------------------------------------------


def test_a_pure_syn_is_a_new_connection_and_a_retransmission_counts_once():
    packets = [
        tcp_packet(1000.1, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1000.9, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),  # retransmitted
        tcp_packet(1001.0, dst=VICTIM_IP, dport=80, sport=50001, flags="S"),
    ]
    features = _only(records_for(packets))

    assert features["new_conns"] == 2
    assert features["new_conns_per_port"] == {"22": 1, "80": 1}


def test_a_syn_ack_is_not_a_new_connection():
    packets = [tcp_packet(1000.1, src=VICTIM_IP, dst=ATTACKER_IP, dport=50000, sport=22, flags="SA")]
    features = _only(records_for(packets), VICTIM_IP)

    assert features["new_conns"] == 0
    assert features["new_conns_per_port"] == {}


def test_the_per_port_dicts_keep_the_ten_busiest_ports_ties_to_the_lower_port():
    packets = [tcp_packet(1000.0 + i * 0.01, dport=100 - i, sport=40000 + i) for i in range(12)]
    packets += [tcp_packet(1001.0 + i * 0.01, dport=500, sport=41000 + i) for i in range(3)]
    features = _only(records_for(packets))

    assert features["new_conns"] == 15
    assert list(features["new_conns_per_port"]) == ["500", "89", "90", "91", "92", "93", "94", "95", "96", "97"]
    assert features["new_conns_per_port"]["500"] == 3


# --- completed connections ---------------------------------------------------


def test_a_full_handshake_is_a_completed_connection():
    features = _only(records_for(tcp_session(1000.1, 22, 50000)))

    assert features["completed_conns_per_port"] == {"22": 1}


def test_a_syn_answered_by_rst_is_not_completed():
    """What a SYN flood or a SYN scan leaves: the sender's kernel resets the SYN-ACK."""
    packets = [
        tcp_packet(1000.1, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1000.2, dst=VICTIM_IP, dport=22, sport=50000, flags="R"),
        tcp_packet(1000.3, dst=VICTIM_IP, dport=80, sport=50001, flags="S"),
        tcp_packet(1000.4, dst=VICTIM_IP, dport=80, sport=50001, flags="RA"),
    ]
    features = _only(records_for(packets))

    assert features["new_conns"] == 2
    assert features["completed_conns_per_port"] == {}


def test_an_ack_on_another_tuple_or_without_a_syn_completes_nothing():
    packets = [
        tcp_packet(1000.1, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1000.2, dst=VICTIM_IP, dport=22, sport=50001, flags="A"),  # other source port
        tcp_packet(1000.3, dst=DEFENDER_IP, dport=22, sport=50000, flags="A"),  # other destination
        tcp_packet(1000.4, dst=VICTIM_IP, dport=80, sport=50002, flags="A"),  # never opened
    ]
    assert _only(records_for(packets))["completed_conns_per_port"] == {}


def test_a_handshake_straddling_a_window_boundary_counts_once_in_the_ack_window():
    """A4: SYN in window [1000, 1002), ACK in [1002, 1004): completed, in the
    second window, and the later ACKs on the same connection add nothing."""
    packets = [
        tcp_packet(1001.9, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1002.1, dst=VICTIM_IP, dport=22, sport=50000, flags="A"),
        tcp_packet(1002.2, dst=VICTIM_IP, dport=22, sport=50000, flags="A"),
        tcp_packet(1004.3, dst=VICTIM_IP, dport=22, sport=50000, flags="A"),
    ]
    first, second, third = _by_window(records_for(packets))

    assert first["new_conns"] == 1 and first["completed_conns_per_port"] == {}
    assert second["completed_conns_per_port"] == {"22": 1}
    assert third["completed_conns_per_port"] == {}
    assert third["recent_completed_conns_per_port"] == {"22": 1}


def test_an_ack_two_windows_after_the_syn_does_not_complete_it():
    packets = [
        tcp_packet(1001.9, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1003.0, dst=VICTIM_IP, dport=80, sport=50001, flags="S"),  # keeps the windows contiguous
        tcp_packet(1004.1, dst=VICTIM_IP, dport=22, sport=50000, flags="A"),
    ]
    assert all(features["completed_conns_per_port"] == {} for features in _by_window(records_for(packets)))


def test_an_ack_after_a_quiet_gap_does_not_complete_an_old_syn():
    """With no traffic in between, the SYN's window is the last one sealed, so
    the age check, not the seal-time expiry, has to reject the late ACK."""
    packets = [
        tcp_packet(1001.9, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1010.1, dst=VICTIM_IP, dport=22, sport=50000, flags="A"),
    ]
    assert all(features["completed_conns_per_port"] == {} for features in _by_window(records_for(packets)))


def test_the_half_open_memory_is_capped_per_source(monkeypatch, caplog):
    monkeypatch.setattr(extractor, "MAX_PENDING_PER_SOURCE", 5)
    packets = [tcp_packet(1000.0 + i * 0.01, dst=VICTIM_IP, dport=22, sport=50000 + i, flags="S") for i in range(7)]
    packets += [tcp_packet(1001.0 + i * 0.01, dst=VICTIM_IP, dport=22, sport=50000 + i, flags="A") for i in range(7)]

    aggregator = extractor.WindowAggregator()
    with caplog.at_level(logging.WARNING, logger="ptyxiaki.features.extractor"):
        records = [record for pkt in packets for record in aggregator.add(pkt)] + aggregator.flush()
    features = _only(records)

    # Every SYN is still a new connection; only the tracked five can complete.
    assert features["new_conns"] == 7
    assert features["completed_conns_per_port"] == {"22": 5}
    assert aggregator.stats["pending_syn_dropped"] == 2
    full = [r for r in caplog.records if "half-open connection memory full" in r.getMessage()]
    assert len(full) == 1
    assert any("pending_syn_dropped=2" in r.getMessage() for r in caplog.records)


def test_the_half_open_memory_is_capped_in_total(monkeypatch):
    monkeypatch.setattr(extractor, "MAX_PENDING_TOTAL", 8)
    packets = []
    for n, src in enumerate([ATTACKER_IP, "192.168.56.40"]):
        packets += [
            tcp_packet(1000.0 + n * 0.5 + i * 0.01, src=src, dst=VICTIM_IP, dport=22, sport=50000 + i, flags="S")
            for i in range(5)
        ]
        packets += [
            tcp_packet(1001.0 + n * 0.5 + i * 0.01, src=src, dst=VICTIM_IP, dport=22, sport=50000 + i, flags="A")
            for i in range(5)
        ]
    packets.sort(key=lambda pkt: pkt.time)  # both sources' SYNs first, then the ACKs
    aggregator = extractor.WindowAggregator()
    records = [record for pkt in packets for record in aggregator.add(pkt)] + aggregator.flush()

    assert _only(records, ATTACKER_IP)["completed_conns_per_port"] == {"22": 5}
    assert _only(records, "192.168.56.40")["completed_conns_per_port"] == {"22": 3}
    assert aggregator.stats["pending_syn_dropped"] == 2


def test_completed_and_expired_tuples_free_the_half_open_memory(monkeypatch):
    """A long benign run must never fill the cap: completion and expiry both give room back."""
    # At most 3 unanswered SYNs fit in the current and previous window (one per
    # 1.5 s), plus one session SYN waiting 1 ms for its ACK. Without expiry and
    # completion the 40 SYNs would overflow a cap of 5 many times over.
    monkeypatch.setattr(extractor, "MAX_PENDING_PER_SOURCE", 5)
    packets = []
    for i in range(20):
        t = 1000.0 + i * 1.5
        packets.append(tcp_packet(t, dst=VICTIM_IP, dport=22, sport=50000 + i, flags="S"))  # never completed
        packets += tcp_session(t + 0.1, 22, 51000 + i)
    aggregator = extractor.WindowAggregator()
    records = [record for pkt in packets for record in aggregator.add(pkt)] + aggregator.flush()

    assert aggregator.stats["pending_syn_dropped"] == 0
    assert sum(sum(f["completed_conns_per_port"].values()) for f in _by_window(records)) == 20


# --- HTTP requests -----------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (HTTP_GET, 1),
        (HTTP_GET * 3, 3),  # pipelined
        (b"POST /login HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 1),
        (b"HEAD http://192.168.56.20/ HTTP/1.1\r\n\r\n", 1),
        (b"\x16\x03\x01\x02\x00", 0),  # a TLS ClientHello
        (b"GETX / HTTP/1.1\r\n\r\n", 0),
        (b"GET  / HTTP/1.1\r\n\r\n", 0),
        (b"get / HTTP/1.1\r\n\r\n", 0),
        (b"", 0),
    ],
)
def test_count_http_requests(payload, expected):
    assert count_http_requests(payload) == expected


def test_http_requests_are_counted_only_to_an_http_port():
    packets = [
        tcp_payload_packet(1000.1, HTTP_GET, dport=80),
        tcp_payload_packet(1000.2, HTTP_GET * 2, dport=80, sport=40001),
        tcp_payload_packet(1000.3, HTTP_GET, dport=8080, sport=40002),
        tcp_payload_packet(1000.4, b"SSH-2.0-OpenSSH\r\n", dport=80, sport=40003),
        tcp_packet(1000.5, dst=VICTIM_IP, dport=80, sport=40004, flags="A"),
    ]
    assert _only(records_for(packets))["http_requests"] == 3


# --- the recent_* memory -----------------------------------------------------


def test_recent_counts_sum_the_last_sixty_seconds_of_window_time():
    # One SSH session every 2.5 s for 100 s: 40 sessions over 50 windows.
    features = _by_window(records_for(ssh_bruteforce_packets(1000.0, 40, 2.5)))
    counts = [f["recent_completed_conns_per_port"].get("22", 0) for f in features]

    assert features[0]["recent_horizon_seconds"] == 60.0
    assert counts[0] == 1
    assert counts == sorted(counts[:24]) + counts[24:]  # grows while the horizon fills
    # Once full, 60 s hold 24 sessions (one per 2.5 s), give or take the edges.
    assert all(23 <= c <= 25 for c in counts[30:])
    assert features[-1]["recent_new_conns_per_port"]["22"] == counts[-1]


def test_a_window_older_than_the_horizon_drops_out():
    packets = ssh_bruteforce_packets(1000.0, 10, 0.1)  # 10 sessions in the first window
    packets += tcp_session(1061.0, 22, 60000)  # one more, 61 s later
    first, last = _by_window(records_for(packets))

    assert first["recent_completed_conns_per_port"] == {"22": 10}
    assert last["recent_completed_conns_per_port"] == {"22": 1}


def test_a_window_just_inside_the_horizon_is_kept():
    packets = ssh_bruteforce_packets(1000.0, 10, 0.1)  # window ending at 1002
    packets += tcp_session(1060.5, 22, 60000)  # window ending at 1062: 1002 is exactly 60 s back
    packets += tcp_session(1059.5, 22, 60001)  # window ending at 1060: 58 s after 1002
    records = records_for(sorted(packets, key=lambda p: p.time))
    counts = [f["recent_completed_conns_per_port"]["22"] for f in _by_window(records)]

    assert counts == [10, 11, 2]


def test_a_source_that_goes_quiet_on_the_port_still_carries_its_memory():
    packets = ssh_bruteforce_packets(1000.0, 10, 0.1)
    packets.append(tcp_packet(1010.0, dst=VICTIM_IP, dport=80, sport=60000, flags="A"))
    _, later = _by_window(records_for(packets))

    assert later["completed_conns_per_port"] == {}
    assert later["recent_completed_conns_per_port"] == {"22": 10}


def test_the_recent_memory_forgets_the_least_recently_seen_source(monkeypatch, caplog):
    monkeypatch.setattr(extractor, "MAX_RECENT_SOURCES", 3)
    sources = [f"192.168.56.{n}" for n in (11, 12, 13, 14)]
    packets = []
    for n, src in enumerate(sources):
        packets += tcp_session(1000.0 + n * 2.0, 22, 50000, src=src)
    packets += tcp_session(1010.0, 22, 50001, src=sources[0])

    aggregator = extractor.WindowAggregator()
    with caplog.at_level(logging.WARNING, logger="ptyxiaki.features.extractor"):
        records = [record for pkt in packets for record in aggregator.add(pkt)] + aggregator.flush()

    # .11 was evicted when .14 arrived, so its second session starts from zero.
    assert _by_window(records, sources[0])[-1]["recent_completed_conns_per_port"] == {"22": 1}
    assert _by_window(records, sources[3])[-1]["recent_completed_conns_per_port"] == {"22": 1}
    assert aggregator.stats["recent_state_evictions"] == 2  # .11, then .12 when .11 came back
    full = [r for r in caplog.records if "recent-connection memory full" in r.getMessage()]
    assert len(full) == 1


def test_the_memory_runs_on_packet_time_not_the_wall_clock():
    """The same traffic a day later gives the same features, and two runs agree."""
    packets = ssh_bruteforce_packets(1000.0, 30, 1.3)
    shifted = ssh_bruteforce_packets(1000.0 + 86400.0, 30, 1.3)

    first = [r["features"] for r in records_for(packets)]
    again = [r["features"] for r in records_for(packets)]
    later = [r["features"] for r in records_for(shifted)]

    assert first == again == later


def test_every_record_carries_the_new_keys_even_without_tcp():
    from helpers import icmp_packet

    features = _only(records_for([icmp_packet(1000.1)]))

    assert features["new_conns"] == 0
    assert features["http_requests"] == 0
    for key in ("new_conns_per_port", "completed_conns_per_port", "recent_new_conns_per_port", "recent_completed_conns_per_port"):
        assert features[key] == {}


# --- review follow-ups (2026-09-30) ------------------------------------------


def test_a_monitored_port_is_kept_even_when_ten_busier_ports_crowd_it():
    """Finding 1: a connect-scan of ten ports must not push port 22 out of the
    recent/ per-window dicts, or ssh_bruteforce reads 0 on the port under attack."""
    packets = []
    for i in range(10):  # ten scan ports, each with two connections (busier than 22)
        for c in range(2):
            packets.append(tcp_packet(1000.0 + i * 0.05 + c * 0.001, dst=VICTIM_IP, dport=1000 + i, sport=40000 + i * 2 + c, flags="S"))
    packets.append(tcp_packet(1001.0, dst=VICTIM_IP, dport=22, sport=45000, flags="S"))  # one SYN to 22
    features = _only(records_for(packets))

    # Without the monitored-port rescue, 22 (count 1) is below the ten count-2 ports.
    assert features["new_conns_per_port"]["22"] == 1
    # The cap still holds for the rest: the busiest ten, plus the one monitored port.
    assert len(features["new_conns_per_port"]) == 11


def test_a_syn_retransmitted_in_a_later_window_is_not_a_new_connection():
    """Finding 5: an unanswered SYN retried across a window boundary counts once."""
    packets = [
        tcp_packet(1001.9, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),
        tcp_packet(1002.1, dst=VICTIM_IP, dport=22, sport=50000, flags="S"),  # retransmit, no ACK
        tcp_packet(1002.2, dst=VICTIM_IP, dport=80, sport=50001, flags="S"),  # keeps window 2 non-empty
    ]
    first, second = _by_window(records_for(packets))

    assert first["new_conns"] == 1 and first["new_conns_per_port"] == {"22": 1}
    assert second["new_conns_per_port"].get("22", 0) == 0
    assert second["recent_new_conns_per_port"]["22"] == 1  # one attempt over the horizon, not two
