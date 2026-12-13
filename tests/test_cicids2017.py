"""Phase 5C: the CIC-IDS2017 scan, offset, ground truth and label stream (spec C5, C6, C1).

PCAPs are written with Scapy (classic pcap and pcapng) into tmp_path; records come from the real
extractor. Nothing touches a network interface.
"""

import hashlib
import json

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Dot1Q, Ether
from scapy.utils import PcapNgWriter, wrpcap

from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval.label import label_records, load_manifest
from ptyxiaki.eval.site import load_site
from tests.helpers import records_for, tcp_session

NAT = "172.16.0.1"
WEB = "192.168.10.50"
# 2017-07-04 14:00 local at UTC-3 is 17:00 UTC.
SSH_START_UTC = 1499187600.0


def _packet(layers, t):
    layers.time = t
    return layers


def _write(tmp_path, packets, kind):
    path = tmp_path / f"cap.{kind}"
    if kind == "pcap":
        wrpcap(str(path), packets)
    else:
        writer = PcapNgWriter(str(path))
        for packet in packets:
            writer.write(packet)
        writer.close()
    return path


@pytest.mark.parametrize("kind", ["pcap", "pcapng"])
def test_scan_counts_attack_side_packets_and_hashes_the_file(tmp_path, kind):
    t = SSH_START_UTC + 10.25
    packets = [
        _packet(Ether() / IP(src=NAT, dst=WEB) / TCP(sport=5000, dport=22, flags="S"), t),
        _packet(Ether() / IP(src=WEB, dst=NAT) / TCP(sport=22, dport=5000, flags="SA"), t + 0.1),
        _packet(Ether() / Dot1Q(vlan=7) / IP(src=NAT, dst=WEB) / TCP(sport=5001, dport=80, flags="PA")
                / b"GET / HTTP/1.1\r\n\r\nGET /a HTTP/1.1\r\n\r\n", t + 0.2),
        _packet(Ether() / IP(src="192.168.10.5", dst="8.8.8.8") / UDP(sport=5, dport=53), t + 0.3),  # not kept
        _packet(Ether() / IP(src="205.174.165.73", dst=WEB) / ICMP(type=8), t + 0.4),
        _packet(Ether() / IP(src=NAT, dst=WEB) / TCP(sport=5000, dport=22, flags="R"), t - 0.5),  # out of order
    ]
    path = _write(tmp_path, packets, kind)
    scan = cic.scan_pcap(path)
    assert scan["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert (scan["packets"], scan["ipv4"], scan["out_of_order"]) == (6, 6, 1)
    assert scan["max_backward_seconds"] == pytest.approx(0.9)
    rows = {(r.src, r.dst, r.proto, r.port, r.forward, r.second): r for r in cic.scan_rows(scan)}
    syn = rows[(NAT, WEB, 6, 22, True, int(t))]
    assert (syn.packets, syn.syn_only, syn.rst) == (1, 1, 0)
    reply = rows[(WEB, NAT, 6, 22, False, int(t))]  # keyed by the service port
    assert (reply.packets, reply.syn_only) == (1, 0)
    http = rows[(NAT, WEB, 6, 80, True, int(t))]
    assert (http.http_requests, http.payload_packets) == (2, 1)
    assert rows[("205.174.165.73", WEB, 1, 8, True, int(t))].packets == 1
    assert rows[(NAT, WEB, 6, 22, True, int(t - 0.5))].rst == 1
    assert not any(key[0] == "192.168.10.5" for key in rows)


def test_scan_survives_a_round_trip(tmp_path):
    path = _write(tmp_path, [_packet(Ether() / IP(src=NAT, dst=WEB) / TCP(dport=22, flags="S"), SSH_START_UTC)], "pcapng")
    scan = cic.scan_pcap(path)
    cic.write_scan(scan, tmp_path / "s.json.gz")
    assert cic.read_scan(tmp_path / "s.json.gz") == json.loads(json.dumps(scan))


def test_a_non_pcap_is_refused(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"not a capture at all")
    with pytest.raises(cic.PcapError):
        cic.scan_pcap(path)


def _row(second, src=NAT, dst=WEB, proto=6, port=22, forward=True, packets=1):
    return cic.Row(second, src, dst, proto, port, forward, packets, 0, 0, 0, 0, 0, 0, second + 0.5, second + 0.5)


SSH = next(a for a in cic.SCHEDULE if a.name == "SSH-Patator")
FTP = next(a for a in cic.SCHEDULE if a.name == "FTP-Patator")
SCAN = next(a for a in cic.SCHEDULE if a.name == "PortScan")


def test_the_offset_is_the_one_that_puts_the_traffic_inside_the_intervals():
    ftp_start, _ = FTP.utc_interval(-3)
    rows = {"tuesday": [_row(int(SSH_START_UTC) + 60 * i) for i in range(50)]
            + [_row(int(ftp_start) + 60 * i, port=21) for i in range(50)]}
    table = cic.estimate_offset(rows, attacks=[SSH, FTP])
    assert table[0]["offset_hours"] == -3
    assert table[0]["per_attack"] == {"SSH-Patator": 50, "FTP-Patator": 50}
    assert table[1]["attacks_with_packets"] < 2 or table[1]["packets"] < 100


def test_measure_attack_takes_first_and_last_packet_of_the_main_source_inside_the_interval():
    start = int(SSH_START_UTC)
    rows = [_row(start - 120), _row(start + 5), _row(start + 1800, packets=3), _row(start + 3500),
            _row(start + 3700),  # after the documented end: a margin packet, not inside
            _row(start + 100, src="205.174.165.73"),  # a smaller source
            _row(start + 50, port=80)]  # another port
    m = cic.measure_attack(rows, SSH, -3)
    assert m.src == NAT and m.sources == {NAT: 5, "205.174.165.73": 1}
    assert (m.first_ts, m.last_ts, m.packets) == (start + 5.5, start + 3500.5, 5)
    assert (m.packets_before, m.packets_after) == (1, 1)
    [line] = cic.manifest_lines([m])
    assert line["attack_type"] == "SSH_BRUTEFORCE" and line["src_ip"] == NAT
    assert line["t_start"].endswith(".500Z")


def test_port_scan_runs_split_at_gaps():
    start, _ = SCAN.utc_interval(-3)
    start = int(start)
    rows = [_row(start + s, port=p) for s, p in [(10, 1), (11, 2), (12, 3), (200, 4), (201, 5)]]
    rows.append(_row(start + 11, proto=1, port=8))
    runs = cic.port_scan_runs(rows, SCAN, -3, NAT, gap_seconds=60)
    assert [(r.ports, r.packets) for r in runs] == [(3, 4), (2, 2)]
    assert runs[0].protocols == {"tcp": 3, "icmp": 1}
    m = cic.measure_attack(rows, SCAN, -3)
    lines = cic.manifest_lines([m], {"PortScan": runs})
    assert [line["run"] for line in lines] == [1, 2]


def test_manifest_lines_label_records_with_the_unchanged_labeller(tmp_path):
    start = int(SSH_START_UTC)
    rows = [_row(start + 1), _row(start + 9)]
    lines = cic.manifest_lines([cic.measure_attack(rows, SSH, -3)])
    manifest = tmp_path / "m.jsonl"
    manifest.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    packets = []
    for i in range(6):
        packets += tcp_session(start + 2 * i + 0.2, 22, 40000 + i, src=NAT, dst=WEB)
    records = records_for(packets)
    labelled = label_records(records, load_manifest(str(manifest)))
    # Episode [start+1.5, start+9.5]: windows from start to start+12, majority rule at the edges.
    assert [r["label"] for r in labelled] == ["BENIGN", "SSH_BRUTEFORCE", "SSH_BRUTEFORCE", "SSH_BRUTEFORCE",
                                              "SSH_BRUTEFORCE", "BENIGN"]


def test_label_stream_matches_label_records(tmp_path):
    start = int(SSH_START_UTC)
    packets = []
    for i in range(5):
        packets += tcp_session(start + 2 * i + 0.2, 22, 40000 + i, src=NAT, dst=WEB)
        packets += tcp_session(start + 2 * i + 0.4, 80, 41000 + i, src="192.168.10.5", dst="8.8.8.8")
        packets += tcp_session(start + 2 * i + 0.6, 443, 42000 + i, src="8.8.8.8", dst="192.168.10.5")
        packets += tcp_session(start + 2 * i + 0.8, 80, 43000 + i, src=WEB, dst="192.168.10.5")
    records = records_for(packets)
    path = tmp_path / "r.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    manifest = tmp_path / "m.jsonl"
    manifest.write_text(json.dumps({"attack_type": "SSH_BRUTEFORCE", "src_ip": NAT, "t_start": cic.to_iso_precise(start + 2.0),
                                    "t_end": cic.to_iso_precise(start + 6.0), "name": "SSH-Patator"}) + "\n", encoding="utf-8")
    episodes = load_manifest(str(manifest))
    out = tmp_path / "r.labelled.jsonl"
    stats = cic.label_stream(path, episodes, out, load_site("cicids2017"))
    expected = label_records(records, episodes)
    assert [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] == expected
    assert stats["records"] == len(records)
    assert stats["histogram"]["SSH_BRUTEFORCE"] == {"NAT address": 2}
    assert set(stats["histogram"]["BENIGN"]) == {"NAT address", "other internal", "other external", "victim servers"}
    assert stats["labelled_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    assert stats["records_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_window_is_empty_per_class():
    ssh_ok = {"label": "SSH_BRUTEFORCE", "features": {"completed_conns_per_port": {"22": 2}}}
    ssh_empty = {"label": "SSH_BRUTEFORCE", "features": {"completed_conns_per_port": {"80": 2}}}
    http_empty = {"label": "HTTP_FLOOD", "features": {"http_requests": 0}}
    scan_empty = {"label": "PORT_SCAN", "features": {"unique_ports": 1}}
    scan_ok = {"label": "PORT_SCAN", "features": {"unique_ports": 40}}
    assert [cic.window_is_empty(r) for r in (ssh_ok, ssh_empty, http_empty, scan_empty, scan_ok)] == \
        [False, True, True, True, False]


def test_http_flood_check_counts_requests():
    ddos = next(a for a in cic.SCHEDULE if a.name == "DDoS LOIT")
    start = int(ddos.utc_interval(-3)[0])
    rows = [cic.Row(start + s, NAT, WEB, 6, 80, True, 10, 2, 5, 500, n, 0, 0, start + s, start + s + 0.9)
            for s, n in [(0, 4), (1, 6), (2, 8)]]
    rows.append(cic.Row(start + 1, NAT, WEB, 17, 53, True, 3, 0, 3, 30, 0, 0, 0, start + 1, start + 1))
    check = cic.http_flood_check(rows, ddos, -3, NAT)
    assert check["http_requests"] == 18 and check["tcp80_packets"] == 30
    assert check["requests_per_active_second_median"] == 6 and check["by_protocol"] == {"tcp/80": 30, "udp": 3}


def test_source_groups():
    site = load_site("cicids2017")
    assert [cic.source_group(ip, site) for ip in (WEB, NAT, "192.168.10.9", "8.8.8.8")] == \
        ["victim servers", "NAT address", "other internal", "other external"]


def test_activity_extent_reaches_past_the_interval_while_the_gaps_stay_short():
    start, end = (int(x) for x in SSH.utc_interval(-3))
    rows = [_row(start - 200), _row(start + 10), _row(end - 5), _row(end + 30), _row(end + 80), _row(end + 400)]
    first, last = cic.activity_extent(rows, SSH, -3, NAT, gap_seconds=60)
    assert (first, last) == (start + 10.5, end + 80.5)  # -200 and +400 are past a 60 s gap
    assert cic.activity_extent([_row(start - 10)], SSH, -3, NAT, gap_seconds=60) is None


def test_ddos_criterion():
    from ptyxiaki.eval.cicids2017_a2 import ddos_is_http_flood

    base = {"packets": 100, "tcp80_packets": 95, "tcp80_payload_packets": 40, "http_requests": 30}
    assert ddos_is_http_flood(base)
    assert not ddos_is_http_flood({**base, "tcp80_packets": 50})  # half the traffic elsewhere (UDP/TCP junk)
    assert not ddos_is_http_flood({**base, "http_requests": 5})  # payload without request lines
    assert not ddos_is_http_flood({**base, "packets": 0})


def test_label_refuses_an_unfinished_extraction(tmp_path, capsys):
    from ptyxiaki.eval.__main__ import main

    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "monday.extract.log").write_text("INFO still running\n", encoding="utf-8")
    assert main(["cicids-a2", "label", "--day", "monday", "--data-dir", str(tmp_path)]) == 2
    assert "has not finished" in capsys.readouterr().err


def test_margins_stop_at_the_neighbouring_attacks():
    hulk = next(a for a in cic.SCHEDULE if a.name == "DoS Hulk")
    lower, upper = cic.margin_bounds(hulk, -3)
    # Slowhttptest ends at 10:35:59 local, GoldenEye starts at 11:10 local: both closer than 30 min.
    assert lower == next(a for a in cic.SCHEDULE if a.name == "DoS Slowhttptest").utc_interval(-3)[1]
    assert upper == next(a for a in cic.SCHEDULE if a.name == "DoS GoldenEye").utc_interval(-3)[0]
    start, end = (int(x) for x in hulk.utc_interval(-3))
    rows = [_row(start - 300, port=80), _row(end + 300, port=80), _row(end + 700, port=80)]  # +700 s is past GoldenEye start
    m = cic.measure_attack(rows + [_row(start + 5, port=80)], hulk, -3)
    assert (m.packets_before, m.packets_after) == (1, 1)
    assert m.margin_after_seconds == round(upper - hulk.utc_interval(-3)[1])
