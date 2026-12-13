"""RQ2 measurement: attack-to-block time and traffic before/after the block."""

import json

from helpers import tcp_packet
from scapy.utils import wrpcap

from ptyxiaki.mitigate.measure import main, measure

ATTACKER = "192.168.56.10"
VICTIM = "192.168.56.20"


def _flows():
    """Attack starts at t=100.0; the Victim answers every SYN until the block at t=103.0."""
    flows = []
    for i in range(60):  # 100.0 .. 105.9, 10 pkt/s
        t = 100.0 + i * 0.1
        flows.append((t, ATTACKER, VICTIM))
        if t < 103.0:
            flows.append((t + 0.001, VICTIM, ATTACKER))
    return flows


def _event(kind="block_applied", t_alert=102.5, t_applied=103.0, ttl=300):
    return {"event": kind, "ip": ATTACKER, "rule": "syn_flood", "attack_type": "SYN_FLOOD",
            "t_alert": t_alert, "t_applied": t_applied, "ttl": ttl}


def test_measure_splits_attack_to_block_and_counts_traffic_around_the_block():
    (result,) = measure(_flows(), [_event()], VICTIM)

    assert result["t_first"] == 100.0
    assert result["detection_s"] == 2.5
    assert result["mitigation_s"] == 0.5
    assert result["attack_to_block_s"] == 3.0
    assert result["attacker_packets_before"] == 30
    assert result["attacker_packets_after"] == 30
    assert result["victim_replies_before"] == 30
    assert result["victim_replies_after"] == 0


def test_a_refresh_extends_the_after_window():
    events = [_event(ttl=1), _event("block_refreshed", t_alert=103.5, t_applied=103.6, ttl=1)]

    (result,) = measure(_flows(), events, VICTIM)

    assert result["t_block_end"] == 104.6
    assert result["attacker_packets_after"] == 16  # 103.0 .. 104.5


def test_a_second_block_measures_from_after_the_first_expired():
    events = [_event(ttl=1), _event(t_alert=104.5, t_applied=105.0, ttl=1)]

    first, second = measure(_flows(), events, VICTIM)

    assert first["t_first"] == 100.0
    assert abs(second["t_first"] - 104.0) < 1e-9


def test_cli_reads_a_pcap_and_a_mitigation_log(tmp_path, capsys):
    packets = [tcp_packet(t, src=src, dst=dst) for t, src, dst in _flows()]
    pcap = tmp_path / "run.pcap"
    wrpcap(str(pcap), packets)
    log = tmp_path / "mitigation.jsonl"
    log.write_text(json.dumps(_event()) + "\n" + json.dumps({"event": "block_refused", "ip": VICTIM}) + "\n",
                   encoding="utf-8")

    assert main(["--pcap", str(pcap), "--log", str(log)]) == 0

    (line,) = capsys.readouterr().out.splitlines()
    result = json.loads(line)
    assert result["victim_replies_after"] == 0
    assert abs(result["attack_to_block_s"] - 3.0) < 1e-3
