"""Phase 2C.1 rules: http_flood and ssh_bruteforce (spec R2, R3), and the
end-to-end replay through the detector CLI with `--mitigate dry-run`.

Inputs come from the real extractor, built from Scapy packets in memory.
"""

import json
from pathlib import Path

import pytest
from helpers import (
    ATTACKER_IP,
    HTTP_GET,
    VICTIM_IP,
    http_flood_packets,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
    tcp_session,
)
from scapy.utils import wrpcap

from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.__main__ import main as detect_main
from ptyxiaki.detect.rules.base import RuleLoadError
from ptyxiaki.detect.rules.engine import RuleEngine
from ptyxiaki.detect.rules.http_flood import HttpFloodRule
from ptyxiaki.detect.rules.ssh_bruteforce import SshBruteforceRule


def _attacker(records: list[dict]) -> list[dict]:
    return [record for record in records if record["src_ip"] == ATTACKER_IP]


def _fired(rule, packets) -> list:
    return [result for result in map(rule.evaluate, _attacker(records_for(packets))) if result.fired]


def syn_flood_packets(start: float, dport: int, count: int, duration: float) -> list:
    """hping3-shaped: a new source port per SYN, each SYN-ACK answered by the sender's RST."""
    packets = []
    for i in range(count):
        t = start + i * duration / count
        packets.append(tcp_packet(t, dst=VICTIM_IP, dport=dport, sport=10000 + i, flags="S"))
        packets.append(tcp_packet(t + 0.0005, dst=VICTIM_IP, dport=dport, sport=10000 + i, flags="R"))
    return packets


def benign_page_loads(start: float, loads: int, gap: float) -> list:
    """A browser-like page load every `gap` s: index plus 10 assets over 6 keep-alive connections."""
    packets = []
    for n in range(loads):
        t = start + n * gap
        for c in range(6):
            requests = 2 if c < 5 else 1
            packets += tcp_session(t + c * 0.01, 80, 45000 + n * 10 + c, payloads=[HTTP_GET] * requests, step=0.02)
    return packets


# --- http_flood --------------------------------------------------------------


@pytest.mark.parametrize("keepalive", [False, True])
def test_http_flood_fires_with_and_without_keepalive(keepalive):
    results = _fired(HttpFloodRule(), http_flood_packets(1000.1, 200, 1.8, keepalive=keepalive))

    assert len(results) == 1
    assert results[0].attack_type == "HTTP_FLOOD"
    assert results[0].evidence["http_requests"] == 200
    assert results[0].evidence["new_conns"] == (1 if keepalive else 200)


def test_http_flood_fires_at_the_threshold_and_not_below():
    rule = HttpFloodRule()  # calibrated 78 requests/s = 156 per 2 s window

    assert len(_fired(rule, http_flood_packets(1000.1, 156, 1.8))) == 1
    assert _fired(rule, http_flood_packets(1000.1, 155, 1.8)) == []


def test_benign_page_loads_do_not_fire_http_flood():
    assert _fired(HttpFloodRule(), benign_page_loads(1000.0, 20, 3.0)) == []


def test_a_syn_flood_on_port_80_does_not_fire_http_flood():
    assert _fired(HttpFloodRule(), syn_flood_packets(1000.0, 80, 2000, 4.0)) == []


@pytest.mark.parametrize(("rate", "expected"), [(0, "greater than 0"), (0.5, "single request")])
def test_http_flood_rejects_a_rate_that_cannot_work(rate, expected):
    assert expected in HttpFloodRule({"min_http_rate": rate}).check_config(2.0)[0]


# --- ssh_bruteforce ----------------------------------------------------------


def test_ssh_bruteforce_fires_once_the_horizon_holds_enough_attempts():
    """One attempt every 1.5 s: fires once the 60 s horizon holds >= min_attempts (9)
    completed connections, then stays fired as the horizon keeps holding them."""
    records = _attacker(records_for(ssh_bruteforce_packets(1000.1, 15, 1.5)))
    results = [SshBruteforceRule().evaluate(record) for record in records]
    first = next(i for i, result in enumerate(results) if result.fired)

    assert results[first].evidence["attempts_in_horizon"] >= 9
    assert results[first].evidence["horizon_seconds"] == 60.0
    assert not any(result.fired for result in results[:first])
    assert all(result.fired for result in results[first:])


def test_ssh_bruteforce_stays_quiet_just_below_the_threshold():
    # 8 completed connections in the horizon, one under min_attempts (9).
    assert _fired(SshBruteforceRule(), ssh_bruteforce_packets(1000.1, 8, 1.5)) == []


def test_ssh_bruteforce_does_not_fire_on_benign_ssh():
    """Three logins in a minute. Wrong passwords inside one session look the same on the wire."""
    packets = ssh_bruteforce_packets(1000.0, 3, 20.0)
    assert _fired(SshBruteforceRule(), packets) == []


def test_ssh_bruteforce_does_not_fire_on_a_syn_flood_to_port_22():
    """Thousands of new connections, none completed."""
    assert _fired(SshBruteforceRule(), syn_flood_packets(1000.0, 22, 3000, 30.0)) == []


def test_ssh_bruteforce_reads_its_port_from_the_thresholds():
    packets = []
    for i in range(25):
        packets += tcp_session(1000.1 + i * 1.5, 2222, 42000 + i)

    assert _fired(SshBruteforceRule(), packets) == []
    assert _fired(SshBruteforceRule({"port": 2222}), packets)


def test_a_record_from_before_phase_2c1_fires_neither_new_rule():
    record = {
        "ts": "2026-09-26T22:07:08Z",
        "window_end": "2026-09-26T22:07:10Z",
        "src_ip": ATTACKER_IP,
        "features": {"window_seconds": 2.0, "syn_count": 648, "ack_count": 0},
    }
    assert not HttpFloodRule().evaluate(record).fired
    assert not SshBruteforceRule().evaluate(record).fired


@pytest.mark.parametrize(
    ("thresholds", "expected"),
    [
        ({"port": 0}, "between 1 and 65535"),
        ({"port": "22"}, "between 1 and 65535"),
        ({"port": True}, "between 1 and 65535"),
        ({"min_attempts": 1}, "at least 2"),
    ],
)
def test_ssh_bruteforce_rejects_thresholds_that_cannot_work(thresholds, expected):
    assert expected in SshBruteforceRule(thresholds).check_config(2.0)[0]


def test_an_unknown_threshold_is_a_load_error():
    with pytest.raises(RuleLoadError):
        SshBruteforceRule({"max_syn_per_ack": 2.0})


def test_neither_new_rule_fires_on_the_other_attack():
    engine = RuleEngine(load_rules(), 2.0)
    http = {a.rule for r in records_for(http_flood_packets(1000.1, 400, 3.8)) for a in engine.evaluate(r)}
    ssh = {a.rule for r in records_for(ssh_bruteforce_packets(1000.1, 40, 1.0)) for a in engine.evaluate(r)}

    assert http == {"http_flood"}
    assert ssh == {"ssh_bruteforce"}


# --- end to end: detector CLI with --mitigate dry-run ------------------------


def _run(tmp_path: Path, packets: list) -> list[dict]:
    pcap = tmp_path / "replay.pcap"
    log = tmp_path / "mitigation.jsonl"
    wrpcap(str(pcap), sorted(packets, key=lambda pkt: pkt.time))
    assert detect_main(["--pcap", str(pcap), "--mitigate", "dry-run", "--mitigation-log", str(log)]) == 0
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _blocks(events: list[dict]) -> list[str]:
    return [event["ip"] for event in events if event["event"] == "block_applied"]


def test_replay_blocks_an_ssh_brute_force(tmp_path, capsys):
    events = _run(tmp_path, ssh_bruteforce_packets(1000.1, 40, 0.5))

    assert _blocks(events) == [ATTACKER_IP]
    assert '"attack_type": "SSH_BRUTEFORCE"' in capsys.readouterr().out


def test_replay_does_not_block_benign_ssh(tmp_path):
    assert _blocks(_run(tmp_path, ssh_bruteforce_packets(1000.1, 3, 20.0))) == []


def test_replay_blocks_an_http_flood(tmp_path, capsys):
    events = _run(tmp_path, http_flood_packets(1000.1, 600, 5.0))

    assert _blocks(events) == [ATTACKER_IP]
    assert '"attack_type": "HTTP_FLOOD"' in capsys.readouterr().out


def test_replay_does_not_block_benign_page_loads(tmp_path):
    assert _blocks(_run(tmp_path, benign_page_loads(1000.0, 20, 3.0))) == []


def test_replay_of_a_syn_flood_on_port_80_raises_only_syn_flood(tmp_path, capsys):
    """A5 in miniature: the case the Defender replay must also show on the 2A.2 PCAP."""
    _run(tmp_path, syn_flood_packets(1000.0, 80, 3000, 6.0))
    rules = {json.loads(line)["rule"] for line in capsys.readouterr().out.splitlines()}

    assert rules == {"syn_flood"}
