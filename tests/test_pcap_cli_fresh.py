"""The PCAP-reading CLIs, each run in a fresh interpreter on an Ethernet capture.

PcapReader maps the file's link type to a Scapy class once, when it opens the
file, and only layers already imported are registered. In the test process
every layer is imported (helpers.py does it first), so an in-process test
cannot see a CLI that opens the reader too early: on the Defender that CLI
reads every tcpdump packet (link type 1, Ethernet) as Raw and finds nothing.
These tests start `python -m ...` in a subprocess, where only what the CLI
itself imports is loaded.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

FIXTURE = Path(__file__).parent / "fixtures" / "portscan_lab.pcap"
ATTACKER = "192.168.56.10"
VICTIM = "192.168.56.20"
UNKNOWN_LINK_TYPE = "unknown LL type"


def _run_cli(module: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", module, *args], capture_output=True, text=True, timeout=120, check=False
    )


@pytest.fixture(scope="module")
def lab_capture() -> Path:
    if not FIXTURE.exists():
        pytest.skip(f"missing {FIXTURE.name}, see docs/specs/phase-2a-detection.md section 6")
    return FIXTURE


def test_measure_reads_an_ethernet_pcap_in_a_fresh_interpreter(tmp_path):
    packets = []
    for i in range(20):  # attack from t=100.0, 10 pkt/s; the Victim answers until the block
        t = 100.0 + i * 0.1
        syn = Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=80, flags="S")
        syn.time = t
        packets.append(syn)
        if t < 101.0:
            reply = Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP(sport=80, dport=40000, flags="RA")
            reply.time = t + 0.001
            packets.append(reply)
    pcap = tmp_path / "run.pcap"
    wrpcap(str(pcap), packets)
    log = tmp_path / "mitigation.jsonl"
    log.write_text(
        json.dumps({"event": "block_applied", "ip": ATTACKER, "rule": "syn_flood", "attack_type": "SYN_FLOOD",
                    "t_alert": 100.8, "t_applied": 101.0, "ttl": 300}) + "\n",
        encoding="utf-8",
    )

    completed = _run_cli("ptyxiaki.mitigate.measure", "--pcap", str(pcap), "--log", str(log), "--victim", VICTIM)

    assert completed.returncode == 0, completed.stderr
    assert UNKNOWN_LINK_TYPE not in completed.stderr
    (result,) = [json.loads(line) for line in completed.stdout.splitlines()]
    assert result["t_first"] == 100.0
    assert result["attack_to_block_s"] == 1.0
    assert result["victim_replies_before"] == 10
    assert result["victim_replies_after"] == 0


def test_extractor_reads_the_lab_pcap_in_a_fresh_interpreter(lab_capture):
    completed = _run_cli("ptyxiaki.features.extractor", "--pcap", str(lab_capture))

    assert completed.returncode == 0, completed.stderr
    assert UNKNOWN_LINK_TYPE not in completed.stderr
    records = [json.loads(line) for line in completed.stdout.splitlines()]
    assert any(record["src_ip"] == ATTACKER for record in records)


def test_detector_reads_the_lab_pcap_in_a_fresh_interpreter(lab_capture):
    completed = _run_cli("ptyxiaki.detect.rules", "--pcap", str(lab_capture))

    assert completed.returncode == 0, completed.stderr
    assert UNKNOWN_LINK_TYPE not in completed.stderr
    alerts = [json.loads(line) for line in completed.stdout.splitlines()]
    assert any(alert["attack_type"] == "PORT_SCAN" and alert["src_ip"] == ATTACKER for alert in alerts)


def test_detector_ipmac_flags_in_a_fresh_interpreter(tmp_path):
    """Phase 2B.1: ARP must be registered before the reader opens, or no binding is learned."""
    from helpers import ATTACKER_IP, INNOCENT_IP, MAC_C, spoofing_packets

    pcap = tmp_path / "spoof.pcap"
    wrpcap(str(pcap), spoofing_packets())
    macs = tmp_path / "macs.json"
    macs.write_text(json.dumps({"192.168.56.20": "08:00:27:20:20:20"}), encoding="utf-8")
    log = tmp_path / "mitigation.jsonl"

    completed = _run_cli(
        "ptyxiaki.detect.rules", "--pcap", str(pcap), "--mitigate", "dry-run", "--mitigation-log", str(log),
        "--mac-bindings", str(macs), "--ipmac-policy", "strict",
    )

    assert completed.returncode == 0, completed.stderr
    assert UNKNOWN_LINK_TYPE not in completed.stderr
    events = {event["ip"]: event for event in map(json.loads, log.read_text(encoding="utf-8").splitlines())}
    assert (events[ATTACKER_IP]["event"], events[ATTACKER_IP]["ipmac"]) == ("block_applied", "verified")
    assert events[ATTACKER_IP]["src_macs"] == [MAC_C]
    assert (events[INNOCENT_IP]["event"], events[INNOCENT_IP]["error"]) == ("block_refused", "ipmac_mismatch")
    assert "ipmac_bindings: 3" in completed.stderr
