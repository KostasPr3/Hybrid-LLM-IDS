"""Regenerate tests/fixtures/benign_synthetic.jsonl (Phase 2D, spec R10).

A tiny synthetic benign capture, built from the real extractor so it keeps the
live feature shape - NOT a real lab capture. It holds only benign traffic: the
client .40 browsing the Victim at a modest rate and a few correct SSH logins,
plus a handful of Victim .20 reply packets. The Phase 2D regression test
(`tests/test_eval_regression.py`) runs the rule baseline over it and requires
zero alerts: a pure-benign FPR floor that runs in CI without a network.

Run deliberately, like the other golden regenerators:

    python tests/data/regenerate_benign_synthetic.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from tests.helpers import VICTIM_IP, on_wire, records_for, tcp_packet, tcp_session  # noqa: E402

CLIENT_IP = "192.168.56.40"
CLIENT_MAC = "08:00:27:40:40:40"
VICTIM_MAC = "08:00:27:7a:19:94"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "benign_synthetic.jsonl")


def build_packets():
    packets = []
    get = b"GET /lab/ HTTP/1.1\r\nHost: lab\r\n\r\n"
    # Client .40 browsing: five 2 s windows, ~5 requests/s (well under 78).
    for window in range(5):
        base = 1000.0 + window * 2
        for conn in range(2):
            session = tcp_session(base + conn * 0.2, dport=80, sport=40000 + window * 10 + conn,
                                  src=CLIENT_IP, dst=VICTIM_IP, payloads=[get] * 5)
            for pkt in session:
                packets.append(on_wire(pkt, CLIENT_MAC, pkt.time))
    # Client .40 SSH: three correct logins over the run (completed conns to 22
    # stay at 3 < the min_attempts placeholder), one per window.
    for i in range(3):
        session = tcp_session(1001.0 + i * 2, dport=22, sport=45000 + i, src=CLIENT_IP, dst=VICTIM_IP)
        for pkt in session:
            packets.append(on_wire(pkt, CLIENT_MAC, pkt.time))
    # A few Victim .20 reply packets, so the capture is not one-sided.
    for i in range(4):
        pkt = tcp_packet(1000.5 + i * 2, src=VICTIM_IP, dst=CLIENT_IP, dport=40000, sport=80, flags="A")
        packets.append(on_wire(pkt, VICTIM_MAC, pkt.time))
    packets.sort(key=lambda p: p.time)
    return packets


def main():
    records = records_for(build_packets())
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(record) + "\n" for record in records)
    print(f"wrote {len(records)} records -> {OUT}")


if __name__ == "__main__":
    main()
