#!/usr/bin/env python3
"""Phase 3B E5b sanity check: tuned Suricata (ET Open + local.rules) on the calibration PCAPs only.

    python scripts/eval/suricata_sanity_windows.py [-o experiments/suricata/sanity-calibration/windows.txt]

Maps each run's alerts (`eve-alerts.json.gz`, engine events excluded, as in the
tuned row) to the windows of that capture's calibration JSONL with the E5/E5b
mapping (`ptyxiaki.eval.suricata`), applies the evaluation filter and scores
three predictions per window: our rules (`run_rules`, same filter), the tuned
row in the E5 class order (A: PORT_SCAN first) and in the alternative order B
(SYN_FLOOD before PORT_SCAN), which the review of 2026-10-22 rejected.

The calibration JSONL has no labels: every window of the attacker .10 in an
attack run is that run's class, every other window (Victim .20, any source in a
benign run) is BENIGN. If a run's full `eve.json` is present (it is gitignored),
the attacker's TCP flows are also summarised by destination port and by the
Victim's reply flags (0x14 RST-ACK = closed port, 0x12 SYN-ACK = open port).
Calibration data only; it never reads the evaluation captures.
"""

import argparse
import json
import logging
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from ptyxiaki.eval import ATTACK_TYPES, BENIGN  # noqa: E402
from ptyxiaki.eval.jsonlio import read_jsonl  # noqa: E402
from ptyxiaki.eval.rule_baseline import evaluation_filter, run_rules  # noqa: E402
from ptyxiaki.eval.suricata import filter_alerts, is_engine_event, map_alerts, read_eve_alerts  # noqa: E402

SANITY = "experiments/suricata/sanity-calibration"
ATTACKER = "192.168.56.10"
#: Sanity run -> (calibration JSONL, class of the attacker's windows; None for a benign run).
RUNS = {
    "baseline": ("data/calibration/2a2-reextract/baseline.jsonl", None),
    "port_scan": ("data/calibration/2a2-reextract/port_scan.jsonl", "PORT_SCAN"),
    "syn_flood": ("data/calibration/2a2-reextract/syn_flood.jsonl", "SYN_FLOOD"),
    "udp_flood": ("data/calibration/2a2-reextract/udp_flood.jsonl", "UDP_FLOOD"),
    "icmp_flood": ("data/calibration/2a2-reextract/icmp_flood.jsonl", "ICMP_FLOOD"),
    "spread15": ("tests/fixtures/spread15_lab.jsonl", "SYN_FLOOD"),
    "benign_web_light": ("data/calibration/2c1/benign_web_light.jsonl", None),
    "benign_web_busy": ("data/calibration/2c1/benign_web_busy.jsonl", None),
    "benign_ssh": ("data/calibration/2c1/benign_ssh.jsonl", None),
    "http_flood_20": ("data/calibration/2c1/http_flood_20.jsonl", "HTTP_FLOOD"),
    "http_flood_50": ("data/calibration/2c1/http_flood_50.jsonl", "HTTP_FLOOD"),
    "http_flood_200": ("data/calibration/2c1/http_flood_200.jsonl", "HTTP_FLOOD"),
    "ssh_bruteforce_t1": ("data/calibration/2c1/ssh_bruteforce_t1.jsonl", "SSH_BRUTEFORCE"),
    "ssh_bruteforce_t4": ("data/calibration/2c1/ssh_bruteforce_t4.jsonl", "SSH_BRUTEFORCE"),
    "syn_flood_22": ("data/calibration/2c1/syn_flood_22.jsonl", "SYN_FLOOD"),
    "syn_flood_80": ("data/calibration/2c1/syn_flood_80.jsonl", "SYN_FLOOD"),
}
ORDER_A = {name: rank for rank, name in enumerate(ATTACK_TYPES)}
ORDER_B = dict(ORDER_A, SYN_FLOOD=-1)


def window(item: dict) -> tuple:
    return item["ts"], item["window_end"], item["src_ip"]


def pick(classes, order: dict) -> str:
    mapped = [name for name in classes if name in order]
    if mapped:
        return min(mapped, key=order.get)
    return sorted(classes)[0] if classes else BENIGN


def predictions(records: list[dict], alerts: list[dict], order: dict) -> list[str]:
    classes = defaultdict(set)
    for alert in alerts:
        classes[window(alert)].add(alert["attack_type"])
    return [pick(classes.get(window(record), ()), order) for record in records]


def score(records: list[dict], truth: list[str], pred: list[str]) -> str:
    attack = [i for i, label in enumerate(truth) if label != BENIGN]
    benign = [i for i, label in enumerate(truth) if label == BENIGN]
    detected = sum(pred[i] != BENIGN for i in attack)
    right = sum(pred[i] == truth[i] for i in attack)
    fp = Counter(f".{records[i]['src_ip'].rsplit('.', 1)[-1]} {pred[i]}" for i in benign if pred[i] != BENIGN)
    detail = ", ".join(f"{name} {count}" for name, count in sorted(fp.items()))
    return (f"detected {detected}/{len(attack)}, class right {right}/{len(attack)}, "
            f"FP {sum(fp.values())}/{len(benign)}" + (f" ({detail})" if detail else ""))


def flows(path: str) -> str | None:
    if not os.path.exists(path):
        return None
    ports, flags = Counter(), Counter()
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            event = json.loads(line)
            if event.get("event_type") == "flow" and event.get("src_ip") == ATTACKER and event.get("proto") == "TCP":
                ports[event.get("dest_port")] += 1
                flags[(event.get("tcp") or {}).get("tcp_flags_tc")] += 1
    top = ", ".join(f"{port} x{count}" for port, count in ports.most_common(3))
    replies = ", ".join(f"0x{flag} x{count}" for flag, count in flags.most_common(3))
    return f"{len(ports)} destination ports (top: {top}); Victim reply flags: {replies}"


def report() -> list[str]:
    lines = []
    for name, (jsonl, attack_type) in RUNS.items():
        records = read_jsonl(os.path.join(ROOT, jsonl))
        truth = [attack_type if attack_type and r["src_ip"] == ATTACKER else BENIGN for r in records]
        events = [e for e in read_eve_alerts(os.path.join(ROOT, SANITY, name, "eve-alerts.json.gz"))
                  if not is_engine_event(e["alert"]["signature"])]
        mapped = map_alerts(records, events)
        kept = filter_alerts(mapped.alerts, evaluation_filter())
        by_sid = Counter((e["alert"]["signature_id"], e["src_ip"], e["dest_ip"]) for e in events)
        lines += [f"== {name} ({attack_type or 'benign'}): {len(records)} windows, {jsonl}",
                  "   alerts (sid src->dest): " + (", ".join(f"{sid} {src}->{dest} x{count}" for (sid, src, dest), count
                                                        in sorted(by_sid.items())) or "none")
                  + f"; unmatched {mapped.unmatched}",
                  "   rules         : " + score(records, truth, predictions(records, run_rules(records), ORDER_A)),
                  "   tuned order A : " + score(records, truth, predictions(records, kept, ORDER_A)),
                  "   tuned order B : " + score(records, truth, predictions(records, kept, ORDER_B))]
        summary = flows(os.path.join(ROOT, SANITY, name, "eve.json"))
        if summary:
            lines.append("   attacker TCP flows: " + summary)
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-o", "--out", help="also write the report here")
    args = parser.parse_args()
    # The filter logs every protected/whitelisted alert it drops; here they are counted, not listed.
    logging.getLogger("ptyxiaki.detect.rules.filters").setLevel(logging.ERROR)
    text = "\n".join(report()) + "\n"
    sys.stdout.write(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
