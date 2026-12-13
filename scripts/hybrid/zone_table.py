#!/usr/bin/env python3
"""Phase 4A H2: where the calibration windows fall in the hybrid zones.

    python scripts/hybrid/zone_table.py [config/hybrid-zones.json]            # tables to stdout
    python scripts/hybrid/zone_table.py --report experiments/hybrid/zones-calibration.md

`--report` rewrites only what follows the `MARKER` line of that file, so the
hand-written decision above it stays.

Reads only `data/calibration/2c1/` and `data/calibration/2a2-reextract/` (the
sets written by the current extractor). Every record goes through the real
rules with their default thresholds, then through the three-zone router of
spec H1/H3 (`ptyxiaki.detect.hybrid.router`), so the counts are what the router
does on these windows.

Labels (the calibration set has no manifest): every record of a benign run is
benign, every Victim (.20) record is benign, and in an attack run the
attacker's (.10) windows are the run's attack class, except a leading window
that carries only ICMP (the capture start probe), which is benign.
"""

import json
import os
import sys
from collections import Counter, defaultdict

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))

from ptyxiaki.detect.hybrid.router import Router  # noqa: E402
from ptyxiaki.detect.hybrid.zones import ZONE_VALUES, load_zones  # noqa: E402
from ptyxiaki.detect.rules.base import parse_iso  # noqa: E402
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules  # noqa: E402
from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS  # noqa: E402

CALIBRATION = os.path.join(REPO, "data", "calibration")
ATTACKER = "192.168.56.10"
ROUTES = ("CLEAR_BENIGN", "ESCALATE", "CONFIRM", "CLEAR_ATTACK")

#: Run file -> class of its attacker windows (BENIGN for the benign runs).
RUNS = {
    "2a2-reextract/baseline.jsonl": "BENIGN",
    "2c1/benign_web_light.jsonl": "BENIGN",
    "2c1/benign_web_busy.jsonl": "BENIGN",
    "2c1/benign_ssh.jsonl": "BENIGN",
    "2c1/http_flood_20.jsonl": "HTTP_FLOOD",
    "2c1/http_flood_50.jsonl": "HTTP_FLOOD",
    "2c1/http_flood_200.jsonl": "HTTP_FLOOD",
    "2c1/ssh_bruteforce_t1.jsonl": "SSH_BRUTEFORCE",
    "2c1/ssh_bruteforce_t4.jsonl": "SSH_BRUTEFORCE",
    "2c1/syn_flood_22.jsonl": "SYN_FLOOD",
    "2c1/syn_flood_80.jsonl": "SYN_FLOOD",
    "2a2-reextract/syn_flood.jsonl": "SYN_FLOOD",
    "2a2-reextract/udp_flood.jsonl": "UDP_FLOOD",
    "2a2-reextract/icmp_flood.jsonl": "ICMP_FLOOD",
    "2a2-reextract/port_scan.jsonl": "PORT_SCAN",
}

MARKER = "<!-- Generated below by scripts/hybrid/zone_table.py; do not edit by hand. -->"

ZONE_CLASS = {"ssh_bruteforce": "SSH_BRUTEFORCE", "http_flood": "HTTP_FLOOD"}


def zone_value(rule_name: str, record: dict) -> float:
    return ZONE_VALUES[rule_name](record)


def rule_zone(value: float, zone: dict) -> str:
    """Where one value sits for one zoned rule, ignoring the other rules."""
    if value >= zone["confirm_max"]:
        return "CLEAR_ATTACK"
    if value >= zone["threshold"]:
        return "CONFIRM"
    if value >= zone["escalate_min"]:
        return "ESCALATE"
    return "CLEAR_BENIGN"


def load() -> list[tuple[str, str, dict]]:
    """(run, label, record) for every calibration record, labelled as the docstring says."""
    rows = []
    for run, run_class in RUNS.items():
        with open(os.path.join(CALIBRATION, run), encoding="utf-8") as handle:
            records = [json.loads(line) for line in handle if line.strip()]
        records.sort(key=lambda r: (r.get("ts", ""), r.get("src_ip", "")))
        attack_started = False
        for record in records:
            label = "BENIGN"
            if run_class != "BENIGN" and record.get("src_ip") == ATTACKER:
                protocols = record["features"].get("protocol_counts", {})
                probe = protocols.get("icmp", 0) and not protocols.get("tcp", 0) and not protocols.get("udp", 0)
                if attack_started or not probe or run_class == "ICMP_FLOOD":
                    attack_started = True
                    label = run_class
            rows.append((run, label, record))
    return rows


def group(label: str, rule_name: str) -> str:
    if label == "BENIGN":
        return "benign"
    return "attack" if label == ZONE_CLASS[rule_name] else "other attack"


def fmt(value: float) -> str:
    return f"{value:g}"


def main(argv: list[str]) -> int:
    args = argv[1:]
    report = None
    if args[:1] == ["--report"]:
        if len(args) < 2:
            raise SystemExit("--report needs a path")
        report, args = args[1], args[2:]
    config_path = args[0] if args else os.path.join(REPO, "config", "hybrid-zones.json")
    if report is None:
        tables(config_path, print)
        return 0
    with open(report, encoding="utf-8") as handle:
        text = handle.read()
    if MARKER not in text:
        raise SystemExit(f"{report}: no marker line {MARKER!r}")
    lines: list[str] = []
    tables(config_path, lines.append)
    with open(report, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text.split(MARKER, 1)[0] + MARKER + "\n\n" + "\n".join(lines) + "\n")
    return 0


def tables(config_path: str, out) -> None:
    with open(config_path, encoding="utf-8") as handle:
        zones = json.load(handle)["zones"]
    rules = load_rules()
    router = Router(load_zones(config_path), rules)  # refuses zones whose thresholds are not the rules'
    engine = RuleEngine(rules, window_seconds=2.0)
    rows = load()

    shown = os.path.relpath(config_path, REPO).replace(os.sep, "/")
    out(f"## Tables\n\nZones from `{shown}`; "
        f"{len(rows)} records from `data/calibration/2c1` and `2a2-reextract`.\n")

    for name, zone in zones.items():
        out(f"### `{name}`: {zone['feature']}\n")
        out(f"ESCALATE [{fmt(zone['escalate_min'])}, {fmt(zone['threshold'])}), "
            f"CONFIRM [{fmt(zone['threshold'])}, {fmt(zone['confirm_max'])}), "
            f"CLEAR_ATTACK >= {fmt(zone['confirm_max'])}. Zone by this rule's value only; "
            "the Victim .20 is counted here but H3 keeps it out of ESCALATE/CONFIRM.\n")
        counts = Counter((rule_zone(zone_value(name, r), zone), group(label, name)) for _, label, r in rows)
        out("| zone | benign | attack | other attack |\n|---|---|---|---|")
        for z in ROUTES:
            out(f"| {z} | {counts[(z, 'benign')]} | {counts[(z, 'attack')]} | {counts[(z, 'other attack')]} |")
        out("")
        out("Per run, attacker .10 windows only (benign runs: .10 was the benign client):\n")
        out("| run | label | windows | min-max value | CLEAR_BENIGN | ESCALATE | CONFIRM | CLEAR_ATTACK |\n"
            "|---|---|---|---|---|---|---|---|")
        per_run = defaultdict(list)
        for run, label, record in rows:
            if record.get("src_ip") == ATTACKER:
                per_run[(run, label)].append(zone_value(name, record))
        for (run, label), values in per_run.items():
            if max(values) == 0:
                continue
            c = Counter(rule_zone(v, zone) for v in values)
            out(f"| `{run}` | {label} | {len(values)} | {fmt(min(values))}-{fmt(max(values))} | "
                + " | ".join(str(c[z]) for z in ROUTES) + " |")
        out("\nRuns not listed have value 0 in every attacker window.\n")

    if "ssh_bruteforce" in zones:
        zone = zones["ssh_bruteforce"]
        out("### SSH: time from attack start to zone entry and to the rule\n")
        out("| run | attack start | enters ESCALATE | rule fires (>= threshold) | earlier by |\n|---|---|---|---|---|")
        for run in ("2c1/ssh_bruteforce_t4.jsonl", "2c1/ssh_bruteforce_t1.jsonl"):
            attack = [(parse_iso(r["window_end"]), zone_value("ssh_bruteforce", r))
                      for rr, label, r in rows if rr == run and label == "SSH_BRUTEFORCE"]
            start = min(t for t, _ in attack) - 2.0
            enter = next((t - start for t, v in attack if v >= zone["escalate_min"]), None)
            fire = next((t - start for t, v in attack if v >= zone["threshold"]), None)
            gap = f"{fire - enter:g} s" if enter is not None and fire is not None else "-"
            out(f"| `{run}` | window_start of first attack window | "
                f"{'never' if enter is None else f'+{enter:g} s'} | {'never' if fire is None else f'+{fire:g} s'} | {gap} |")
        out("\nTimes are window_end minus the start of the first attack window (decision at window close).\n")

    out("### Whole router (all rules, H1 + H3), every record\n")
    counts = Counter()
    for _, label, record in rows:
        column = "BENIGN .20" if record.get("src_ip") in DEFAULT_PROTECTED_HOSTS else label
        counts[(router.route(record, engine.evaluate(record)).route, column)] += 1
    labels = sorted({column for _, column in counts}, key=lambda x: (not x.startswith("BENIGN"), x))
    out("| route | " + " | ".join(labels) + " | total |\n|---|" + "---|" * (len(labels) + 1))
    for z in ROUTES:
        line = [counts[(z, label)] for label in labels]
        out(f"| {z} | " + " | ".join(map(str, line)) + f" | {sum(line)} |")
    total = len(rows)
    to_llm = sum(counts[(z, label)] for z in ("ESCALATE", "CONFIRM") for label in labels)
    out(f"\n`BENIGN` is every benign record except the Victim's; `BENIGN .20` is the Victim's reply traffic "
        "(H3: rules only; its CLEAR_ATTACK hits are port_scan/icmp_flood, which `AlertFilter` drops for the "
        f"protected host). ESCALATE + CONFIRM: {to_llm} of {total} records ({100 * to_llm / total:.1f}%).\n")

    out("### Sensitivity of escalate_min (other bounds as configured; Victim .20 left out, H3)\n")
    out("| rule | escalate_min | benign in ESCALATE | attack in ESCALATE | attack still CLEAR_BENIGN | first entry |\n"
        "|---|---|---|---|---|---|")
    lows = {"ssh_bruteforce": [2, 3, 4, 5, 6], "http_flood": [20, 45, 48, 55, 60, 65, 72]}
    entry_runs = {"ssh_bruteforce": ("2c1/ssh_bruteforce_t4.jsonl", "2c1/ssh_bruteforce_t1.jsonl"),
                  "http_flood": ("2c1/http_flood_20.jsonl", "2c1/http_flood_50.jsonl")}
    for name, values in lows.items():
        if name not in zones:
            continue
        for low in values:
            zone = dict(zones[name], escalate_min=low)
            c = Counter((rule_zone(zone_value(name, r), zone), group(label, name))
                        for _, label, r in rows if r.get("src_ip") not in DEFAULT_PROTECTED_HOSTS)
            entries = []
            for run in entry_runs[name]:
                attack = [(parse_iso(r["window_end"]), zone_value(name, r))
                          for rr, label, r in rows if rr == run and label != "BENIGN"]
                start = min(t for t, _ in attack) - 2.0
                enter = next((t - start for t, v in attack if v >= low), None)
                short = run.split("/")[-1].removesuffix(".jsonl")
                entries.append(f"{short} {'never' if enter is None else f'+{enter:g} s'}")
            out(f"| {name} | {fmt(low)} | {c[('ESCALATE', 'benign')]} | {c[('ESCALATE', 'attack')]} | "
                f"{c[('CLEAR_BENIGN', 'attack')]} | {', '.join(entries)} |")

    out("\n### Sensitivity of confirm_max (other bounds as configured)\n")
    out("| rule | confirm_max | attack in CONFIRM | attack in CLEAR_ATTACK |\n|---|---|---|---|")
    highs = {"ssh_bruteforce": [10, 11, 12, 13, 14], "http_flood": [85, 98, 117, 156, 201]}
    for name, values in highs.items():
        if name not in zones:
            continue
        for high in values:
            zone = dict(zones[name], confirm_max=high)
            c = Counter((rule_zone(zone_value(name, r), zone), group(label, name)) for _, label, r in rows)
            out(f"| {name} | {fmt(high)} | {c[('CONFIRM', 'attack')]} | {c[('CLEAR_ATTACK', 'attack')]} |")
    out("\nNo benign calibration window reaches either rule's threshold, so confirm_max moves only attack windows.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
