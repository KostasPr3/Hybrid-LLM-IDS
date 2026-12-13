"""Phase 5C acceptance A2: ground truth, labels, the label check and the A2 note (spec C1, C2, C5, C6).

    python -m ptyxiaki.eval cicids-a2 scan   --day DAY [--data-dir D] [--pcap-dir P]
    python -m ptyxiaki.eval cicids-a2 truth  [--data-dir D]
    python -m ptyxiaki.eval cicids-a2 label  --day DAY [--data-dir D]
    python -m ptyxiaki.eval cicids-a2 report [--data-dir D] [-o experiments/cicids2017/a2-data.md]

Derived files stay on the data drive (C2): `scan/<day>.scan.json.gz`, `labelled/<day>.labelled.jsonl`
and `labelled/<day>.label-stats.json` under `--data-dir`. What is committed is small: the manifests
(`experiments/cicids2017/manifests/<day>.manifest.jsonl`), the ground-truth summary
(`experiments/cicids2017/ground-truth.json`) and the A2 note. Features come from the unchanged
extractor (C4), `python -m ptyxiaki.features.extractor --pcap`, into `features/<day>.jsonl`.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval.label import load_manifest
from ptyxiaki.eval.site import REPO_ROOT, load_site

SITE = "cicids2017"
DEFAULT_DATA_DIR = "E:/ptyxiaki-data/cicids2017"
DEFAULT_PCAP_DIR = "E:/cicdis"
OUT_DIR = REPO_ROOT / "experiments" / "cicids2017"
MANIFEST_DIR = OUT_DIR / "manifests"
GROUND_TRUTH = OUT_DIR / "ground-truth.json"
DEFAULT_NOTE = OUT_DIR / "a2-data.md"

#: The day's PCAP as published (the Wednesday file is spelled with a lower-case w).
PCAPS = {
    "monday": "Monday-WorkingHours.pcap",
    "tuesday": "Tuesday-WorkingHours.pcap",
    "wednesday": "Wednesday-workingHours.pcap",
    "friday": "Friday-WorkingHours.pcap",
}

#: Port-scan runs are split where the source is silent towards the victim for longer than this.
SCAN_GAP_SECONDS = 60.0
#: `activity_extent` (reported only): how far past the documented interval the same traffic goes on.
EXTENT_GAP_SECONDS = 60.0

#: C1: DDoS LOIT counts as an HTTP request flood when nearly all its packets to the victim are TCP/80
#: and at least half of the TCP/80 segments with a payload carry an HTTP request line.
DDOS_TCP80_SHARE = 0.9
DDOS_REQUEST_SHARE = 0.5


def _paths(data_dir: str | Path, day: str) -> dict[str, Path]:
    root = Path(data_dir)
    return {
        "scan": root / "scan" / f"{day}.scan.json.gz",
        "features": root / "features" / f"{day}.jsonl",
        "labelled": root / "labelled" / f"{day}.labelled.jsonl",
        "stats": root / "labelled" / f"{day}.label-stats.json",
        "extract_log": root / "logs" / f"{day}.extract.log",
    }


def _iso(epoch: float | None) -> str | None:
    return cic.to_iso_precise(epoch)


def _local(epoch: float | None, offset_hours: int) -> str:
    if epoch is None:
        return "-"
    return datetime.fromtimestamp(epoch + offset_hours * 3600, tz=timezone.utc).strftime("%H:%M:%S")


# --- scan -------------------------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    paths = _paths(args.data_dir, args.day)
    paths["scan"].parent.mkdir(parents=True, exist_ok=True)
    scan = cic.scan_pcap(Path(args.pcap_dir) / PCAPS[args.day], progress=args.progress)
    cic.write_scan(scan, paths["scan"])
    print(f"{args.day}: {scan['packets']} packets, {len(scan['rows'])} rows, sha256 {scan['sha256']} -> "
          f"{paths['scan']}", file=sys.stderr)
    return 0


# --- ground truth (C5, C1) --------------------------------------------------------------------------

def ddos_is_http_flood(check: dict) -> bool:
    if not check["packets"] or not check["tcp80_payload_packets"]:
        return False
    return (check["tcp80_packets"] / check["packets"] >= DDOS_TCP80_SHARE
            and check["http_requests"] / check["tcp80_payload_packets"] >= DDOS_REQUEST_SHARE)


def build_truth(data_dir: str | Path) -> dict:
    scans = {day: cic.read_scan(_paths(data_dir, day)["scan"]) for day in PCAPS}
    rows = {day: cic.scan_rows(scan) for day, scan in scans.items()}
    offsets = cic.estimate_offset({day: rows[day] for day in PCAPS if day != "monday"})
    offset = offsets[0]["offset_hours"]
    measured = {a.name: cic.measure_attack(rows[a.day], a, offset) for a in cic.SCHEDULE}
    extents = {}
    for attack in cic.SCHEDULE:
        m = measured[attack.name]
        extent = cic.activity_extent(rows[attack.day], attack, offset, m.src, EXTENT_GAP_SECONDS) if m.src else None
        extents[attack.name] = None if extent is None else {"first_ts": extent[0], "last_ts": extent[1],
                                                            "t_start": _iso(extent[0]), "t_end": _iso(extent[1])}
    scan_attack = next(a for a in cic.SCHEDULE if a.attack_type == "PORT_SCAN")
    runs = cic.port_scan_runs(rows["friday"], scan_attack, offset, measured[scan_attack.name].src, SCAN_GAP_SECONDS)
    ddos_attack = next(a for a in cic.SCHEDULE if a.name == "DDoS LOIT")
    ddos = cic.http_flood_check(rows["friday"], ddos_attack, offset, measured[ddos_attack.name].src)
    override = {} if ddos_is_http_flood(ddos) else {"DDoS LOIT": cic.OUT_OF_SCOPE}
    manifests = {}
    for day in PCAPS:
        day_measured = [measured[a.name] for a in cic.SCHEDULE if a.day == day]
        manifests[day] = cic.manifest_lines(day_measured, {scan_attack.name: runs}, override)
    # Attack-side traffic to the victim servers on Monday (benign only): should be none.
    victims = load_site(SITE).victim_servers
    monday = Counter()
    for r in rows["monday"]:
        if r.forward and r.dst in victims:
            monday[f"{r.src} -> {r.dst} {cic.PROTO_NAMES.get(r.proto, r.proto)}/{r.port}"] += r.packets
    return {
        "offset_hours": offset,
        "offset_table": offsets[:5],
        "pcaps": {day: {k: scan[k] for k in ("file", "bytes", "sha256", "packets", "ipv4", "not_ipv4", "out_of_order",
                                              "max_backward_seconds", "linktypes")}
                  | {"first": _iso(scan["first_ts"]), "last": _iso(scan["last_ts"]), "rows": len(scan["rows"])}
                  for day, scan in scans.items()},
        "attacks": {name: m.as_dict() | {"extent": extents[name]} for name, m in measured.items()},
        "scan_gap_seconds": SCAN_GAP_SECONDS,
        "extent_gap_seconds": EXTENT_GAP_SECONDS,
        "port_scan_runs": [run.__dict__ | {"t_start": _iso(run.first_ts), "t_end": _iso(run.last_ts)} for run in runs],
        "ddos_check": ddos | {"http_request_flood": ddos_is_http_flood(ddos),
                              "criterion": f"TCP/80 share >= {DDOS_TCP80_SHARE} and request lines per TCP/80 "
                                           f"payload segment >= {DDOS_REQUEST_SHARE}"},
        "monday_attack_side_to_victims": dict(monday.most_common(20)),
        "manifests": manifests,
    }


def cmd_truth(args: argparse.Namespace) -> int:
    truth = build_truth(args.data_dir)
    MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
    for day, lines in truth["manifests"].items():
        path = MANIFEST_DIR / f"{day}.manifest.jsonl"
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(json.dumps(line) + "\n" for line in lines)
        print(f"{day}: {len(lines)} manifest lines -> {path}", file=sys.stderr)
    with open(GROUND_TRUTH, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(truth, handle, indent=1)
        handle.write("\n")
    print(f"offset {truth['offset_hours']:+d} h; ground truth -> {GROUND_TRUTH}", file=sys.stderr)
    return 0


# --- labelling --------------------------------------------------------------------------------------

def extraction_finished(log: Path) -> bool:
    return log.exists() and "exit 0" in log.read_text(encoding="utf-8", errors="replace")


def cmd_label(args: argparse.Namespace) -> int:
    paths = _paths(args.data_dir, args.day)
    if not extraction_finished(paths["extract_log"]):
        print(f"error: the extraction of {args.day} has not finished ({paths['extract_log']} has no 'exit 0')",
              file=sys.stderr)
        return 2
    manifest = MANIFEST_DIR / f"{args.day}.manifest.jsonl"
    episodes = load_manifest(str(manifest))
    paths["labelled"].parent.mkdir(parents=True, exist_ok=True)
    stats = cic.label_stream(paths["features"], episodes, paths["labelled"], load_site(SITE))
    stats["manifest"] = manifest.relative_to(REPO_ROOT).as_posix()
    stats["manifest_sha256"] = _sha256(manifest)
    with open(paths["stats"], "w", encoding="utf-8", newline="\n") as handle:
        json.dump(stats, handle, indent=1)
    print(f"{args.day}: {stats['records']} records labelled -> {paths['labelled']}", file=sys.stderr)
    for label, groups in stats["histogram"].items():
        print(f"  {label}: {sum(groups.values())} {groups}", file=sys.stderr)
    return 0


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- the label check (C6) and the detectors on FTP-Patator (C1) ---------------------------------------

def label_check(data_dir: str | Path, truth: dict) -> dict:
    """Per in-scope class: labelled attack windows, and those with no attack traffic (features / packets)."""
    offset = truth["offset_hours"]
    out: dict = {"classes": defaultdict(lambda: Counter()), "ftp_records": []}
    attacks_by_day = defaultdict(list)
    for attack in cic.SCHEDULE:
        attacks_by_day[attack.day].append(attack)
    for day in PCAPS:
        labelled = _paths(data_dir, day)["labelled"]
        if not labelled.exists():
            continue
        scan_rows = cic.scan_rows(cic.read_scan(_paths(data_dir, day)["scan"]))
        per_attack = {}
        for attack in attacks_by_day[day]:
            src = truth["attacks"][attack.name]["src"]
            if src:
                per_attack[attack.name] = (attack, cic.victim_port_packets(scan_rows, src, attack.victim, attack.port))
        ftp = truth["attacks"].get("FTP-Patator", {})
        for record in cic.iter_jsonl(labelled):
            label = record.get("label")
            if label in ("BENIGN", None):
                continue
            ts = cic.parse_iso(record["ts"])
            if label == cic.OUT_OF_SCOPE:
                if day == "tuesday" and ftp.get("src") == record.get("src_ip") and \
                        ftp["first_ts"] - 2 <= ts <= ftp["last_ts"]:
                    out["ftp_records"].append(record)
                continue
            owner = next((name for name, (attack, _) in per_attack.items() if attack.attack_type == label
                          and _within(ts, attack, offset)), None)
            counter = out["classes"][(label, owner or "?")]
            counter["windows"] += 1
            if cic.window_is_empty(record):
                counter["empty_by_features"] += 1
            if owner is not None and cic.packets_in_window(per_attack[owner][1], record) == 0:
                counter["no_packets_to_victim_port"] += 1
    return out


def _within(ts: float, attack: cic.Attack, offset: int) -> bool:
    start, end = attack.utc_interval(offset)
    return start - 2 <= ts <= end


def ftp_reaction(records: list[dict]) -> dict:
    """C1: how the existing detectors (condition T: lab thresholds, frozen models) answer FTP-Patator windows."""
    from ptyxiaki.eval import ml_baseline as ml
    from ptyxiaki.eval.metrics import predictions_from_alerts
    from ptyxiaki.eval.ml_eval03 import check_versions, load_frozen_models
    from ptyxiaki.eval.ml_report import DEFAULT_MODEL_DIR, versions
    from ptyxiaki.eval.rule_baseline import evaluation_filter, run_rules

    site = load_site(SITE)
    sets = {"whitelist": site.whitelist, "protected_hosts": site.protected_hosts}
    result = {"windows": len(records)}
    filter_logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = filter_logger.level
    filter_logger.setLevel(logging.ERROR)
    try:
        _, y_pred, _ = predictions_from_alerts(records, run_rules(records, **sets))
        result["rules"] = dict(Counter(y_pred))
        manifest = json.loads((REPO_ROOT / DEFAULT_MODEL_DIR / "models.json").read_text(encoding="utf-8"))
        check_versions(manifest.get("versions") or {}, versions())
        for name, model in load_frozen_models("cicids2017-tuesday-ftp", REPO_ROOT / DEFAULT_MODEL_DIR).items():
            alerts = ml.predict_alerts(model, records, evaluation_filter(**sets))
            _, y_pred, _ = predictions_from_alerts(records, alerts)
            result[ml.MODEL_LABELS[name]] = dict(Counter(y_pred))
    finally:
        filter_logger.setLevel(level)
    return result


# --- the note -----------------------------------------------------------------------------------------

def _table(header: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


GROUPS = ("victim servers", "other internal", "NAT address", "other external")


def _share(count: int, total: int) -> str:
    return f"{count} ({count / total:.1%})" if total else "0"


def render_note(data_dir: str | Path, truth: dict, check: dict, ftp: dict | None) -> str:
    offset = truth["offset_hours"]
    lines = ["# Phase 5C A2: CIC-IDS2017 data, ground truth and label check", "",
             (f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
             "`python -m ptyxiaki.eval cicids-a2 report`. Spec: `docs/specs/phase-5c-cicids2017.md`."), ""]

    lines += ["## PCAPs", ""]
    lines += _table(["day", "file", "bytes", "packets", "IPv4", "out of order (max s back)", "first (UTC)", "last (UTC)"],
                    [[day, p["file"], f"{p['bytes']:,}", f"{p['packets']:,}", f"{p['ipv4']:,}",
                      f"{p['out_of_order']:,} ({p['max_backward_seconds']})", p["first"], p["last"]]
                     for day, p in truth["pcaps"].items()])
    lines += ["", "SHA-256 (also in `experiments/cicids2017/README.md`):", "", "```"]
    lines += [f"{p['sha256']}  {p['file']}" for p in truth["pcaps"].values()]
    lines += ["```", ""]

    lines += ["## Time-zone offset (C5)", "",
              (f"Measured: local = UTC {offset:+d} h. For each whole-hour offset, the attack packets (source on the "
              "attack side, to the documented victim and port) that fall inside the documented intervals:"), ""]
    lines += _table(["offset (h)", "attacks with packets", "packets inside"] + [a.name for a in cic.SCHEDULE],
                    [[row["offset_hours"], row["attacks_with_packets"], f"{row['packets']:,}"]
                     + [f"{row['per_attack'].get(a.name, 0):,}" for a in cic.SCHEDULE] for row in truth["offset_table"]])
    lines.append("")

    lines += ["## Ground truth per attack (C5)", "",
              ("Source as seen in the capture, first and last packet to the victim on the attack's port inside the "
              "documented interval (the manifest times), and the same traffic in the 30 min before and after the "
              f"interval, cut where a neighbouring attack of the day begins or ends (the margin in minutes is in brackets). `extent` grows the episode past the interval while the gap stays <= {truth['extent_gap_seconds']:.0f} s "
              "(reported only; the manifest follows C5)."), ""]
    rows = []
    for a in cic.SCHEDULE:
        m = truth["attacks"][a.name]
        ext = m["extent"] or {}
        rows.append([a.day, a.name, a.attack_type, f"{a.victim}:{a.port if a.port else 'any'}",
                     f"{a.local_start[11:]}-{a.local_end[11:]}", m["src"] or "-",
                     f"{_local(m['first_ts'], offset)}-{_local(m['last_ts'], offset)}", f"{m['packets']:,}",
                     f"{m['packets_before']:,} ({m['margin_before_seconds'] // 60})",
                     f"{m['packets_after']:,} ({m['margin_after_seconds'] // 60})",
                     f"{_local(ext.get('first_ts'), offset)}-{_local(ext.get('last_ts'), offset)}"])
    lines += _table(["day", "attack", "class", "victim:port", "page (local)", "source seen", "measured (local)",
                     "packets inside", "before (min)", "after (min)", "extent (local)"], rows)
    lines += ["", "Other sources seen in the intervals (packets):", ""]
    for a in cic.SCHEDULE:
        others = {k: v for k, v in truth["attacks"][a.name]["sources"].items() if k != truth["attacks"][a.name]["src"]}
        if others:
            lines.append(f"- {a.name}: {others}")
    lines.append("")

    lines += [f"## Port-scan runs (gap > {truth['scan_gap_seconds']:.0f} s splits a run)", ""]
    lines += _table(["run", "start (local)", "end (local)", "seconds", "packets", "ports", "SYN only", "protocols"],
                    [[i, _local(r["first_ts"], offset), _local(r["last_ts"], offset),
                      f"{r['last_ts'] - r['first_ts']:.1f}", f"{r['packets']:,}", f"{r['ports']:,}",
                      f"{r['syn_only']:,}", r["protocols"]] for i, r in enumerate(truth["port_scan_runs"], start=1)])
    lines.append("")

    d = truth["ddos_check"]
    lines += ["## DDoS LOIT check (C1)", "",
              f"Criterion: {d['criterion']}. Result: **{'HTTP request flood -> HTTP_FLOOD' if d['http_request_flood'] else 'not an HTTP request flood -> OUT_OF_SCOPE'}**.", ""]
    lines += _table(["packets to victim", "by protocol", "TCP/80", "TCP/80 SYN only", "TCP/80 with payload",
                     "HTTP request lines", "active s", "duration s", "requests/active s (median, max)"],
                    [[f"{d['packets']:,}", d["by_protocol"], f"{d['tcp80_packets']:,}", f"{d['tcp80_syn_only']:,}",
                      f"{d['tcp80_payload_packets']:,}", f"{d['http_requests']:,}", d["active_seconds"],
                      d["duration_seconds"], (f"{d['requests_per_active_second_median']}, "
                      f"{d['requests_per_active_second_max']}")]])
    lines.append("")
    if truth["monday_attack_side_to_victims"]:
        lines += [("Monday (benign only), attack-side traffic to the victim servers: "
                  f"{truth['monday_attack_side_to_victims']}"), ""]
    else:
        lines += ["Monday (benign only): no attack-side traffic to the victim servers.", ""]

    lines += ["## Manifests", ""]
    for day, manifest in truth["manifests"].items():
        lines.append(f"- `experiments/cicids2017/manifests/{day}.manifest.jsonl`: {len(manifest)} lines")
    lines.append("")

    lines += ["## Label histograms", ""]
    for day in PCAPS:
        stats_path = _paths(data_dir, day)["stats"]
        if not stats_path.exists():
            lines += [f"### {day}: not labelled yet", ""]
            continue
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        lines += [f"### {day} ({stats['records']:,} records, {stats['first_ts']} - {stats['last_window_end']})", ""]
        lines += _table(["label", *GROUPS, "total"],
                        [[label, *[f"{groups.get(g, 0):,}" for g in GROUPS], f"{sum(groups.values()):,}"]
                         for label, groups in stats["histogram"].items()])
        lines += ["", (f"Features SHA-256 `{stats['records_sha256']}`, labelled SHA-256 `{stats['labelled_sha256']}`, "
                      f"manifest SHA-256 `{stats['manifest_sha256']}`."), ""]

    lines += ["## Label check (C6)", "",
              ("Labelled attack windows with no attack traffic. By features: SSH_BRUTEFORCE with no completed connection "
              "to port 22 in the window, HTTP_FLOOD with no HTTP request line, PORT_SCAN with fewer than two "
              "destination ports. By packets: no packet from the source to the victim on the attack's port "
              "(any port for the scan) inside the window. They stay labelled (C6)."), ""]
    rows = []
    for (label, owner), counter in sorted(check["classes"].items()):
        windows = counter["windows"]
        rows.append([label, owner, windows, _share(counter["empty_by_features"], windows),
                     _share(counter["no_packets_to_victim_port"], windows)])
    lines += _table(["class", "attack", "windows", "empty by features", "no packets to victim:port"], rows)
    lines.append("")

    lines += ["## Existing detectors on FTP-Patator windows (C1, unscored)", ""]
    if ftp is None:
        lines += ["Not run yet (Tuesday not labelled).", ""]
    else:
        lines += [(f"{ftp['windows']} windows labelled OUT_OF_SCOPE (FTP-Patator, source "
                  f"{truth['attacks']['FTP-Patator']['src']}). Condition T: lab thresholds, the frozen Phase 5A models, "
                  "the CIC-IDS2017 site filter. Predicted class per window:"), ""]
        lines += _table(["detector", "predictions"],
                        [[name, value] for name, value in ftp.items() if name != "windows"])
        lines.append("")
    return "\n".join(lines) + "\n"


def cmd_report(args: argparse.Namespace) -> int:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    check = label_check(args.data_dir, truth)
    ftp = ftp_reaction(check["ftp_records"]) if check["ftp_records"] else None
    text = render_note(args.data_dir, truth, check, ftp)
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


def add_arguments(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="step", required=True)
    for name, func, help_text in (("scan", cmd_scan, "scan one day's PCAP (SHA-256, attack-side table)"),
                                  ("truth", cmd_truth, "offset, ground truth and manifests from the scans"),
                                  ("label", cmd_label, "label one day's records with the manifest"),
                                  ("report", cmd_report, "write the A2 note")):
        step = sub.add_parser(name, help=help_text)
        step.add_argument("--data-dir", default=DEFAULT_DATA_DIR, help=f"derived files (default {DEFAULT_DATA_DIR})")
        if name in ("scan", "label"):
            step.add_argument("--day", required=True, choices=sorted(PCAPS))
        if name == "scan":
            step.add_argument("--pcap-dir", default=DEFAULT_PCAP_DIR)
            step.add_argument("--progress", action="store_true")
        if name == "report":
            step.add_argument("-o", "--out", default=str(DEFAULT_NOTE))
        step.set_defaults(func=func)
