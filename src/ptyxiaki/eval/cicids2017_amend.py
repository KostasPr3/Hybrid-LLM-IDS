"""Phase 5C, the amendment of 2026-11-22: the amended manifests, the labels with parts, and the measured times.

    python -m ptyxiaki.eval.cicids2017_amend fw443   --day DAY [--data-dir D] [--pcap-dir P]
    python -m ptyxiaki.eval.cicids2017_amend manifests [--data-dir D]
    python -m ptyxiaki.eval.cicids2017_amend label   --day DAY [--data-dir D]
    python -m ptyxiaki.eval.cicids2017_amend times   [--data-dir D]

New, next to the A2 tooling; nothing existing changes. The A2 manifests (`experiments/cicids2017/manifests/`)
stay as the A2 record. The amendment's decisions (spec, "Amendment 2026-11-22") are applied here:

- (a) SSH-Patator ends at its measured last packet (`extent`).
- (b) Botnet ARES: one OUT_OF_SCOPE line per host, first to last C&C packet.
- NAT rule: a window of 172.16.0.1 (or 172.16.0.2) that the manifest leaves BENIGN stays BENIGN only if all
  its packets from that address are the firewall's own HTTPS replies (TCP to a client that opened a connection
  to 172.16.0.1:443, the FortiGate) or ICMP time-exceeded (traceroute replies). Every other such window is
  OUT_OF_SCOPE: it looks like an attack, or it is not explained.
- (c) and C8: part lines `calibration` / `test` / `excluded` (the port-scan pairs, the cuts of
  `cicids2017_a2_options`).

`label` writes `labelled-amended/<day>.labelled.jsonl` on the data drive with the unchanged
`label.label_for_record` and `label.part_for_record` (each record gets `label` and `part`).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import socket
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path

from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval import cicids2017_a2_options as opt
from ptyxiaki.eval.cicids2017_a2 import (
    DEFAULT_DATA_DIR,
    DEFAULT_PCAP_DIR,
    GROUND_TRUTH,
    OUT_DIR,
    PCAPS,
    SITE,
)
from ptyxiaki.eval.label import (
    Part,
    label_for_record,
    load_manifest,
    load_parts,
    part_for_record,
)
from ptyxiaki.eval.site import REPO_ROOT, load_site
from ptyxiaki.eval.timeutil import parse_iso

AMENDED_DIR = OUT_DIR / "manifests-amended"
AMENDMENT_DATE = "2026-11-22"
#: Attack-side addresses whose BENIGN windows the NAT rule checks.
NAT_RULE_SOURCES = (cic.NAT_ADDRESS, "172.16.0.2")
FIREWALL_HTTPS_PORT = 443
ICMP_TIME_EXCEEDED = 11


def _fw_path(data_dir: str | Path, day: str) -> Path:
    return Path(data_dir) / "scan" / f"{day}.fw443.json.gz"


# --- fw443: the internal clients of the firewall's HTTPS service -------------------------------------------

def firewall_https_clients(path: str | Path, firewall: str = cic.NAT_ADDRESS) -> dict:
    """One pass over a PCAP: every (client, client port) that sends TCP to firewall:443 from 192.168.10.0/24,
    with the TLS certificate names the firewall sends (printable runs after the commonName OID), as evidence."""
    fw = socket.inet_aton(firewall)
    clients: dict[tuple[str, int], list[float]] = {}
    names: Counter = Counter()
    hm = cic._HashedMap(path)
    try:
        data = hm.data
        for ts, linktype, off, caplen in cic.iter_packets(hm):
            ip = cic.ipv4_offset(data, off, caplen, linktype)
            end = off + caplen
            if ip is None or ip + 20 > end or data[ip + 9] != 6:
                continue
            src, dst = bytes(data[ip + 12:ip + 16]), bytes(data[ip + 16:ip + 20])
            if fw not in (src, dst):
                continue
            l4 = ip + (data[ip] & 0x0F) * 4
            if l4 + 14 > end:
                continue
            sport, dport = (data[l4] << 8) | data[l4 + 1], (data[l4 + 2] << 8) | data[l4 + 3]
            if dst == fw and dport == FIREWALL_HTTPS_PORT and src[:3] == b"\xc0\xa8\x0a":
                key = (socket.inet_ntoa(src), sport)
                span = clients.get(key)
                clients[key] = [ts, ts] if span is None else [span[0], ts]
            elif src == fw and sport == FIREWALL_HTTPS_PORT and len(names) < 50:
                start = l4 + (data[l4 + 12] >> 4) * 4
                payload = bytes(data[start:end])
                marker = payload.find(b"\x06\x03\x55\x04\x03")
                if marker >= 0:
                    raw = payload[marker + 7:marker + 7 + payload[marker + 6]] if marker + 7 <= len(payload) else b""
                    names[raw.decode("latin1", "replace")] += 1
        sha = hm.finish()
    finally:
        hm.close()
    return {"pcap": Path(path).name, "sha256": sha, "firewall": firewall,
            "clients": [[c, p, first, last] for (c, p), (first, last) in sorted(clients.items())],
            "certificate_common_names": dict(names.most_common())}


def read_fw(data_dir: str | Path, day: str) -> dict:
    with gzip.open(_fw_path(data_dir, day), "rt", encoding="utf-8") as handle:
        return json.load(handle)


def cmd_fw443(args: argparse.Namespace) -> int:
    out = firewall_https_clients(Path(args.pcap_dir) / PCAPS[args.day])
    path = _fw_path(args.data_dir, args.day)
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(out, handle)
    print(f"{args.day}: {len(out['clients'])} client connections to {out['firewall']}:443, certificate names "
          f"{out['certificate_common_names']} -> {path}", file=sys.stderr)
    return 0


# --- the NAT rule ----------------------------------------------------------------------------------------

def nat_window_is_explained(rows: Iterable[cic.Row], fw_clients: set[tuple[str, int]]) -> bool:
    """True if every packet from the address in the window is a firewall HTTPS reply or an ICMP time-exceeded.

    `rows` are the scan rows (forward, from the address) of the window's seconds. No row means the scan saw no
    packet of the address in the window: not explained.
    """
    rows = list(rows)
    if not rows:
        return False
    for row in rows:
        if row.proto == 6 and (row.dst, row.port) in fw_clients:
            continue
        if row.proto == 1 and row.port == ICMP_TIME_EXCEEDED:
            continue
        return False
    return True


def merge_windows(windows: Sequence[tuple[float, float]]) -> list[tuple[float, float]]:
    """Consecutive windows (one ends where the next starts) become one span."""
    spans: list[list[float]] = []
    for start, end in sorted(windows):
        if spans and abs(spans[-1][1] - start) < 1e-6:
            spans[-1][1] = end
        else:
            spans.append([start, end])
    return [(a, b) for a, b in spans]


def nat_lines(records: Iterable[dict], episodes, rows: Sequence[cic.Row], fw_clients: set[tuple[str, int]],
              sources: Sequence[str] = NAT_RULE_SOURCES) -> tuple[list[dict], Counter]:
    """OUT_OF_SCOPE lines for the unexplained BENIGN windows of `sources`, and the counts per verdict."""
    by_second: dict[tuple[str, int], list[cic.Row]] = defaultdict(list)
    for row in rows:
        if row.forward and row.src in sources:
            by_second[(row.src, row.second)].append(row)
    out: dict[str, list[tuple[float, float]]] = defaultdict(list)
    counts: Counter = Counter()
    for record in records:
        src = record.get("src_ip")
        if src not in sources or label_for_record(record, episodes) != "BENIGN":
            continue
        start, end = parse_iso(record["ts"]), parse_iso(record["window_end"])
        window_rows = [r for s in range(int(start), int(end)) for r in by_second.get((src, s), [])]
        # The same check for every address of `sources` (spec amendment 2026-11-22, item 4): a 172.16.0.2
        # window of ICMP time-exceeded replies only stays BENIGN too.
        if nat_window_is_explained(window_rows, fw_clients):
            counts["benign, explained"] += 1
        else:
            counts["out of scope"] += 1
            out[src].append((start, end))
    lines = []
    for src, windows in sorted(out.items()):
        for start, end in merge_windows(windows):
            lines.append({"attack_type": cic.OUT_OF_SCOPE, "src_ip": src, "t_start": cic.to_iso_precise(start),
                          "t_end": cic.to_iso_precise(end), "name": "NAT rule (amendment 2026-11-22)"})
    return lines, counts


# --- the amended manifests --------------------------------------------------------------------------------

def _part_lines(parts: Sequence[Part]) -> list[dict]:
    return [{"part": p.name, "t_start": cic.to_iso_precise(p.t_start), "t_end": cic.to_iso_precise(p.t_end)}
            for p in parts]


def day_parts(truth: dict) -> dict[str, list[Part]]:
    ssh_end = parse_iso(truth["attacks"]["SSH-Patator"]["extent"]["t_end"])
    return {"monday": opt.monday_parts(truth), "tuesday": opt.tuesday_parts(truth, ssh_end),
            "wednesday": opt.wednesday_parts(truth), "friday": opt.friday_parts(truth, "c1")}


def build_manifests(data_dir: str | Path) -> tuple[dict[str, list[dict]], dict]:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    parts = day_parts(truth)
    manifests: dict[str, list[dict]] = {}
    report: dict = {}
    for day in PCAPS:
        lines = opt._read_manifest_lines(day)
        if day == "tuesday":
            lines = opt.ssh_manifests(lines, truth)["a1"]
        rows = opt._scan_rows(data_dir, day)
        if day == "friday":
            lines = lines + opt.botnet_lines(opt.c2_contacts(rows))
        fw = read_fw(data_dir, day)
        fw_clients = {(c, p) for c, p, _, _ in fw["clients"]}
        records = cic.iter_jsonl(Path(data_dir) / "labelled" / f"{day}.labelled.jsonl")
        extra, counts = nat_lines(records, opt._episodes(lines), rows, fw_clients)
        manifests[day] = lines + extra + _part_lines(parts[day])
        report[day] = {"nat_rule": dict(counts), "nat_lines": len(extra),
                       "fw443_clients": len(fw_clients), "fw443_certificate_names": fw["certificate_common_names"]}
    return manifests, report


def cmd_manifests(args: argparse.Namespace) -> int:
    manifests, report = build_manifests(args.data_dir)
    AMENDED_DIR.mkdir(parents=True, exist_ok=True)
    for day, lines in manifests.items():
        path = AMENDED_DIR / f"{day}.manifest.jsonl"
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(json.dumps(line) + "\n" for line in lines)
        print(f"{day}: {len(lines)} lines -> {path}; NAT rule {report[day]['nat_rule']}", file=sys.stderr)
    with open(AMENDED_DIR / "build-report.json", "w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=1)
        handle.write("\n")
    return 0


# --- labels with parts -----------------------------------------------------------------------------------

def label_parts_stream(records_path: str | Path, manifest: str | Path, out_path: str | Path, site) -> dict:
    """Every record with `label` (label_for_record) and `part` (part_for_record), and the histogram."""
    episodes = load_manifest(str(manifest))
    parts = load_parts(str(manifest))
    histogram: Counter = Counter()
    in_sha, out_sha = hashlib.sha256(), hashlib.sha256()
    count = 0
    with open(records_path, "rb") as raw_in, open(out_path, "wb") as raw_out:
        for line in raw_in:
            in_sha.update(line)
            if not line.strip():
                continue
            record = json.loads(line)
            record["label"] = label_for_record(record, episodes)
            record["part"] = part_for_record(record, parts)
            encoded = (json.dumps(record) + "\n").encode("utf-8")
            out_sha.update(encoded)
            raw_out.write(encoded)
            histogram[(record["label"], record["part"] or "none", cic.source_group(record.get("src_ip", ""), site))] += 1
            count += 1
    return {"records": count, "records_sha256": in_sha.hexdigest(), "labelled_sha256": out_sha.hexdigest(),
            "manifest": Path(manifest).resolve().relative_to(REPO_ROOT).as_posix(),
            "manifest_sha256": hashlib.sha256(Path(manifest).read_bytes()).hexdigest(),
            "histogram": [[*key, value] for key, value in sorted(histogram.items())]}


def amended_labelled(data_dir: str | Path, day: str) -> Path:
    return Path(data_dir) / "labelled-amended" / f"{day}.labelled.jsonl"


def cmd_label(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.cicids2017_a2 import _paths, extraction_finished

    log = _paths(args.data_dir, args.day)["extract_log"]
    if not extraction_finished(log):
        print(f"error: the extraction of {args.day} has not finished ({log} has no 'exit 0')", file=sys.stderr)
        return 2
    out = amended_labelled(args.data_dir, args.day)
    out.parent.mkdir(parents=True, exist_ok=True)
    stats = label_parts_stream(Path(args.data_dir) / "features" / f"{args.day}.jsonl",
                               AMENDED_DIR / f"{args.day}.manifest.jsonl", out, load_site(SITE))
    with open(out.with_name(f"{args.day}.label-stats.json"), "w", encoding="utf-8", newline="\n") as handle:
        json.dump(stats, handle, indent=1)
    print(f"{args.day}: {stats['records']} records -> {out}", file=sys.stderr)
    return 0


# --- measured times (for the amendment text) ---------------------------------------------------------------

def port_span(rows: Sequence[cic.Row], src: str, victim: str, proto: int, port: int | None) -> tuple[float, float] | None:
    hits = [r for r in rows if r.forward and r.src == src and r.dst == victim and r.proto == proto
            and (port is None or r.port == port)]
    if not hits:
        return None
    return min(r.first_ts for r in hits), max(r.last_ts for r in hits)


def cmd_times(args: argparse.Namespace) -> int:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    offset = truth["offset_hours"]
    out = {}
    for day in ("tuesday", "wednesday"):
        rows = opt._scan_rows(args.data_dir, day)
        if day == "tuesday":
            out["FTP-Patator, tcp/21, whole day"] = port_span(rows, cic.NAT_ADDRESS, cic.WEB_SERVER, 6, 21)
            out["SSH-Patator, tcp/22, whole day"] = port_span(rows, cic.NAT_ADDRESS, cic.WEB_SERVER, 6, 22)
        else:
            out["Heartbleed, tcp/444, whole day"] = port_span(rows, cic.NAT_ADDRESS, cic.UBUNTU_SERVER, 6, 444)
            out["Heartbleed, ICMP to .51, whole day"] = port_span(rows, cic.NAT_ADDRESS, cic.UBUNTU_SERVER, 1, None)
    for name, span in out.items():
        print(f"{name}: " + ("-" if span is None else
                              f"{opt._local(span[0], offset)}-{opt._local(span[1], offset)} local "
                              f"({cic.to_iso_precise(span[0])} - {cic.to_iso_precise(span[1])})"))
    for name, attack in truth["attacks"].items():
        ext = attack.get("extent") or {}
        print(f"{name}: manifest {opt._local(attack['first_ts'], offset)}-{opt._local(attack['last_ts'], offset)}, "
              f"extent {opt._local(ext.get('first_ts'), offset)}-{opt._local(ext.get('last_ts'), offset)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval.cicids2017_amend", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="step", required=True)
    for name, func in (("fw443", cmd_fw443), ("manifests", cmd_manifests), ("label", cmd_label), ("times", cmd_times)):
        step = sub.add_parser(name)
        step.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
        if name in ("fw443", "label"):
            step.add_argument("--day", required=True, choices=sorted(PCAPS))
        if name == "fw443":
            step.add_argument("--pcap-dir", default=DEFAULT_PCAP_DIR)
        step.set_defaults(func=func)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
