"""Phase 5C A2: the three open decisions (a, b, c) and the proposed split (C8), with the numbers of both versions.

    python -m ptyxiaki.eval.cicids2017_a2_options [--data-dir D] [-o experiments/cicids2017/a2-options.md]

New and read-only on everything that exists. It reads the ground truth, the committed manifests, the scans and
the labelled records of `cicids-a2 label`, relabels in memory with the unchanged `label.label_for_record` under
the alternative manifests, assigns calibration / test parts with the unchanged `label.part_for_record`, and
writes one new note. No manifest, label file, default or reported number changes: which version is kept is
decided by the user and fixed in the spec's amendment (C8).

(a) SSH-Patator: the manifest as committed (C5: first and last packet inside the documented 14:00-15:00) or
    the measured activity, which runs on to 15:11 local (`extent` in the ground truth).
(b) Botnet ARES on Friday: its C&C traffic (the bots 192.168.10.5/.8/.9/.14/.15 and the server
    205.174.165.73) as BENIGN, as committed (no manifest line), or as OUT_OF_SCOPE, one line per host from its
    first to its last C&C packet.
(c) The port-scan runs: the first half calibrates (C8 as written), or each pair of similar runs gives its
    first run to calibration and its second to the test, so small and large runs are on both sides.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval.cicids2017_a2 import (
    DEFAULT_DATA_DIR,
    GROUND_TRUTH,
    MANIFEST_DIR,
    OUT_DIR,
    SITE,
)
from ptyxiaki.eval.label import Episode, Part, label_for_record, part_for_record
from ptyxiaki.eval.site import load_site
from ptyxiaki.eval.timeutil import parse_iso

DEFAULT_NOTE = OUT_DIR / "a2-options.md"

CALIBRATION = "calibration"
TEST = "test"
EXCLUDED = "excluded"

#: C1: Friday morning (the botnet's documented hour) is out of scope; the afternoon starts here (local time).
#: The page's Friday morning attack is 10:02-11:02 and the first port scan 13:55, so any time in between works.
FRIDAY_AFTERNOON_LOCAL = "2017-07-07 12:00"

#: Botnet ARES, from the dataset page: the C&C server. The bots are the internal hosts that talk to it.
BOTNET_C2 = "205.174.165.73"

#: (c) The port-scan runs in pairs of similar runs (same tools, same size): the first of each pair calibrates,
#: the second tests. Run 7 (5 s, one port) has no pair and goes to the test, as the later runs do in C8.
SCAN_RUN_PAIRS = ((1, 2), (3, 4), (5, 6), (8, 9))
SCAN_RUN_UNPAIRED_TEST = (7,)


def _midpoint(a: float, b: float) -> float:
    return (a + b) / 2


def _iso(epoch: float | None) -> str:
    return cic.to_iso_precise(epoch) or "-"


def _local(epoch: float | None, offset: int) -> str:
    if epoch is None:
        return "-"
    return datetime.fromtimestamp(epoch + offset * 3600, tz=timezone.utc).strftime("%H:%M:%S")


def _read_manifest_lines(day: str) -> list[dict]:
    path = MANIFEST_DIR / f"{day}.manifest.jsonl"
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _episodes(lines: Sequence[dict]) -> list[Episode]:
    return [Episode.from_dict(line) for line in lines if "attack_type" in line]


# --- (a) SSH-Patator ---------------------------------------------------------------------------------------

def ssh_manifests(lines: Sequence[dict], truth: dict) -> dict[str, list[dict]]:
    """Tuesday's manifest as committed, and with SSH-Patator ending at its measured last packet (extent)."""
    extent = truth["attacks"]["SSH-Patator"]["extent"]
    measured = []
    for line in lines:
        line = dict(line)
        if line.get("name") == "SSH-Patator":
            line["t_end"] = extent["t_end"]
        measured.append(line)
    return {"a0": [dict(line) for line in lines], "a1": measured}


# --- (b) Botnet C&C ----------------------------------------------------------------------------------------

@dataclass
class Contact:
    seconds: set[int]
    first_ts: float
    last_ts: float
    packets: int


def c2_contacts(rows: Sequence[cic.Row], c2: str = BOTNET_C2) -> dict[str, Contact]:
    """Every host that exchanges packets with the C&C server, and the C&C server itself (all its packets)."""
    out: dict[str, Contact] = {}

    def add(host: str, row: cic.Row) -> None:
        contact = out.get(host)
        if contact is None:
            out[host] = Contact({row.second}, row.first_ts, row.last_ts, row.packets)
        else:
            contact.seconds.add(row.second)
            contact.first_ts = min(contact.first_ts, row.first_ts)
            contact.last_ts = max(contact.last_ts, row.last_ts)
            contact.packets += row.packets

    for row in rows:
        if c2 not in (row.src, row.dst):
            continue
        add(row.dst if row.src == c2 else row.src, row)
        add(c2, row)
    return out


def botnet_lines(contacts: dict[str, Contact]) -> list[dict]:
    """(b) OUT_OF_SCOPE lines: one per host, from its first to its last C&C packet."""
    return [{"attack_type": cic.OUT_OF_SCOPE, "src_ip": host, "t_start": _iso(c.first_ts), "t_end": _iso(c.last_ts),
             "name": "Botnet ARES C&C"} for host, c in sorted(contacts.items())]


def has_contact(record: dict, contacts: dict[str, Contact]) -> bool:
    contact = contacts.get(record.get("src_ip"))
    if contact is None:
        return False
    start, end = parse_iso(record["ts"]), parse_iso(record["window_end"])
    return any(second in contact.seconds for second in range(int(start), int(end)))  # as `packets_in_window`


# --- (c) and C8: the parts -----------------------------------------------------------------------------------

def scan_assignment(version: str, runs: int) -> dict[int, str]:
    """Run number -> part. c0: C8 as written, the first half (runs 1-4 of 9) calibrates. c0': runs 1-5.
    c1: the first run of each pair calibrates."""
    if version == "c0":
        return {n: CALIBRATION if n <= runs // 2 else TEST for n in range(1, runs + 1)}
    if version == "c0'":
        return {n: CALIBRATION if n <= (runs + 1) // 2 else TEST for n in range(1, runs + 1)}
    if version == "c1":
        out = {n: TEST for n in SCAN_RUN_UNPAIRED_TEST}
        for first, second in SCAN_RUN_PAIRS:
            out[first], out[second] = CALIBRATION, TEST
        missing = set(range(1, runs + 1)) - set(out)
        if missing:
            raise ValueError(f"runs {sorted(missing)} have no part in c1")
        return out
    raise ValueError(f"unknown scan version {version!r}")


def merge_parts(blocks: Sequence[tuple[str, float, float]]) -> list[Part]:
    """Adjacent blocks with the same part become one Part."""
    parts: list[Part] = []
    for name, start, end in blocks:
        if end <= start:
            continue
        if parts and parts[-1].name == name and parts[-1].t_end == start:
            parts[-1] = Part(name, parts[-1].t_start, end)
        else:
            parts.append(Part(name, start, end))
    return parts


def friday_parts(truth: dict, version: str) -> list[Part]:
    """Friday: morning excluded (C1); each port-scan run's part reaches to the midpoint of the gap to the next
    run; the DDoS LOIT first half calibrates and the second half tests (C8, split at its midpoint)."""
    offset = truth["offset_hours"]
    first = parse_iso(truth["pcaps"]["friday"]["first"]) - 1
    last = parse_iso(truth["pcaps"]["friday"]["last"]) + 10
    afternoon = cic._local_to_epoch(FRIDAY_AFTERNOON_LOCAL, offset)
    runs = truth["port_scan_runs"]
    assignment = scan_assignment(version, len(runs))
    ddos = truth["attacks"]["DDoS LOIT"]
    ddos_mid = _midpoint(ddos["first_ts"], ddos["last_ts"])
    edges = [afternoon]
    for current, following in itertools.pairwise(runs):
        edges.append(_midpoint(current["last_ts"], following["first_ts"]))
    edges.append(_midpoint(runs[-1]["last_ts"], ddos["first_ts"]))
    blocks = [(EXCLUDED, first, afternoon)]
    blocks += [(assignment[n], edges[n - 1], edges[n]) for n in range(1, len(runs) + 1)]
    blocks += [(CALIBRATION, edges[-1], ddos_mid), (TEST, ddos_mid, last)]
    return merge_parts(blocks)


def tuesday_parts(truth: dict, ssh_end_ts: float) -> list[Part]:
    """Tuesday: cut at the midpoint of SSH-Patator (C8, one instance); before calibrates, after tests."""
    first = parse_iso(truth["pcaps"]["tuesday"]["first"]) - 1
    last = parse_iso(truth["pcaps"]["tuesday"]["last"]) + 10
    cut = _midpoint(truth["attacks"]["SSH-Patator"]["first_ts"], ssh_end_ts)
    return merge_parts([(CALIBRATION, first, cut), (TEST, cut, last)])


def wednesday_parts(truth: dict) -> list[Part]:
    """Wednesday: Hulk calibrates, GoldenEye tests (C8); cut halfway between Hulk's measured last packet
    (extent) and GoldenEye's first."""
    first = parse_iso(truth["pcaps"]["wednesday"]["first"]) - 1
    last = parse_iso(truth["pcaps"]["wednesday"]["last"]) + 10
    hulk = truth["attacks"]["DoS Hulk"]
    hulk_end = (hulk.get("extent") or {}).get("last_ts") or hulk["last_ts"]
    cut = _midpoint(hulk_end, truth["attacks"]["DoS GoldenEye"]["first_ts"])
    return merge_parts([(CALIBRATION, first, cut), (TEST, cut, last)])


def monday_parts(truth: dict) -> list[Part]:
    first = parse_iso(truth["pcaps"]["monday"]["first"]) - 1
    last = parse_iso(truth["pcaps"]["monday"]["last"]) + 10
    return [Part(CALIBRATION, first, last)]


# --- the counts ----------------------------------------------------------------------------------------------

def _labelled(data_dir: str | Path, day: str) -> Path:
    return Path(data_dir) / "labelled" / f"{day}.labelled.jsonl"


def _scan_rows(data_dir: str | Path, day: str) -> list[cic.Row]:
    return cic.scan_rows(cic.read_scan(Path(data_dir) / "scan" / f"{day}.scan.json.gz"))


def _run_of(record: dict, scan_lines: Sequence[dict]) -> int | None:
    start, end = parse_iso(record["ts"]), parse_iso(record["window_end"])
    best, best_overlap = None, 0.0
    for line in scan_lines:
        overlap = min(end, parse_iso(line["t_end"])) - max(start, parse_iso(line["t_start"]))
        if overlap > best_overlap:
            best, best_overlap = line["run"], overlap
    return best


def count_day(records, label_variants: dict[str, list[Episode]], part_variants: dict[str, list[Part]],
              site, extra=None) -> dict:
    """{(label variant, part variant): Counter[(label, part)]} and per label variant the source groups."""
    table: dict[tuple[str, str], Counter] = defaultdict(Counter)
    groups: dict[str, Counter] = defaultdict(Counter)
    for record in records:
        labels = {name: label_for_record(record, episodes) for name, episodes in label_variants.items()}
        parts = {name: part_for_record(record, parts) for name, parts in part_variants.items()}
        group = cic.source_group(record.get("src_ip", ""), site)
        for lname, label in labels.items():
            groups[lname][(label, group)] += 1
            for pname, part in parts.items():
                table[(lname, pname)][(label, part or EXCLUDED)] += 1
        if extra is not None:
            extra(record, labels, parts)
    return {"table": table, "groups": groups}


def analyse(data_dir: str | Path) -> dict:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    site = load_site(SITE)
    offset = truth["offset_hours"]
    out: dict = {"truth": truth}

    # Monday and Wednesday: one version each.
    for day, parts in (("monday", monday_parts(truth)), ("wednesday", wednesday_parts(truth))):
        episodes = _episodes(_read_manifest_lines(day))
        result = count_day(cic.iter_jsonl(_labelled(data_dir, day)), {"-": episodes}, {"-": parts}, site)
        out[day] = {"parts": parts, **result}

    # Tuesday, (a).
    lines = _read_manifest_lines("tuesday")
    variants = ssh_manifests(lines, truth)
    ssh_end = {name: parse_iso(next(line for line in v if line.get("name") == "SSH-Patator")["t_end"])
               for name, v in variants.items()}
    tue_parts = {name: tuesday_parts(truth, end) for name, end in ssh_end.items()}
    ssh_packets = cic.victim_port_packets(_scan_rows(data_dir, "tuesday"), truth["attacks"]["SSH-Patator"]["src"],
                                          cic.WEB_SERVER, 22)
    c6: dict[str, Counter] = defaultdict(Counter)

    def tuesday_extra(record, labels, parts):
        for name, label in labels.items():
            if record.get("src_ip") != truth["attacks"]["SSH-Patator"]["src"]:
                continue
            packets = cic.packets_in_window(ssh_packets, record)
            if label == "SSH_BRUTEFORCE":
                c6[name]["windows"] += 1
                c6[name][f"windows_{parts[name] or EXCLUDED}"] += 1
                if cic.window_is_empty(record | {"label": label}):
                    c6[name]["empty_by_features"] += 1
                if packets == 0:
                    c6[name]["no_packets_to_22"] += 1
            elif label == "BENIGN" and packets:
                c6[name]["benign_with_ssh_packets"] += 1
                c6[name]["benign_ssh_packets"] += packets

    result = count_day(cic.iter_jsonl(_labelled(data_dir, "tuesday")),
                       {name: _episodes(v) for name, v in variants.items()},
                       {name: tue_parts[name] for name in variants}, site, tuesday_extra)
    out["tuesday"] = {"parts": tue_parts, "ssh_end": ssh_end, "c6": c6, **result}

    # Friday, (b) and (c).
    lines = _read_manifest_lines("friday")
    rows = _scan_rows(data_dir, "friday")
    contacts = c2_contacts(rows)
    bot_lines = botnet_lines(contacts)
    afternoon = cic._local_to_epoch(FRIDAY_AFTERNOON_LOCAL, offset)
    fri_label_variants = {"b0": _episodes(lines), "b1": _episodes(lines + bot_lines)}
    fri_parts = {v: friday_parts(truth, v) for v in ("c0", "c0'", "c1")}
    scan_lines = [line for line in lines if line.get("attack_type") == "PORT_SCAN"]
    per_run: dict[int, Counter] = defaultdict(Counter)
    botnet: Counter = Counter()
    ddos_mid = _midpoint(truth["attacks"]["DDoS LOIT"]["first_ts"], truth["attacks"]["DDoS LOIT"]["last_ts"])

    def friday_extra(record, labels, parts):
        if labels["b0"] == "PORT_SCAN":
            run = _run_of(record, scan_lines)
            per_run[run]["windows"] += 1
            if cic.window_is_empty(record | {"label": "PORT_SCAN"}):
                per_run[run]["empty_by_features"] += 1
        if labels["b0"] == "HTTP_FLOOD":
            half = "first half" if (parse_iso(record["ts"]) + parse_iso(record["window_end"])) / 2 < ddos_mid else "second half"
            per_run[f"DDoS LOIT {half}"]["windows"] += 1
            if cic.window_is_empty(record):
                per_run[f"DDoS LOIT {half}"]["empty_by_features"] += 1
        if record.get("src_ip") in contacts:
            when = "afternoon" if parse_iso(record["ts"]) >= afternoon else "morning"
            contact = has_contact(record, contacts)
            botnet[(when, "windows")] += 1
            botnet[(when, "with C&C packets")] += contact
            for name in ("b0", "b1"):
                botnet[(when, f"{name} {labels[name]}")] += 1
                botnet[(when, f"{name} {labels[name]}, with C&C packets")] += contact

    result = count_day(cic.iter_jsonl(_labelled(data_dir, "friday")), fri_label_variants, fri_parts, site,
                       friday_extra)
    out["friday"] = {"parts": fri_parts, "contacts": contacts, "bot_lines": bot_lines, "per_run": per_run,
                     "botnet": botnet, "afternoon": afternoon, **result}
    return out


# --- the note ------------------------------------------------------------------------------------------------

def _table(header: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


LABEL_ORDER = ("BENIGN", "SSH_BRUTEFORCE", "HTTP_FLOOD", "PORT_SCAN", "OUT_OF_SCOPE")


def _part_table(counter: Counter) -> list[str]:
    labels = [label for label in LABEL_ORDER if any(k[0] == label for k in counter)]
    rows = []
    for label in labels:
        rows.append([label] + [f"{counter.get((label, part), 0):,}" for part in (CALIBRATION, TEST, EXCLUDED)])
    return _table(["label", CALIBRATION, TEST, "excluded"], rows)


def _parts_text(parts: Sequence[Part], offset: int) -> list[str]:
    return [f"- {p.name}: {_iso(p.t_start)} - {_iso(p.t_end)} (local {_local(p.t_start, offset)} - "
            f"{_local(p.t_end, offset)})" for p in parts]


def render(result: dict) -> str:
    truth = result["truth"]
    offset = truth["offset_hours"]
    lines = ["# Phase 5C A2: the open decisions (a), (b), (c) and the proposed split (C8)", "",
             (f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
              "`python -m ptyxiaki.eval.cicids2017_a2_options`. Read-only: the committed manifests and labelled files "
              "are not changed; the alternative versions are relabelled in memory with the unchanged "
              "`label.label_for_record`, and the parts are assigned with `label.part_for_record` (middle of the window). "
              f"Local = UTC {offset:+d} h. Nothing here is a decision; the choice goes into the spec's amendment."), ""]

    # (a)
    tue = result["tuesday"]
    ssh = truth["attacks"]["SSH-Patator"]
    lines += ["## (a) SSH-Patator: documented 14:00-15:00 or measured 14:09-15:11", "",
              (f"Source {ssh['src']} to {cic.WEB_SERVER}:22. a0 = the manifest as committed (C5: last packet inside the "
               f"documented hour, {_local(ssh['last_ts'], offset)}); a1 = the measured activity (`extent`, gap <= "
               f"{truth['extent_gap_seconds']:.0f} s), last packet {_local(ssh['extent']['last_ts'], offset)}. "
               f"Packets inside the hour {ssh['packets']:,}, in the 30 min after it {ssh['packets_after']:,}."), ""]
    rows = []
    for name in ("a0", "a1"):
        c = tue["c6"][name]
        rows.append([name, _local(tue["ssh_end"][name], offset), f"{c['windows']:,}",
                     f"{c['empty_by_features']:,}", f"{c['no_packets_to_22']:,}",
                     f"{c['benign_with_ssh_packets']:,} ({c['benign_ssh_packets']:,} packets)",
                     f"{c[f'windows_{CALIBRATION}']:,} / {c[f'windows_{TEST}']:,}"])
    lines += _table(["version", "t_end (local)", "SSH_BRUTEFORCE windows", "C6: no completed conn. to 22",
                     "C6: no packet to :22", "BENIGN windows of the source with packets to :22",
                     "SSH windows calibration / test (C8 cut)"], rows)
    lines.append("")
    for name in ("a0", "a1"):
        lines += [f"Tuesday, {name}: labels by part (cut at the SSH-Patator midpoint):", ""]
        lines += _parts_text(tue["parts"][name], offset)
        lines.append("")
        lines += _part_table(tue["table"][(name, name)])
        lines.append("")

    # (b)
    fri = result["friday"]
    lines += ["## (b) Botnet ARES C&C on Friday: BENIGN or OUT_OF_SCOPE", "",
              (f"Hosts that exchange packets with the C&C server {BOTNET_C2} (from the Friday scan), and the server. "
               "The C&C traffic is a periodic beacon that runs all day, not only in the documented morning hour, so it "
               "reaches into the afternoon that is scored. b0 = as committed (no manifest line, BENIGN); b1 = one "
               "OUT_OF_SCOPE line per host from its first to its last C&C packet (every window of that host in the "
               "span, also those without C&C packets, since the labeller works by source and time)."), ""]
    rows = []
    for host, c in sorted(fri["contacts"].items()):
        rows.append([host, f"{_local(c.first_ts, offset)}-{_local(c.last_ts, offset)}", f"{c.packets:,}",
                     f"{len(c.seconds):,}"])
    lines += _table(["host", "first-last C&C packet (local)", "C&C packets", "seconds with C&C packets"], rows)
    lines.append("")
    b = fri["botnet"]
    rows = []
    for when in ("morning", "afternoon"):
        rows.append([when, f"{b[(when, 'windows')]:,}", f"{b[(when, 'with C&C packets')]:,}",
                     f"{b[(when, 'b0 BENIGN')]:,} ({b[(when, 'b0 BENIGN, with C&C packets')]:,})",
                     f"{b[(when, 'b1 BENIGN')]:,} ({b[(when, 'b1 BENIGN, with C&C packets')]:,})",
                     f"{b[(when, 'b1 OUT_OF_SCOPE')]:,} ({b[(when, 'b1 OUT_OF_SCOPE, with C&C packets')]:,})"])
    lines += _table(["Friday", "windows of these hosts", "with C&C packets", "b0 BENIGN (with C&C)",
                     "b1 BENIGN (with C&C)", "b1 OUT_OF_SCOPE (with C&C)"], rows)
    lines += ["", (f"Afternoon = from {FRIDAY_AFTERNOON_LOCAL[11:]} local (C1 leaves Friday morning out). A window "
                   "'with C&C packets' has at least one packet between the host and the C&C server in its seconds."), ""]

    # (c)
    lines += ["## (c) Port-scan runs: first half or pairs", "",
              ("Runs as in the ground truth (gap > "
               f"{truth['scan_gap_seconds']:.0f} s splits a run). Windows = PORT_SCAN windows overlapping the run most; "
               "C6 = fewer than two destination ports in the window."), ""]
    assignments = {v: scan_assignment(v, len(truth["port_scan_runs"])) for v in ("c0", "c0'", "c1")}
    rows = []
    for number, run in enumerate(truth["port_scan_runs"], start=1):
        stats = fri["per_run"].get(number, Counter())
        rows.append([number, f"{_local(run['first_ts'], offset)}-{_local(run['last_ts'], offset)}",
                     f"{run['last_ts'] - run['first_ts']:.0f}", f"{run['packets']:,}", run["ports"],
                     ", ".join(f"{k} {v}" for k, v in run["protocols"].items()),
                     stats["windows"], stats["empty_by_features"],
                     *[assignments[v][number] for v in ("c0", "c0'", "c1")]])
    lines += _table(["run", "local", "s", "packets", "ports", "protocols", "windows", "C6 empty", "c0", "c0'", "c1"],
                    rows)
    lines.append("")
    rows = []
    for version in ("c0", "c0'", "c1"):
        for part in (CALIBRATION, TEST):
            runs = [n for n, p in assignments[version].items() if p == part]
            packets = sum(truth["port_scan_runs"][n - 1]["packets"] for n in runs)
            ports = [truth["port_scan_runs"][n - 1]["ports"] for n in runs]
            windows = sum(fri["per_run"].get(n, Counter())["windows"] for n in runs)
            empty = sum(fri["per_run"].get(n, Counter())["empty_by_features"] for n in runs)
            small = sum(1 for p in ports if p < 100)
            rows.append([version, part, ", ".join(map(str, sorted(runs))), f"{small} / {len(runs) - small}",
                         f"{packets:,}", windows, empty])
    lines += _table(["version", "part", "runs", "small / large (< 100 ports)", "packets", "PORT_SCAN windows",
                     "C6 empty"], rows)
    lines += ["", ("c0 = C8 as written (first half = runs 1-4 of 9); c0' = runs 1-5; c1 = the first run of each pair "
                   f"{SCAN_RUN_PAIRS} calibrates, run 7 tests. A run with 0 windows is too short for the labeller's "
                   "majority rule (no 2 s window lies at least half inside it); it is counted in the run column only."),
              ""]
    for name in ("DDoS LOIT first half", "DDoS LOIT second half"):
        stats = fri["per_run"].get(name, Counter())
        lines.append(f"- {name}: {stats['windows']} HTTP_FLOOD windows, {stats['empty_by_features']} with no HTTP "
                     "request line (C6).")
    lines.append("")

    # C8
    lines += ["## Proposed split (C8)", "",
              ("A record belongs to the part that holds the middle of its window (`part_for_record`). Within a day, "
               "each boundary sits halfway between the two neighbouring attack instances, so no attack is cut except "
               "the single-instance ones (SSH-Patator, DDoS LOIT), which are cut at their midpoint as C8 says."), ""]
    lines += ["### Monday: all calibration", ""]
    lines += _part_table(result["monday"]["table"][("-", "-")])
    lines += ["", "### Tuesday: cut at the SSH-Patator midpoint (a0 / a1 above)", ""]
    for name in ("a0", "a1"):
        lines += [f"- {name}: {_iso(tue['parts'][name][0].t_end)} (local {_local(tue['parts'][name][0].t_end, offset)})"]
    lines += ["", "### Wednesday: Hulk calibrates, GoldenEye tests", ""]
    lines += _parts_text(result["wednesday"]["parts"], offset)
    lines.append("")
    lines += _part_table(result["wednesday"]["table"][("-", "-")])
    lines += ["", "### Friday: morning excluded; port-scan runs by (c); DDoS LOIT cut at its midpoint", ""]
    for version in ("c0", "c0'", "c1"):
        lines += [f"Version {version}:", ""]
        lines += _parts_text(fri["parts"][version], offset)
        lines.append("")
        for bname in ("b0", "b1"):
            lines += [f"Labels by part, {version} with {bname}:", ""]
            lines += _part_table(fri["table"][(bname, version)])
            lines.append("")
    lines += ["### Source groups (whole day, per version)", ""]
    for day, variants in (("monday", ("-",)), ("tuesday", ("a0", "a1")), ("wednesday", ("-",)),
                          ("friday", ("b0", "b1"))):
        for name in variants:
            groups = result[day]["groups"][name]
            labels = [label for label in LABEL_ORDER if any(k[0] == label for k in groups)]
            names = ("victim servers", "other internal", "NAT address", "other external")
            lines += [f"{day} {name}:", ""]
            lines += _table(["label", *names], [[label, *[f"{groups.get((label, g), 0):,}" for g in names]]
                                               for label in labels])
            lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval.cicids2017_a2_options", description=__doc__.split("\n")[0])
    parser.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
    parser.add_argument("-o", "--out", default=str(DEFAULT_NOTE))
    args = parser.parse_args(argv)
    text = render(analyse(args.data_dir))
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
