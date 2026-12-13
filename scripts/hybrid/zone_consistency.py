#!/usr/bin/env python3
"""Phase 4A: "zone consistency" of the hybrid, a report only (asked 30/10/2026).

    python scripts/hybrid/zone_consistency.py [-o experiments/hybrid/zone-consistency.md] [--allow-uncommitted]

Nothing here changes the frozen zone file, the live code or the spec. For a
CONFIRM / ESCALATE window the LLM's answer counts as an attack only if its
class belongs to a zone that sent the window to the LLM:

- SSH zone (`ssh_bruteforce`) -> only SSH_BRUTEFORCE;
- web zone (`http_flood`) -> only HTTP_FLOOD;
- both zones -> either of the two.

Any other answer becomes BENIGN. CLEAR_ATTACK / CLEAR_BENIGN do not change.

The zones of a window are those whose value lies in [escalate_min,
confirm_max) on the record's features. `route_reason` names the same zones,
except for an ESCALATE window in both ESCALATE bands: the router names only
the first zone it checks (`http_flood`). The report counts such windows and
how many of them the literal `route_reason` reading would decide otherwise.

(a) eval-01/02 (development set, H9): the hybrid synthesis files of
    `compare-hybrid` (4b, Gemini, Gemini maxtok2048), scored by the same code
    (`eval.compare`, after the evaluation filter): T1, T2, SSH ttd (T4), T6b,
    and the attack windows lost against the original hybrid, per class.
(b) The A4 replay of the E7 capture (`experiments/hybrid/a4/alerts_e7.jsonl`):
    the alerts only, so the zones come from `route_reason` (the alerts carry no
    features). How many of the client's false positives stay, whether its
    dry-run block stays, and how many of the attacker's alerts are lost.
"""

import argparse
import json
import os
import sys
from dataclasses import replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))

from ptyxiaki.eval import BENIGN  # noqa: E402
from ptyxiaki.eval.compare import (  # noqa: E402
    ATTACK_TYPES,
    POOLED,
    DetectorResult,
    _scores,
    _source_labels,
    _t1,
    _t2,
    add_pooled,
)
from ptyxiaki.eval.episodes import episode_metrics  # noqa: E402
from ptyxiaki.detect.hybrid.synthesis import h1_alerts  # noqa: E402
from ptyxiaki.eval.hybrid_compare import H1, HybridResult, _names, _t6b, build_dev_report  # noqa: E402
from ptyxiaki.eval.rule_baseline import evaluation_filter  # noqa: E402
from ptyxiaki.eval.suricata import filter_alerts  # noqa: E402

#: The class each zone may confirm.
ZONE_CLASS = {"ssh_bruteforce": "SSH_BRUTEFORCE", "http_flood": "HTTP_FLOOD"}
LLM_ROUTES = ("CONFIRM", "ESCALATE")
E7_ALERTS = "experiments/hybrid/a4/alerts_e7.jsonl"


def zones_of_record(zones, record: dict) -> set[str]:
    """The zones whose range [escalate_min, confirm_max) holds this record's value."""
    return {name for name, zone in zones.zones.items() if zone.escalate_min <= zone.value(record) < zone.confirm_max}


def zones_of_reason(reason: str) -> set[str]:
    """The zones named in a `route_reason` (`ssh_bruteforce=5 in [3, 9); http_flood=...`)."""
    return {part.split("=", 1)[0].strip() for part in reason.split(";") if "=" in part}


def consistent(label: str, zone_names: set[str]) -> bool:
    """Does an LLM attack answer `label` belong to one of the zones that sent the window?"""
    return label == BENIGN or label in {ZONE_CLASS[name] for name in zone_names}


def consistent_row(row: dict, zone_names: set[str]) -> dict:
    """The hybrid row under zone consistency: an LLM answer outside the zones becomes BENIGN."""
    if row["route"] not in LLM_ROUTES or consistent(row["label_pred"], zone_names):
        return row
    return {**row, "label_pred": BENIGN, "confidence": None, "alerts": []}


# --- (a) eval-01/02 ------------------------------------------------------------------------------

def h1_row(row: dict) -> dict:
    """The original H1 of a hybrid row (since H1b, 2026-10-30, the files hold H1b plus the rejected answers)."""
    label = row["llm"]["label_pred"] if row["rejected_inconsistent"] else row["label_pred"]
    return {**row, "label_pred": label, "alerts": h1_alerts(row)}


def variant(original: HybridResult, captures, zones) -> tuple[HybridResult, dict]:
    """The zone-consistent hybrid of the H1 `original`, scored as `score_hybrid` does, and the reading counts.

    It is computed here from H1, independently of the router, and must give
    exactly the H1b alerts of the synthesis file (checked, row by row).
    """
    d = DetectorResult(f"{original.run.name} + zone consistency", "hybrid")
    result = HybridResult(d, original.run)
    counts = {"llm_rows": 0, "attack_answers": 0, "turned_benign": 0, "reason_differs": 0, "outcome_differs": 0,
              "differs_from_file_h1b": 0}
    for capture in captures:
        rows = []
        for record, stored in zip(capture.records, original.rows[capture.name]):
            row = h1_row(stored)
            names = zones_of_record(zones, record)
            if row["route"] in LLM_ROUTES:
                counts["llm_rows"] += 1
                counts["attack_answers"] += row["label_pred"] != BENIGN
                literal = zones_of_reason(row["route_reason"])
                if literal != names:
                    counts["reason_differs"] += 1
                    counts["outcome_differs"] += (consistent(row["label_pred"], literal)
                                                  != consistent(row["label_pred"], names))
            new = consistent_row(row, names)
            counts["turned_benign"] += new is not row
            counts["differs_from_file_h1b"] += new["alerts"] != stored["alerts"]
            rows.append(new)
        result.rows[capture.name] = rows
        alerts = [alert for row in rows for alert in row["alerts"]]
        sources = _source_labels(capture.records)
        d.unfiltered[capture.name] = _scores(capture.records, alerts, sources)
        d.filtered[capture.name] = _scores(capture.records, filter_alerts(alerts, evaluation_filter()), sources)
        d.episodes[capture.name] = episode_metrics(capture.episodes, capture.records, d.filtered[capture.name].y_pred)
    add_pooled(d)
    return result, counts


def _lost(original: DetectorResult, new: DetectorResult, scope: str) -> dict[str, tuple[int, int]]:
    """Per true class: (attack windows the original detected and the variant does not, windows of the class)."""
    a, b = original.filtered[scope], new.filtered[scope]
    out = {}
    for name in ATTACK_TYPES:
        idx = [i for i, true in enumerate(a.y_true) if true == name]
        out[name] = (sum(1 for i in idx if a.y_pred[i] != BENIGN and b.y_pred[i] == BENIGN), len(idx))
    return out


def _fp_removed(original: DetectorResult, new: DetectorResult, scope: str) -> int:
    a, b = original.filtered[scope], new.filtered[scope]
    return sum(1 for t, p, q in zip(a.y_true, a.y_pred, b.y_pred) if t == BENIGN and p != BENIGN and q == BENIGN)


def _ssh_ttd(report, d: DetectorResult) -> list[str]:
    cells = []
    for capture in report.captures:
        ttds = [r.ttd_s for r in d.episodes[capture.name] if r.attack_type == "SSH_BRUTEFORCE"]
        cells.append(", ".join("missed" if t is None else f"{t:g}" for t in ttds) or "–")
    return cells


def section_dev(dev, pairs, counts) -> list[str]:
    report = dev.report
    detectors = [d for h, v in pairs for d in (h.detector, v.detector)]
    shown = dataclass_replace(report, detectors=detectors)
    lines = ["## (a) eval-01/02, development set (H9)", "",
             "Each original hybrid row is followed by its zone-consistent variant. Scored by `eval.compare` after "
             "the shared evaluation filter, as in `experiments/evaluation-4a-dev-summary.md`.", "",
             "### Reading of the rule", "",
             "| hybrid | windows sent to the LLM | LLM attack answers | turned BENIGN | windows where `route_reason` "
             "names fewer zones than the features | of those, decided otherwise by the literal reading |",
             "|---|---|---|---|---|---|"]
    for (h, _), c in zip(pairs, counts):
        lines.append(f"| {h.detector.name} | {c['llm_rows']} | {c['attack_answers']} | {c['turned_benign']} | "
                     f"{c['reason_differs']} | {c['outcome_differs']} |")
    lines += ["", "### T1 — Binary, after the filter", "", *_t1(shown, unfiltered=False), "",
              "### T2 — Recall per class, after the filter", "", *_t2(shown, unfiltered=False), "",
              "### T4 — SSH_BRUTEFORCE time to detect (`ttd_s`, s, one value per episode)", "",
              "| detector | " + " | ".join(c.name for c in report.captures) + " |",
              "|---|" + "---|" * len(report.captures)]
    for d in detectors:
        lines.append(f"| {d.name} | " + " | ".join(_ssh_ttd(report, d)) + " |")
    lines += ["", "### Attack windows lost against the original hybrid, per class (after the filter)", "",
              "A window is lost when the original hybrid detected it and the variant calls it BENIGN. "
              "Also shown: the false positives the variant removes.", "",
              "| hybrid | capture | " + " | ".join(ATTACK_TYPES) + " | FP removed |",
              "|---|---|" + "---|" * (len(ATTACK_TYPES) + 1)]
    for h, v in pairs:
        for scope in report.scopes:
            lost = _lost(h.detector, v.detector, scope)
            lines.append(f"| {h.detector.name} | {scope} | "
                         + " | ".join(f"{n} / {t}" for n, t in (lost[name] for name in ATTACK_TYPES))
                         + f" | {_fp_removed(h.detector, v.detector, scope)} |")
    t6b = _t6b(dataclass_replace(dev, hybrids=[x for pair in pairs for x in pair]))
    lines += ["", "### T6b — FPR per source, and the client's ESCALATE windows by zone", "", *t6b]
    return lines


# --- (b) the A4 replay of E7 ---------------------------------------------------------------------

def read_alerts(path: str | Path) -> list[tuple[str, dict]]:
    """(wall-clock prefix, alert) per line of an A4 alerts file."""
    out = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                wall, payload = line.split(" ", 1)
                out.append((wall, json.loads(payload)))
    return out


def section_e7(alerts: list[tuple[str, dict]], client: str, attacker: str) -> list[str]:
    def kept(alert: dict) -> bool:
        e = alert.get("evidence", {})
        if e.get("route") not in LLM_ROUTES:
            return True
        return consistent(alert["attack_type"], zones_of_reason(e.get("route_reason", "")))

    lines = ["## (b) The A4 replay of the E7 capture (`" + E7_ALERTS + "`)", "",
             "Only the alerts are in the file (an LLM BENIGN answer leaves no line), so the zones come from "
             "`route_reason`. In the dry-run every alert is a block request (`--cooldown 0`): a source is blocked "
             "from its first alert. An ESCALATE alert whose `route_reason` names `http_flood` may also lie in the SSH "
             "band (the router names only the first zone it checks); the file cannot tell, so the literal reading "
             "may drop an SSH_BRUTEFORCE answer that the reading on features would keep.", "",
             "| source | alerts (original hybrid) | kept with zone consistency | by route and class (kept / all) | "
             "first alert (window, output) original | first alert kept |",
             "|---|---|---|---|---|---|"]
    for source in (client, attacker):
        mine = [(w, a) for w, a in alerts if a["src_ip"] == source]
        stay = [(w, a) for w, a in mine if kept(a)]
        groups: dict[tuple[str, str, str], list[int]] = {}
        for _, a in mine:
            e = a.get("evidence", {})
            zone = "/".join(sorted(zones_of_reason(e.get("route_reason", "")))) or "–"
            key = (e.get("route", "?"), zone, a["attack_type"])
            groups.setdefault(key, [0, 0])
            groups[key][1] += 1
            groups[key][0] += kept(a)
        detail = "; ".join(f"{r} {z} → {c}: {k}/{n}" for (r, z, c), (k, n) in sorted(groups.items()))

        def first(items):
            if not items:
                return "none (no block)"
            w, a = min(items, key=lambda x: x[1]["window_end"])
            return f"{a['ts'][11:19]}–{a['window_end'][11:19]} ({a['attack_type']}), {w}"
        lines.append(f"| {source} | {len(mine)} | {len(stay)} | {detail} | {first(mine)} | {first(stay)} |")
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-o", "--out", default="experiments/hybrid/zone-consistency.md")
    parser.add_argument("--allow-uncommitted", action="store_true")
    args = parser.parse_args(argv)
    dev = build_dev_report(require_committed=not args.allow_uncommitted)
    pairs, counts = [], []
    for h in dev.hybrids:
        if h.variant != H1:
            continue
        v, c = variant(h, dev.report.captures, dev.zones)
        # Shown under the run's own name, as in the first report (30/10/2026), before H1b was the main hybrid.
        pairs.append((dataclass_replace(h, detector=dataclass_replace(h.detector, name=h.run.name)), v))
        counts.append(c)
        if c["differs_from_file_h1b"]:
            print(f"error: {h.run.name}: {c['differs_from_file_h1b']} rows differ from the H1b of the synthesis file",
                  file=sys.stderr)
            return 1
        print(f"{h.run.name}: the H1b of the synthesis files is reproduced exactly (0 rows differ)")
    text = "\n".join([
        "# Zone consistency of the hybrid (report only)", "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"`scripts/hybrid/zone_consistency.py`, code `{dev.report.commit}`.", "",
        "**Report only, asked on 30/10/2026.** No change to the frozen `config/hybrid-zones.json` "
        f"(`{dev.zones_sha256[:12]}`), the live code or the spec. Whether it becomes a variant (H1b) is decided "
        "later. eval-01/02 are the development set (H9).", "",
        "Rule: for CONFIRM / ESCALATE the LLM's attack answer stands only if its class belongs to a zone that sent "
        "the window (SSH zone: SSH_BRUTEFORCE; web zone: HTTP_FLOOD; both: either). Otherwise BENIGN. "
        "CLEAR routes unchanged.", "",
        *section_dev(dev, pairs, counts), "",
        *section_e7(read_alerts(E7_ALERTS), dev.report.client, dev.report.attacker),
    ]).rstrip() + "\n"
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
