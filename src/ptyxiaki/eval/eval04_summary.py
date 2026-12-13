"""Phase 5D A5: the eval-04 summary (spec N12).

    python -m ptyxiaki.eval compare-eval04 [-o experiments/evaluation-5d-eval04-summary.md] [--allow-uncommitted]

eval-04 is the capture with the realistic benign background (spec N1-N9). Every detector ran on it frozen
(N10): the rules (computed here, as in eval-03), the hybrid `gemma3:4b` (H1b), the Phase 5A Random Forest and
XGBoost, and Suricata default and tuned. This module only reads their committed outputs and puts the tables of
N12 together; it defines no new metric.

- Scoring is the code of the eval-03 summaries: `eval.compare` (`score_rules`, `score_suricata`, `binary`,
  `rate`, `source_fpr`, `_t1`, `_t3t`, `_t4`), `eval.hybrid_compare.score_hybrid` in `mode="run"` (the
  `detect.hybrid check` of the file first), `eval.ml_eval03` (`check_header`, `ml_detector`). Headline after
  the shared evaluation filter, `rate (hits/total) [95% Wilson interval]`.
- T1 puts the eval-03 FPR of each detector next to eval-04's. The eval-03 numbers are rebuilt from the
  committed eval-03 predictions by the code of the committed summaries (`ml_eval03.build_summary(rescore=True)`),
  and each one must appear, as printed, in one of those summaries; otherwise the build stops.
- T2 follows the amendment of 2026-11-30 (point 3): the part `A` row holds only the pool `.41`-`.51`; the BENIGN
  windows of the attacker and the windows outside every part get rows of their own.
- T6 groups the false alarms of each detector by source and class, with the feature the class's rule reads,
  the parts they fall in and, for the hybrid, the routes and the LLM's most frequent reasons (Suricata: the
  signatures).
- The expectations E1-E5 (N11) are printed with the numbers that answer them. They are written down, not tested
  for significance (N11); a miss is reported as it is.
"""

from __future__ import annotations

import os
import re
import statistics
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.compare import (
    Capture,
    CompareError,
    DetectorResult,
    Report,
    _class_counts,
    _t1,
    _t3t,
    _t4,
    add_pooled,
    binary,
    load_capture,
    num,
    percentile,
    rate,
    score_rules,
    score_suricata,
)
from ptyxiaki.eval.eval03_summary import (
    EVAL03_SURICATA,
    OneCaptureReport,
    _scenario_labels,
)
from ptyxiaki.eval.hybrid_compare import (
    H1,
    H1B,
    ROUTES,
    DevReport,
    HybridResult,
    HybridRun,
    _hybrid_t5,
    score_hybrid,
)
from ptyxiaki.eval.metrics import wilson_interval
from ptyxiaki.eval.ml_eval03 import (
    check_header,
    ml_detector,
    predictions_path,
    read_predictions,
)

DEFAULT_CAPTURE = "data/evaluation/eval-04.labelled.jsonl"
DEFAULT_OUT = "experiments/evaluation-5d-eval04-summary.md"
DEFAULT_SCENARIO = "scenarios/eval-04.json"
ORCHESTRATOR_LOG = "experiments/eval04/a4-check/eval-04.orchestrator.log"
PCAP_SHA256 = "experiments/eval04/a4-check/eval-04.pcap.sha256"
#: The committed summaries that hold the eval-03 numbers T1 and E4 compare with.
EVAL03_SUMMARIES = ("experiments/evaluation-4a-eval03-summary.md", "experiments/evaluation-5a-ml-summary.md")

HYBRID = HybridRun("hybrid gemma3:4b", "experiments/hybrid/eval/{capture}.hybrid.ollama.gemma3-4b.predictions.jsonl",
                   mode="run")
SURICATA = EVAL03_SURICATA

VICTIM, DEFENDER, CLIENT, ATTACKER = "192.168.56.20", "192.168.56.30", "192.168.56.40", "192.168.56.10"
POOL = tuple(f"192.168.56.{i}" for i in range(41, 52))
PARTS = ("N", "F1", "N2", "F2", "N3", "B1", "N4", "B2", "N5", "A", "N6")
BACKGROUND = ("N", "N2", "N3", "N4", "N5", "N6")
F2_SOURCE, BACKUP_SOURCE, MONITOR_SOURCE = "192.168.56.49", "192.168.56.50", "192.168.56.51"
#: The role of the pool addresses that do not browse (spec N3, N4); .41-.48 come from the orchestrator log.
ROLES = {
    F2_SOURCE: "F2 flash crowd behind one address (8 users, 480-540 s)",
    BACKUP_SOURCE: "SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s)",
    MONITOR_SOURCE: "monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s",
}
OTHER_SOURCES = (
    (f"client VM {CLIENT}", CLIENT, "the `lab_guard` ping only (N1)"),
    (f"Defender {DEFENDER}", DEFENDER, "the orchestrator's SSH to the traffic agents (trusted, H3)"),
    (f"Victim {VICTIM}", VICTIM, "replies (protected host)"),
    (f"attacker {ATTACKER}", ATTACKER, "BENIGN windows only (outside the episodes)"),
)

#: The feature each class's rule reads (T6), as a function of a record, and its name.
CLASS_FEATURE: dict[str, tuple[str, Callable[[dict], float]]] = {
    "SSH_BRUTEFORCE": ('recent_completed_conns_per_port["22"]',
                       lambda f: float((f.get("recent_completed_conns_per_port") or {}).get("22", 0))),
    "HTTP_FLOOD": ("http_requests / window_seconds",
                   lambda f: f.get("http_requests", 0) / (f.get("window_seconds") or 2.0)),
    "UDP_FLOOD": ("udp packets / window_seconds",
                  lambda f: (f.get("protocol_counts") or {}).get("udp", 0) / (f.get("window_seconds") or 2.0)),
    "ICMP_FLOOD": ("icmp packets / window_seconds",
                   lambda f: (f.get("protocol_counts") or {}).get("icmp", 0) / (f.get("window_seconds") or 2.0)),
    "SYN_FLOOD": ("syn_count", lambda f: float(f.get("syn_count", 0))),
    "PORT_SCAN": ("unique_ports", lambda f: float(f.get("unique_ports", 0))),
}
#: The dry run f2d of `.49` in F2 (spec amendment of 2026-11-27 (c)), quoted next to E1 and E5.
F2D = "f2d: 29 full windows, 20 CONFIRM [78, 98), 7 CLEAR_ATTACK, 2 ESCALATE"


@dataclass
class Eval04Report:
    report: Report  # rules + the ML rows (the kinds `_hybrid_t5` and `_t4` read)
    hybrids: list[HybridResult]  # H1b, then H1 (ablation)
    suricata: list[DetectorResult]
    zones: object
    eval03: dict[str, DetectorResult]  # the eval-03 rows, by name
    eval03_text: str  # the committed eval-03 summaries, for the check of T1
    profiles: dict[str, str]  # .41-.48 -> light / busy / api / crawler
    scenario_labels: list[str]
    ml_headers: dict[str, dict] = field(default_factory=dict)
    pcap_sha256: str = ""

    @property
    def capture(self) -> Capture:
        return self.report.captures[0]

    @property
    def name(self) -> str:
        return self.capture.name

    @property
    def h1_differs(self) -> bool:
        a, b = (h.detector.filtered[self.name].y_pred for h in self.hybrids)
        return a != b

    @property
    def shown(self) -> Report:
        """The detector rows of every table: rules, hybrid (H1b; H1 only if it differs), ML, Suricata."""
        hybrids = [h.detector for h in self.hybrids if h.variant == H1B or self.h1_differs]
        rules = self.report.by_kind("rules")
        return dataclass_replace(self.report, detectors=rules + hybrids + self.report.by_kind("ml") + self.suricata)

    @property
    def hybrid(self) -> HybridResult:
        return next(h for h in self.hybrids if h.variant == H1B)

    def by_name(self) -> dict[str, DetectorResult]:
        return {d.name: d for d in self.shown.detectors}


# --- inputs --------------------------------------------------------------------------------------

def read_profiles(log: str | Path = ORCHESTRATOR_LOG) -> dict[str, str]:
    """`.41`-`.48` -> profile, from the `browse: <address> <profile>` lines of the capture's orchestrator log."""
    profiles = dict(re.findall(r"^browse: (192\.168\.56\.\d+) (\w+)\s*$", Path(log).read_text(encoding="utf-8"),
                               re.MULTILINE))
    expected = set(POOL[:8])
    if set(profiles) != expected:
        raise CompareError(f"{log}: browse profiles for {sorted(profiles)}, expected {sorted(expected)}")
    return profiles


def read_pcap_sha256(path: str | Path = PCAP_SHA256) -> str:
    digest = Path(path).read_text(encoding="utf-8").split()[0]
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise CompareError(f"{path}: no SHA-256")
    return digest


def eval03_rows() -> tuple[dict[str, DetectorResult], str]:
    """The eval-03 rows of every detector, from the committed predictions, and the text of the committed summaries."""
    from ptyxiaki.eval.ml_eval03 import build_summary

    summary = build_summary(rescore=True)
    text = "\n".join(Path(p).read_text(encoding="utf-8") for p in EVAL03_SUMMARIES)
    return {d.name: d for d in summary.report.detectors}, text


def build_eval04_report(capture: str | Path = DEFAULT_CAPTURE, require_committed: bool = True,
                        scenario: str | Path = DEFAULT_SCENARIO) -> Eval04Report:
    from ptyxiaki.detect.hybrid.zones import load_zones
    from ptyxiaki.detect.llm.offline import code_commit, file_sha256

    zones = load_zones()
    loaded = [load_capture(capture)]
    cap = loaded[0]
    if tuple(p.name for p in cap.parts) != PARTS:
        raise CompareError(f"{capture}: the manifest's parts are {[p.name for p in cap.parts]}, not {list(PARTS)}")
    rules = score_rules(loaded)
    add_pooled(rules)
    labelled_sha256 = file_sha256(cap.labelled)
    ml_rows, headers = [], {}
    for model in ml.MODEL_NAMES:
        header, rows = read_predictions(predictions_path(cap.name, model))
        check_header(header, model, cap, labelled_sha256)
        headers[model] = header
        ml_rows.append(ml_detector(model, cap, rows))
    suricata = [score_suricata(run, loaded) for run in SURICATA]
    if not all(d.run for d in suricata):
        raise CompareError("Suricata has not run on eval-04: an eve-alerts file is missing")
    for d in suricata:
        add_pooled(d)
    hybrids = [score_hybrid(HYBRID, loaded, require_committed, variant) for variant in (H1B, H1)]
    report = OneCaptureReport(loaded, [rules, *ml_rows], VICTIM, CLIENT, ATTACKER, code_commit(),
                              draft=not require_committed)
    eval03, text = eval03_rows()
    return Eval04Report(report, hybrids, suricata, zones, eval03, text, read_profiles(),
                        _scenario_labels(cap, scenario), headers, read_pcap_sha256())


# --- helpers -------------------------------------------------------------------------------------

def _indices(r: Eval04Report, keep: Callable[[dict], bool]) -> list[int]:
    return [i for i, record in enumerate(r.capture.records) if keep(record)]


def _fired(d: DetectorResult, name: str, indices: Sequence[int]) -> tuple[int, int]:
    """(BENIGN windows among `indices` that fired, BENIGN windows among `indices`), after the filter."""
    s = d.filtered[name]
    benign = [i for i in indices if s.y_true[i] == BENIGN]
    return sum(1 for i in benign if s.y_pred[i] != BENIGN), len(benign)


def _fired_classes(d: DetectorResult, name: str, indices: Sequence[int]) -> Counter:
    s = d.filtered[name]
    return Counter(s.y_pred[i] for i in indices if s.y_true[i] == BENIGN and s.y_pred[i] != BENIGN)


def _part(record: dict) -> str | None:
    return record.get("part")


def _is_benign(record: dict) -> bool:
    """A missing or null label is BENIGN, as in `eval.compare` and `eval.metrics`."""
    return (record.get("label") or BENIGN) == BENIGN


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _source_label(r: Eval04Report, source: str) -> str:
    if source in r.profiles:
        return f"{source} browse: {r.profiles[source]}"
    if source in ROLES:
        return f"{source} {ROLES[source]}"
    return next((label for label, s, _ in OTHER_SOURCES if s == source), source)


def _eval03_row(r: Eval04Report, name: str, *texts: str) -> None:
    """Refuse an eval-03 number that is not in the T1 row of `name` in one of the committed summaries."""
    prefix = f"| {name} | eval-03 | "
    if not any(line.startswith(prefix) and all(t in line for t in texts) for line in r.eval03_text.splitlines()):
        raise CompareError(f"{name}: eval-03 {', '.join(texts)} is not in its T1 row of the committed summaries")


def _direction(point: float, ci: tuple[float, float]) -> str:
    if point < ci[0]:
        return "no (below)"
    if point > ci[1]:
        return "no (above)"
    return "yes"


def _sources_text(r: Eval04Report, d: DetectorResult, keep: Callable[[dict], bool]) -> str:
    """`.50 SSH_BRUTEFORCE 4 (N5), ...`: the false alarms of the kept windows by source, class and part."""
    s = d.filtered[r.name]
    groups = Counter((r.capture.records[i]["src_ip"], s.y_pred[i], _part(r.capture.records[i]) or "none")
                     for i in _indices(r, keep) if s.y_true[i] == BENIGN and s.y_pred[i] != BENIGN)
    return ", ".join(f"{src} {cls} {n} ({part})" for (src, cls, part), n in groups.most_common())


def _part_rows(r: Eval04Report) -> list[tuple[str, Callable[[dict], bool]]]:
    """The T2 rows (amendment of 2026-11-30, point 3)."""
    rows: list[tuple[str, Callable[[dict], bool]]] = []
    for part in PARTS:
        if part == "A":
            rows.append(("A-background (pool .41-.51)", lambda rec: _part(rec) == "A" and rec["src_ip"] in POOL))
            rows.append((f"A: attacker {ATTACKER} BENIGN windows",
                         lambda rec: _part(rec) == "A" and rec["src_ip"] == ATTACKER))
        else:
            rows.append((part, lambda rec, p=part: _part(rec) == p))
    rows.append(("no part (after N6)", lambda rec: _part(rec) is None))
    rows.append(("background N + N2-N6", lambda rec: _part(rec) in BACKGROUND))
    return rows


# --- tables --------------------------------------------------------------------------------------

def _inputs(r: Eval04Report) -> list[str]:
    from ptyxiaki.detect.llm.offline import file_sha256

    cap, h = r.capture, r.hybrid
    header = h.headers[cap.name]
    path = h.detector.inputs[cap.name]
    rows = h.rows[cap.name]
    sent = [row for row in rows if row["llm"] is not None]
    lines = ["| detector | input | SHA-256 | model / options | check |", "|---|---|---|---|---|",
             f"| labels | `{cap.labelled.as_posix()}` | `{file_sha256(cap.labelled)[:12]}` | {len(cap.records)} records, "
             f"{len(cap.episodes)} episodes, {len(cap.parts)} parts | – |",
             "| rules | in-process `run_rules` | – | lab thresholds, cooldown 0, min_conf 0.5, filter of 3A D10 | – |",
             f"| {h.detector.name} | `{path.as_posix()}` | `{file_sha256(path)[:12]}` | {header.get('backend')} "
             f"`{header.get('model')}`, prompt `{str(header.get('prompt_hash'))[:12]}`, zones "
             f"`{str(header.get('zones_sha256'))[:12]}`, code `{str(header.get('code_commit'))[:7]}`, started "
             f"{header.get('created')} | `detect.hybrid check` pass (E2, frozen zones, the same routes and CLEAR "
             "rows as the router and rules now) |"]
    for model in ml.MODEL_NAMES:
        mh = r.ml_headers[model]
        p = predictions_path(cap.name, model)
        lines.append(f"| {ml.MODEL_LABELS[model]} | `{p.as_posix()}` | `{file_sha256(p)[:12]}` | frozen "
                     f"`{model}.pkl` `{mh['model_sha256'][:12]}`, code `{mh['code'][:7]}`, predicted {mh['created']} | "
                     f"header: frozen model, this labelled capture, {mh['windows']} windows |")
    for d in r.suricata:
        p = d.inputs[cap.name]
        lines.append(f"| {d.name} | `{p.as_posix()}` | `{file_sha256(p)[:12]}` | {d.note} | – |")
    rejected = sum(1 for row in rows if row.get("rejected_inconsistent"))
    lines += ["", f"- PCAP `eval-04.pcap` SHA-256 `{r.pcap_sha256}` (`{PCAP_SHA256}`).",
              f"- Hybrid: {len(rows)} rows, {len(sent)} sent to the LLM, "
              f"{sum(1 for row in sent if row['llm'].get('parse_ok') is False)} parse failures, "
              f"{sum(1 for row in rows if row.get('error') == 'truncated')} truncated, {rejected} answers rejected by "
              "H1b (`rejected_inconsistent`)."]
    if not r.h1_differs:
        lines.append("- H1 (the ablation, `alerts` + `rejected_alerts`) predicts every window as H1b does, so it has "
                     "no row of its own.")
    return lines


def _t1_eval03(r: Eval04Report) -> list[str]:
    lines = ["| detector | eval-04 FPR [95% CI] | eval-03 FPR [95% CI] (committed summary) |", "|---|---|---|"]
    for d in r.shown.detectors:
        b = binary(d.filtered[r.name])
        old = r.eval03.get(d.name)
        if old is None:
            raise CompareError(f"{d.name}: no eval-03 row")
        b3 = binary(old.filtered["eval-03"])
        text = rate(b3.fp, b3.fp + b3.tn)
        _eval03_row(r, d.name, text)
        lines.append(f"| {d.name} | {rate(b.fp, b.fp + b.tn)} | {text} |")
    return lines


def _t2_parts(r: Eval04Report) -> list[str]:
    shown = r.shown.detectors
    lines = ["| part | BENIGN windows | " + " | ".join(d.name for d in shown) + " |",
             "|---|---|" + "---|" * len(shown)]
    classes = ["", "False alarms by the class they fired as:", "",
               "| part | " + " | ".join(d.name for d in shown) + " |", "|---|" + "---|" * len(shown)]
    for label, keep in _part_rows(r):
        idx = _indices(r, keep)
        total = _fired(shown[0], r.name, idx)[1]
        lines.append(f"| {label} | {total} | " + " | ".join(rate(*_fired(d, r.name, idx)) for d in shown) + " |")
        classes.append(f"| {label} | " + " | ".join(_class_counts(_fired_classes(d, r.name, idx)) for d in shown)
                       + " |")
    others = Counter(rec["src_ip"] for rec in r.capture.records if _part(rec) == "A" and rec["src_ip"] not in POOL
                     and rec["src_ip"] != ATTACKER)
    lines += ["", f"Part A windows of {', '.join(f'{s} ({n})' for s, n in sorted(others.items()))} are in T1 and T3 "
              "but in no T2 row (amendment of 2026-11-30, point 3)."]
    return lines + classes


def _t3_sources(r: Eval04Report) -> list[str]:
    shown = r.shown.detectors
    lines = ["| source | role | BENIGN windows | " + " | ".join(d.name for d in shown) + " |",
             "|---|---|---|" + "---|" * len(shown)]
    classes = ["", "False alarms per source by the class they fired as:", "",
               "| source | " + " | ".join(d.name for d in shown) + " |", "|---|" + "---|" * len(shown)]
    groups = [(source, (f"browse: {r.profiles[source]}" if source in r.profiles else ROLES[source])
               + "; DNS and NTP", source) for source in POOL]
    groups += [(label, role, source) for label, source, role in OTHER_SOURCES]
    for label, role, source in groups:
        idx = _indices(r, lambda rec, s=source: rec["src_ip"] == s)
        total = _fired(shown[0], r.name, idx)[1]
        lines.append(f"| {label} | {role} | {total} | " + " | ".join(rate(*_fired(d, r.name, idx)) for d in shown)
                     + " |")
        classes.append(f"| {label} | " + " | ".join(_class_counts(_fired_classes(d, r.name, idx)) for d in shown)
                       + " |")
    pool = _indices(r, lambda rec: rec["src_ip"] in POOL)
    every = list(range(len(r.capture.records)))
    for label, idx in (("pool .41-.51", pool), ("all BENIGN windows", every)):
        lines.append(f"| {label} | | {_fired(shown[0], r.name, idx)[1]} | "
                     + " | ".join(rate(*_fired(d, r.name, idx)) for d in shown) + " |")
    return lines + classes


def _t4_routing(r: Eval04Report) -> list[str]:
    h, name = r.hybrid, r.name
    rows, records = h.rows[name], r.capture.records
    lines = ["Windows per route (true BENIGN / attack); LLM calls = CONFIRM + ESCALATE rows sent to the LLM. "
             "The answers are those of H1b, before the filter.", "",
             "| part | " + " | ".join(ROUTES) + " | LLM calls | CONFIRM: confirmed / rejected | "
             "ESCALATE: called attack / BENIGN |", "|---|" + "---|" * (len(ROUTES) + 3)]

    def line(label: str, idx: Sequence[int]) -> str:
        cells = []
        for route in ROUTES:
            group = [i for i in idx if rows[i]["route"] == route]
            attacks = sum(1 for i in group if not _is_benign(records[i]))
            cells.append(f"{len(group)} ({len(group) - attacks} / {attacks})")
        calls = sum(1 for i in idx if rows[i]["llm"] is not None)
        confirm = [i for i in idx if rows[i]["route"] == "CONFIRM"]
        escalate = [i for i in idx if rows[i]["route"] == "ESCALATE"]
        rejected = sum(1 for i in confirm if h.answer(rows[i]) == BENIGN)
        called = sum(1 for i in escalate if h.answer(rows[i]) != BENIGN)
        return (f"| {label} | " + " | ".join(cells) + f" | {calls} | {len(confirm) - rejected} / {rejected} | "
                f"{called} / {len(escalate) - called} |")

    for label, keep in [(p, lambda rec, p=p: _part(rec) == p) for p in PARTS] + [("no part", lambda rec: _part(rec) is None)]:
        lines.append(line(label, _indices(r, keep)))
    lines.append(line("**all**", list(range(len(records)))))
    lines += ["", "Per source:", "", "| source | " + " | ".join(ROUTES) + " | LLM calls | CONFIRM: confirmed / "
              "rejected | ESCALATE: called attack / BENIGN |", "|---|" + "---|" * (len(ROUTES) + 3)]
    for source in POOL + tuple(s for _, s, _ in OTHER_SOURCES):
        lines.append(line(_source_label(r, source), _indices(r, lambda rec, s=source: rec["src_ip"] == s)))
    return lines


def _t5_recall(r: Eval04Report) -> list[str]:
    lines = ["| detector | eval-04 part A recall [95% CI] | eval-03 recall [95% CI] | eval-04 point inside the "
             "eval-03 interval (E4) |", "|---|---|---|---|"]
    for d in r.shown.detectors:
        b = binary(d.filtered[r.name])
        old = binary(r.eval03[d.name].filtered["eval-03"])
        ci = wilson_interval(old.tp, old.tp + old.fn)
        point = b.tp / (b.tp + b.fn)
        _eval03_row(r, d.name, rate(old.tp, old.tp + old.fn))
        lines.append(f"| {d.name} | {rate(b.tp, b.tp + b.fn)} | {rate(old.tp, old.tp + old.fn)} | "
                     f"{_direction(point, ci)} |")
    return lines


def _t5_episodes(r: Eval04Report) -> list[str]:
    shown = [d for d in r.shown.detectors if d.run]
    lines = ["Each cell: `ttd_s` (windows detected / windows of the episode), or `missed`. The same numbers as the "
             "episode table below.", "", "| episode (scenario) | t_start–t_end | " + " | ".join(d.name for d in shown)
             + " |", "|---|---|" + "---|" * len(shown)]
    for i, label in enumerate(r.scenario_labels):
        reference = shown[0].episodes[r.name][i]
        cells = []
        for d in shown:
            e = d.episodes[r.name][i]
            if e.attack_type != reference.attack_type or e.t_start != reference.t_start:
                raise CompareError(f"{d.name}: the episodes are not in manifest order")
            cells.append(f"missed (0/{e.windows})" if e.missed else f"{num(e.ttd_s, 1)} ({e.detected}/{e.windows})")
        lines.append(f"| {label} | {reference.t_start}–{reference.t_end[11:]} | " + " | ".join(cells) + " |")
    return lines


def _range(values: Sequence[float]) -> str:
    if not values:
        return "–"
    return f"{min(values):g} / {statistics.median(values):g} / {max(values):g}"


def _top(counter: Counter, n: int = 2, width: int = 110) -> str:
    items = []
    for text, count in counter.most_common(n):
        text = text.replace("|", "/").replace("\n", " ")
        items.append(f"{count}× \"{text[:width]}{'…' if len(text) > width else ''}\"")
    return "; ".join(items) or "–"


def _suricata_signatures(d: DetectorResult, name: str) -> dict[tuple, Counter]:
    by_window: dict[tuple, Counter] = {}
    for alert in d.suricata[name].alerts:
        key = (alert["ts"], alert["window_end"], alert["src_ip"])
        by_window.setdefault(key, Counter())[alert["evidence"]["signature"]] += 1
    return by_window


def _t6_causes(r: Eval04Report) -> list[str]:
    name, records = r.name, r.capture.records
    lines = ["One line per detector, source and class of the false alarms (BENIGN windows predicted as an attack, "
             "after the filter). Feature = the one the class's rule reads, min / median / max over the group's "
             "windows. Hybrid: the routes of the group and the LLM's most frequent reasons. Suricata: the most "
             "frequent signatures. The ML models do not read a threshold: for them the rule's feature is shown "
             "only for comparison (a 0 says the model fired on something else).", "",
             "| detector | source | class | FP | parts | feature: min / median / max | why |",
             "|---|---|---|---|---|---|---|"]
    hybrid_names = {h.detector.name: h for h in r.hybrids}
    for d in r.shown.detectors:
        s = d.filtered[name]
        groups: dict[tuple[str, str], list[int]] = {}
        for i, (true, pred) in enumerate(zip(s.y_true, s.y_pred)):
            if true == BENIGN and pred != BENIGN:
                groups.setdefault((records[i]["src_ip"], pred), []).append(i)
        signatures = _suricata_signatures(d, name) if d.kind == "suricata" else {}
        for (source, cls), idx in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            parts = Counter(_part(records[i]) or "none" for i in idx)
            feature_name, feature = CLASS_FEATURE.get(cls, ("–", None))
            values = [feature(records[i]["features"]) for i in idx] if feature else []
            why = "–"
            if d.name in hybrid_names:
                rows = hybrid_names[d.name].rows[name]
                routes = Counter(rows[i]["route"] for i in idx)
                reasons = Counter(rows[i]["llm"]["reason"] for i in idx if rows[i]["llm"] is not None)
                why = (", ".join(f"{k} {v}" for k, v in routes.most_common()) + "; LLM: " + _top(reasons)
                       if reasons else ", ".join(f"{k} {v}" for k, v in routes.most_common()) + " (rule alone)")
            elif signatures:
                sig = Counter()
                for i in idx:
                    sig.update(signatures.get((records[i]["ts"], records[i]["window_end"], source), Counter()))
                why = _top(sig, 2, 80)
            ordered = sorted(parts.items(), key=lambda kv: PARTS.index(kv[0]) if kv[0] in PARTS else len(PARTS))
            feature_text = f"{feature_name}: {_range(values)}" if feature else "–"
            lines.append(f"| {d.name} | {_source_label(r, source)} | {cls} | {len(idx)} | "
                         f"{', '.join(f'{k} {v}' for k, v in ordered)} | {feature_text} | {why} |")
    return lines


# --- expectations (N11) --------------------------------------------------------------------------

def _count(r: Eval04Report, d: DetectorResult, keep: Callable[[dict], bool], cls: str | None = None) -> tuple[int, int]:
    """(BENIGN windows kept by `keep` that fired, as `cls` if given; BENIGN windows kept)."""
    idx = _indices(r, keep)
    s = d.filtered[r.name]
    benign = [i for i in idx if s.y_true[i] == BENIGN]
    return sum(1 for i in benign if s.y_pred[i] != BENIGN and (cls is None or s.y_pred[i] == cls)), len(benign)


def expectation_lines(r: Eval04Report) -> list[str]:
    by = r.by_name()
    rules, hybrid = by["rules"], r.hybrid.detector
    rows, records = r.hybrid.rows[r.name], r.capture.records
    lines = ["| ID | expectation (spec N11) | detector | result (eval-04, after the filter) | as expected? |",
             "|---|---|---|---|---|"]

    def add(eid: str, text: str, detector: str, result: str, verdict: str) -> None:
        lines.append(f"| {eid} | {text} | {detector} | {result} | {verdict} |")

    def fp_text(c: tuple[int, int]) -> str:
        return f"{c[0]} FP of {c[1]} BENIGN windows"

    # E1: the rules.
    quiet = [("background parts N, N2-N6", lambda rec: _part(rec) in BACKGROUND),
             ("F1", lambda rec: _part(rec) == "F1"),
             (f"monitoring {MONITOR_SOURCE} (whole capture)", lambda rec: rec["src_ip"] == MONITOR_SOURCE),
             ("B1", lambda rec: _part(rec) == "B1")]
    for label, keep in quiet:
        c = _count(r, rules, keep)
        which = _sources_text(r, rules, keep)
        add("E1", f"rules quiet on {label}", "rules", fp_text(c) + (f": {which}" if which else ""), _yes(c[0] == 0))
    udp = _count(r, rules, lambda rec: rec["src_ip"] in POOL, "UDP_FLOOD")
    add("E1", "rules quiet on DNS / NTP (no UDP_FLOOD on the pool)", "rules", f"{udp[0]} UDP_FLOOD FP on the pool",
        _yes(udp[0] == 0))
    b2 = _count(r, rules, lambda rec: _part(rec) == "B2" and rec["src_ip"] == BACKUP_SOURCE, "SSH_BRUTEFORCE")
    add("E1", f"rules fire on B2 (SSH, {BACKUP_SOURCE})", "rules", f"SSH_BRUTEFORCE on {b2[0]} of {b2[1]} windows of "
        f"{BACKUP_SOURCE} in B2", _yes(b2[0] > 0))
    f2_idx = _indices(r, lambda rec: _part(rec) == "F2" and rec["src_ip"] == F2_SOURCE)
    f2_rates = [CLASS_FEATURE["HTTP_FLOOD"][1](records[i]["features"]) for i in f2_idx]
    full = [v for v in f2_rates if v > 0]
    f2 = _count(r, rules, lambda rec: _part(rec) == "F2" and rec["src_ip"] == F2_SOURCE, "HTTP_FLOOD")
    add("E1", f"rules fire on F2 (HTTP, {F2_SOURCE}); in {F2D}, 27 at or above 78", "rules",
        f"HTTP_FLOOD on {f2[0]} of {f2[1]} windows of {F2_SOURCE} in F2; req/s median "
        f"{statistics.median(full) if full else 0:g}, {sum(1 for v in f2_rates if v >= 78)} windows at or above 78",
        _yes(f2[0] > 0))

    # E2: the hybrid adds false alarms where the rules are quiet but the traffic is in an ESCALATE zone.
    def added(keep: Callable[[dict], bool]) -> tuple[int, int, int]:
        idx = [i for i in _indices(r, keep) if rows[i]["route"] == "ESCALATE" and _is_benign(records[i])]
        hy = hybrid.filtered[r.name].y_pred
        ru = rules.filtered[r.name].y_pred
        return (sum(1 for i in idx if hy[i] != BENIGN and ru[i] == BENIGN), len(idx),
                sum(1 for i in idx if hy[i] != BENIGN))

    for label, keep in ((f"monitoring {MONITOR_SOURCE}", lambda rec: rec["src_ip"] == MONITOR_SOURCE),
                        (f"B1 ({BACKUP_SOURCE})", lambda rec: _part(rec) == "B1" and rec["src_ip"] == BACKUP_SOURCE),
                        (f"F2 ESCALATE windows of {F2_SOURCE} (2 of 29 in f2d)",
                         lambda rec: _part(rec) == "F2" and rec["src_ip"] == F2_SOURCE)):
        new, total, _ = added(keep)
        add("E2", f"the hybrid adds false alarms on {label}", hybrid.name,
            f"{new} FP where the rules are quiet, of {total} ESCALATE BENIGN windows", _yes(new > 0))
    crowd = POOL[:8]
    f1 = _count(r, hybrid, lambda rec: _part(rec) == "F1" and rec["src_ip"] in crowd)
    others = _sources_text(r, hybrid, lambda rec: _part(rec) == "F1" and rec["src_ip"] not in crowd)
    add("E2", "no hybrid false alarm from the F1 crowd (.41-.48 in F1)", hybrid.name,
        fp_text(f1) + (f"; other sources in F1: {others}" if others else ""), _yes(f1[0] == 0))

    # E3: the ML models (open).
    for d in r.report.by_kind("ml"):
        b1 = _count(r, d, lambda rec: _part(rec) == "B1" and rec["src_ip"] == BACKUP_SOURCE)
        b2m = _count(r, d, lambda rec: _part(rec) == "B2" and rec["src_ip"] == BACKUP_SOURCE)
        dns = _count(r, d, lambda rec: rec["src_ip"] in POOL, "UDP_FLOOD")
        pool = _count(r, d, lambda rec: rec["src_ip"] in POOL)
        add("E3", "open: do the ML models flag B1 / B2 or the DNS bursts?", d.name,
            f"B1 {BACKUP_SOURCE}: {b1[0]}/{b1[1]} · B2 {BACKUP_SOURCE}: {b2m[0]}/{b2m[1]} · UDP_FLOOD on the pool: "
            f"{dns[0]} · any FP on the pool: {pool[0]}/{pool[1]}", "open (reported)")

    # E4: recall of part A within the eval-03 interval.
    for d in r.shown.detectors:
        b = binary(d.filtered[r.name])
        old = binary(r.eval03[d.name].filtered["eval-03"])
        ci = wilson_interval(old.tp, old.tp + old.fn)
        point = b.tp / (b.tp + b.fn)
        add("E4", "part A recall within the eval-03 95% Wilson interval", d.name,
            f"{rate(b.tp, b.tp + b.fn)} · eval-03 {rate(old.tp, old.tp + old.fn)}", _direction(point, ci))

    # E5: the LLM on F2's CONFIRM windows.
    confirm = [i for i in f2_idx if rows[i]["route"] == "CONFIRM"]
    rejected = sum(1 for i in confirm if r.hybrid.answer(rows[i]) == BENIGN)
    clear = sum(1 for i in f2_idx if rows[i]["route"] == "CLEAR_ATTACK")
    escalate = sum(1 for i in f2_idx if rows[i]["route"] == "ESCALATE")
    add("E5", f"open: on the CONFIRM windows of {F2_SOURCE} in F2 ({F2D}) does the LLM reject the rule's alert?",
        hybrid.name, f"{len(f2_idx)} windows of {F2_SOURCE} in F2: CONFIRM {len(confirm)} (confirmed "
        f"{len(confirm) - rejected}, rejected {rejected}), CLEAR_ATTACK {clear}, ESCALATE {escalate}",
        "open (reported)")
    return lines


# --- render --------------------------------------------------------------------------------------

def render(r: Eval04Report) -> str:
    report, shown = r.report, r.shown
    draft = ["**DRAFT: built with --allow-uncommitted; not for the thesis.**", ""] if report.draft else []
    dev = DevReport(report, [r.hybrid], {}, getattr(r.zones, "sha256", ""), [], 0, [], r.zones)
    ml_cost = ["", "| detector | windows | p50 ms | p95 ms | total s |", "|---|---|---|---|---|"]
    for d in report.by_kind("ml"):
        c = d.cost[r.name]
        ml_cost.append(f"| {d.name} | {c.calls} | {num(percentile(c.latencies_ms, 50), 2)} | "
                       f"{num(percentile(c.latencies_ms, 95), 2)} | {c.total_latency_ms / 1000:.1f} |")
    return "\n".join([
        "# Phase 5D evaluation summary: eval-04, realistic benign traffic (spec N12)",
        "",
        *draft,
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"`python -m ptyxiaki.eval compare-eval04`, code `{report.commit}`.",
        "",
        "**What eval-04 is (spec N6).** One capture (30 min) with a benign background from eleven addresses of the "
        "client VM (`.41`-`.51`) and a short attack part A from `.10`, pre-registered under the tag "
        "`prereg-eval-04`. The events target the zones of the hybrid on purpose, so eval-04 is a stress test of "
        "known weak points, not an estimate of the false-positive rate of a real network (that is CIC-IDS2017, "
        "Phase 5C). Every detector ran frozen (N10). Run log and checks: `experiments/eval04/eval-04-note.md`.",
        "",
        "Conventions: as in the eval-03 summaries (`ptyxiaki.eval.compare`): headline after the shared evaluation "
        "filter, `rate (hits/total) [95% Wilson interval]`, any attack class on an attack window is a binary TP. "
        "A false alarm (FP) is a BENIGN window predicted as an attack.",
        "",
        f"- Zones: `config/hybrid-zones.json`, SHA-256 `{dev.zones_sha256}` (frozen 2026-10-26).",
        "- `hybrid gemma3:4b` = H1b, the main hybrid, from the real run (N10; LLM call cap 10,394, amendment of "
        "2026-11-30, point 4: it never cut).",
        "- `Random Forest`, `XGBoost` = the frozen Phase 5A models (hash-checked, not retrained).",
        "- `suricata` = ET Open, HOME_NET [192.168.56.20], engine events excluded; `suricata-tuned` = ET Open + "
        "`local.rules` (lab thresholds).",
        "- No LLM-only and no Gemini run (N10).",
        "",
        "**Limitations (spec \"Expected caveats\" and amendment of 2026-11-30, point 1).**",
        "",
        "- All benign addresses run on one VM: they share a clock, a CPU and a network card, so their traffic is more "
        "regular than that of separate machines. The per-source features, which the detectors see, are unaffected.",
        "- The client VM was CPU-bound for the whole background (`vmstat`: idle median 0-1% in every part except F2, "
        "27% there). The background rates of eval-04 are the measured ones, bounded by the client's 2 vCPU (N2).",
        "- The scenarios target the zones on purpose (N6): the FPR of eval-04 describes these situations, not a "
        "typical day.",
        "- Backup and monitoring are legitimate only because we know who sends them. No detector here knows the role "
        "of a host; the usual remedy, an allow-list of known services, is operational practice, not tested here.",
        "",
        "## Inputs",
        "",
        *_inputs(r),
        "",
        "## T1 — Binary (attack vs BENIGN), after the filter",
        "",
        *_t1(shown, unfiltered=False),
        "",
        "### T1e — FPR on all BENIGN windows, eval-04 next to eval-03",
        "",
        "eval-03: rebuilt from the committed eval-03 predictions by the code of the committed summaries "
        "(`evaluation-4a-eval03-summary.md`, `evaluation-5a-ml-summary.md`); each value is checked to appear there.",
        "",
        *_t1_eval03(r),
        "",
        "### T1u — Binary, unfiltered",
        "",
        *_t1(shown, unfiltered=True),
        "",
        "## T2 — FPR per part, after the filter",
        "",
        "BENIGN windows that fired / BENIGN windows of the part, every source except where the row says otherwise "
        "(amendment of 2026-11-30, point 3). A window's part is the one holding its middle (`eval.label`).",
        "",
        *_t2_parts(r),
        "",
        "## T3 — FPR per source, after the filter",
        "",
        "Every pool address also sends DNS lookups and NTP polls to the Victim (N3c).",
        "",
        *_t3_sources(r),
        "",
        "### T3t — BENIGN windows of the attacker",
        "",
        *_t3t(shown),
        "",
        "## T4 — Routing of the hybrid per part",
        "",
        *_t4_routing(r),
        "",
        "## T5 — Part A: recall and time to first detection",
        "",
        "Part A holds every attack window of eval-04. Its only job is to check that recall does not fall apart under "
        "the heavier background (N5); it is not a new recall estimate.",
        "",
        *_t5_recall(r),
        "",
        "### T5s — The episodes by their scenario step",
        "",
        *_t5_episodes(r),
        "",
        "### T5e — Episodes, after the filter",
        "",
        "`ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an "
        "attack within 60 s after `t_end`.",
        "",
        *_t4(shown),
        "",
        "## T6 — What caused each group of false alarms",
        "",
        *_t6_causes(r),
        "",
        "## Expectations E1-E5 (N11): expectation / result",
        "",
        "Written before the capture (tag `prereg-eval-04`, E2 and E5 as amended on 2026-11-27). Not tested for "
        "significance; a miss is reported as it is. E4 reads \"within the interval\" as the eval-04 point recall "
        "inside the eval-03 95% Wilson interval.",
        "",
        *expectation_lines(r),
        "",
        "## Run cost",
        "",
        "Hybrid: only the calls the router sends (CONFIRM + ESCALATE), latency per call as Ollama reported it. "
        "Rules and ML: per window.",
        "",
        *_hybrid_t5(dev),
        *ml_cost,
    ]).rstrip() + "\n"


def write_eval04_report(r: Eval04Report, out: str | Path) -> None:
    out = Path(out)
    os.makedirs(out.parent, exist_ok=True)
    out.write_text(render(r), encoding="utf-8", newline="\n")
