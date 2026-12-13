"""Phase 4A A3: the hybrid on the development set (eval-01/02), with the H8 check.

    python -m ptyxiaki.eval compare-hybrid [-o experiments/evaluation-4a-dev-summary.md]

The same scoring code as Phase 3B (`eval.compare`: the shared evaluation
filter, T1-T4, Wilson 95%, pooled = summed counts) for these detectors:

- `rules`: the calibrated rules, as in 3B;
- `rules-low (H8)`: the same rules with the `ssh_bruteforce` and `http_flood`
  thresholds lowered to the ESCALATE bound of the frozen zone file, no LLM;
- the LLM-only runs of 3B (gemma3:4b, gemini-3.8-flash), from their files;
- the hybrid of each model, from its synthesis file (`detect.hybrid
  synthesize`, spec H7), and the Gemini hybrid built from the maxtok2048
  re-run as a sensitivity row. Each file gives two rows: the main hybrid,
  H1b (zone consistency, 2026-10-30: the file's `alerts`), and the original
  H1 as the ablation (`alerts` plus the `rejected_alerts` H1b turned into
  BENIGN).

The real hybrid run on eval-03 (`detect.hybrid run`, spec H7) is scored by
the same code (`HybridRun(..., mode="run")`, added 30/10/2026 after the tag
`prereg-eval-03` and before the capture, without a change of definitions): the
same two rows from one file, H1b from `alerts` and H1 from `alerts` plus
`rejected_alerts`, and the same T1-T7. Such a file is used only if it passes
`detect.hybrid check` (`offline.check_hybrid_run`: E2, the frozen zones, the
routes and CLEAR rows the router and rules give now); the latest row of each
record counts.

A synthesis file is used only if: its header names the frozen zone file and this
capture's input; it has one row per record; the LLM file it names still has
the SHA-256 in its header and passes E2; a fresh synthesis from that LLM file
gives exactly the same rows (so the file is what the current router and rules
produce); and it is committed (unless `--allow-uncommitted`).

eval-01/02 were seen in 3B, so every table here is the development set (H9).
T6 is new (routing and load). T7 (per part of eval-03) has no meaning here.
The report checks that the `rules` and LLM-only rows of T1 are the same lines
as in the 3B summary (A3: the numbers must match 3B).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.compare import (
    DEFAULT_CAPTURES,
    POOLED,
    Capture,
    CompareError,
    Cost,
    DetectorResult,
    Report,
    _detail,
    _mean,
    _provenance,
    _scores,
    _source_labels,
    _t1,
    _t2,
    _t3,
    _t3c,
    _t4,
    _t5,
    add_pooled,
    binary,
    class_recall,
    llm_cost,
    load_capture,
    num,
    percentile,
    rate,
    score_llm,
    score_rules,
    source_fpr,
)
from ptyxiaki.eval.completeness import RunCheck, check_run, git_committed
from ptyxiaki.eval.episodes import episode_metrics
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.rule_baseline import evaluation_filter
from ptyxiaki.eval.suricata import filter_alerts
from ptyxiaki.eval.timeutil import parse_iso

DEFAULT_LLM = (
    ("gemma3:4b", "experiments/llm/eval/{capture}.ollama.gemma3-4b.predictions.jsonl"),
    ("gemini-3.8-flash", "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.predictions.jsonl"),
)
DEFAULT_OUT = "experiments/evaluation-4a-dev-summary.md"
SUMMARY_3B = "experiments/evaluation-3b-summary.md"
ROUTES = ("CLEAR_BENIGN", "ESCALATE", "CONFIRM", "CLEAR_ATTACK")


@dataclass(frozen=True)
class HybridRun:
    name: str
    template: str  # the hybrid predictions file, {capture} in the path
    sensitivity: bool = False
    mode: str = "synthesis"  # "synthesis" (eval-01/02, spec H7) or "run" (the real run on eval-03)


DEFAULT_HYBRID = (
    HybridRun("hybrid gemma3:4b", "experiments/hybrid/dev/{capture}.hybrid.ollama.gemma3-4b.predictions.jsonl"),
    HybridRun("hybrid gemini-3.8-flash",
              "experiments/hybrid/dev/{capture}.hybrid.gemini.gemini-3.8-flash.predictions.jsonl"),
    HybridRun("hybrid gemini-3.8-flash maxtok2048 (sensitivity)",
              "experiments/hybrid/dev/{capture}.hybrid.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl",
              sensitivity=True),
)

#: The real hybrid runs on eval-03 (spec H7, run list steps 4 and 7).
EVAL03_HYBRID = (
    HybridRun("hybrid gemma3:4b", "experiments/hybrid/eval/{capture}.hybrid.ollama.gemma3-4b.predictions.jsonl",
              mode="run"),
    HybridRun("hybrid gemini-3.8-flash",
              "experiments/hybrid/eval/{capture}.hybrid.gemini.gemini-3.8-flash.predictions.jsonl", mode="run"),
)


#: The two hybrids of one file: H1b, the main one (zone consistency), and the original H1 (the ablation).
H1B, H1 = "H1b", "H1"
VARIANT_NAMES = {H1B: "", H1: " H1 (ablation)"}


@dataclass
class HybridResult:
    detector: DetectorResult
    run: HybridRun
    headers: dict[str, dict] = field(default_factory=dict)
    rows: dict[str, list[dict]] = field(default_factory=dict)  # capture -> one row per record, in record order
    variant: str = H1B

    def answer(self, row: dict) -> str:
        """The LLM's answer on a CONFIRM / ESCALATE row as this hybrid takes it (H1b: BENIGN if rejected)."""
        if self.variant == H1B and row["rejected_inconsistent"]:
            return BENIGN
        return row["llm"]["label_pred"]


def rules_low_thresholds(zones) -> dict:
    """H8: the zoned rules with their threshold at the ESCALATE bound."""
    def value(x: float):
        return int(x) if float(x).is_integer() else x
    keys = {"ssh_bruteforce": "min_attempts", "http_flood": "min_http_rate"}
    return {name: {keys[name]: value(zone.escalate_min)} for name, zone in sorted(zones.zones.items())}


def _thresholds_text(thresholds: dict) -> str:
    return ", ".join(f"`{rule}` {key} {value}" for rule, keys in thresholds.items() for key, value in keys.items())


def _check_hybrid_file(path: Path, capture: Capture, header: dict, rows: list[dict],
                       require_committed: bool) -> list[str]:
    """Why a hybrid predictions file cannot be scored for this capture (empty: it can)."""
    from ptyxiaki.detect.hybrid.router import Router
    from ptyxiaki.detect.hybrid.synthesis import merge_replacements, synthesize
    from ptyxiaki.detect.hybrid.zones import FROZEN_ZONES_SHA256, load_zones
    from ptyxiaki.detect.llm.offline import (
        check_predictions_input,
        file_sha256,
        record_key,
    )
    from ptyxiaki.detect.rules.engine import RuleEngine, load_rules

    if header.get("detector") != "hybrid":
        return ["no hybrid header line"]
    problems = []
    if header.get("zones_sha256") != FROZEN_ZONES_SHA256:
        problems.append(f"zones_sha256 {str(header.get('zones_sha256'))[:12]} is not the frozen "
                        f"{FROZEN_ZONES_SHA256[:12]}")
    wrong_input = check_predictions_input(capture.labelled, capture.records, header, rows)
    if wrong_input:
        problems.append(wrong_input)
    keys = [record_key(row) for row in rows]
    if keys != [record_key(record) for record in capture.records]:
        problems.append("the rows are not one per record in record order")
    llm_path = Path(str(header.get("llm_predictions")))
    if not llm_path.exists() or file_sha256(llm_path) != header.get("llm_predictions_sha256"):
        problems.append(f"the LLM file {llm_path.as_posix()} is missing or not the one the header names")
    replace = header.get("llm_replacements")
    if replace and (not Path(replace).exists() or file_sha256(replace) != header.get("llm_replacements_sha256")):
        problems.append(f"the replacement file {replace} is missing or not the one the header names")
    if require_committed:
        uncommitted = git_committed(path)
        if uncommitted:
            problems.append(uncommitted)
    if problems:
        return problems
    check = check_run(llm_path, capture.labelled, capture.records, require_committed=require_committed)
    if not check.ok:
        return [f"its LLM file fails E2: {'; '.join(check.problems)}"]
    llm_rows = check.latest
    if replace:
        subset_input = str(header.get("llm_replacements_input"))
        sub_check = check_run(replace, subset_input, read_jsonl(subset_input), require_committed)
        if not sub_check.ok:
            return [f"its replacement file {Path(replace).name} fails E2: {'; '.join(sub_check.problems)}"]
        llm_rows = merge_replacements(llm_rows, sub_check.latest)
    rules = load_rules()
    fresh = synthesize(capture.records, llm_rows, Router(load_zones(), rules), RuleEngine(rules, window_seconds=2.0))
    fresh = json.loads(json.dumps(fresh))  # as written: tuples become lists
    if fresh != rows:
        differ = sum(1 for a, b in zip(fresh, rows) if a != b)
        return [f"a fresh synthesis differs from the file in {differ} rows (re-run `detect.hybrid synthesize`)"]
    return []


def _check_run_file(path: Path, capture: Capture, require_committed: bool) -> tuple[list[str], dict, list[dict]]:
    """`detect.hybrid check` on a real run file: (problems, header, the latest row of each record in record order)."""
    from ptyxiaki.detect.hybrid.offline import check_hybrid_run
    from ptyxiaki.detect.hybrid.router import Router
    from ptyxiaki.detect.hybrid.zones import load_zones
    from ptyxiaki.detect.llm.offline import record_key
    from ptyxiaki.detect.rules.engine import RuleEngine, load_rules

    rules = load_rules()
    check = check_hybrid_run(path, capture.labelled, capture.records, Router(load_zones(), rules),
                             RuleEngine(rules, window_seconds=2.0), require_committed=require_committed)
    if not check.ok:
        return check.problems, check.header, []
    by_key = {record_key(row): row for row in check.latest}
    return [], check.header, [by_key[record_key(record)] for record in capture.records]


def score_hybrid(run: HybridRun, captures: Sequence[Capture], require_committed: bool = True,
                 variant: str = H1B) -> HybridResult:
    """Score one hybrid file as H1b (its `alerts`, the default) or as the original H1 (`h1_alerts`)."""
    from ptyxiaki.detect.hybrid.synthesis import h1_alerts, read_predictions

    result = HybridResult(DetectorResult(run.name + VARIANT_NAMES[variant], "hybrid",
                                         note="sensitivity" if run.sensitivity else ""), run, variant=variant)
    problems: list[str] = []
    for capture in captures:
        path = Path(run.template.format(capture=capture.name))
        result.detector.inputs[capture.name] = path
        if not path.exists():
            problems.append(f"{run.name} {capture.name}: {path} not found")
            continue
        if run.mode == "run":
            found, header, rows = _check_run_file(path, capture, require_committed)
        else:
            header, rows = read_predictions(path)
            found = _check_hybrid_file(path, capture, header, rows, require_committed)
        problems += [f"{run.name} {capture.name} ({path.name}): {p}" for p in found]
        if problems:
            continue
        result.headers[capture.name], result.rows[capture.name] = header, rows
        alerts = [alert for row in rows for alert in (row["alerts"] if variant == H1B else h1_alerts(row))]
        sources = _source_labels(capture.records)
        d = result.detector
        d.unfiltered[capture.name] = _scores(capture.records, alerts, sources)
        d.filtered[capture.name] = _scores(capture.records, filter_alerts(alerts, evaluation_filter()), sources)
        d.episodes[capture.name] = episode_metrics(capture.episodes, capture.records, d.filtered[capture.name].y_pred)
        llm_rows = [{**row["llm"], "skipped_filtered": False} for row in rows if row["llm"] is not None]
        created = header.get("created") if run.mode == "run" else header.get("llm_created")
        cost = llm_cost(RunCheck(path, {"backend": header.get("backend"), "created": created},
                                 [], llm_rows, llm_rows, {}))
        cost.runs = None
        d.cost[capture.name] = cost
    if problems:
        raise CompareError("not a usable hybrid file:\n  " + "\n  ".join(problems))
    add_pooled(result.detector)
    return result


# --- report --------------------------------------------------------------------------------------

@dataclass
class DevReport:
    report: Report
    hybrids: list[HybridResult]
    rules_low: dict
    zones_sha256: str
    same_as_3b: list[str]  # T1 lines of rules / LLM-only that differ from the 3B summary (empty: all match)
    checked_3b: int
    input_notes: list[str] = field(default_factory=list)
    zones: object = None  # the loaded zone file (`detect.hybrid.zones.Zones`), for T6b


def _hybrid_t5(dev: DevReport) -> list[str]:
    report = dev.report
    lines = _t5(report)
    for h in dev.hybrids:
        for scope in report.scopes:
            c: Cost = h.detector.cost[scope]
            rows = [row for name in _names(report, scope) for row in h.rows[name] if row["llm"] is not None]
            failed = sum(1 for row in rows if row["llm"].get("parse_ok") is False)
            share = f"{100 * failed / len(rows):.1f}%" if rows else "n/a"
            lines.append(f"| {h.detector.name} | {scope} | {c.calls} | {failed} ({share} of {len(rows)} sent) | "
                         f"{num(percentile(c.latencies_ms, 50), 0)} | {num(percentile(c.latencies_ms, 95), 0)} | "
                         f"{_mean(c.prompt_tokens)} | {_mean(c.output_tokens)} | "
                         f"{_mean(c.thought_tokens) if c.thought_tokens else '–'} | {c.total_latency_ms / 1000:.1f} | "
                         f"– | – | {'–' if c.cost_usd is None else f'{c.cost_usd:.2f}'} |")
    return lines


def _names(report: Report, scope: str) -> list[str]:
    return [c.name for c in report.captures] if scope == POOLED else [scope]


def _minutes(capture: Capture) -> float:
    starts = [parse_iso(r["ts"]) for r in capture.records]
    ends = [parse_iso(r["window_end"]) for r in capture.records]
    return (max(ends) - min(starts)) / 60


def _t6(dev: DevReport) -> list[str]:
    report = dev.report
    first = dev.hybrids[0]
    for other in dev.hybrids[1:]:
        for name in first.rows:
            if [r["route"] for r in other.rows[name]] != [r["route"] for r in first.rows[name]]:
                raise CompareError(f"{other.detector.name} routes {name} differently from {first.detector.name}")
    groups = [(f"attacker {report.attacker}", report.attacker), (f"client {report.client}", report.client),
              (f"Victim {report.victim}", report.victim), ("other (whitelisted)", None)]
    known = {source for _, source in groups if source}
    lines = ["The router does not depend on the model, so the routes are the same for every hybrid row "
             "(checked). Windows per route and source; true BENIGN / attack in brackets.", "",
             "| capture | route | " + " | ".join(label for label, _ in groups) + " | total | % of windows |",
             "|---|---|" + "---|" * (len(groups) + 2)]
    truth = {c.name: [r.get("label") or BENIGN for r in c.records] for c in report.captures}
    for scope in report.scopes:
        rows = [(row, truth[n][i]) for n in _names(report, scope) for i, row in enumerate(first.rows[n])]
        total = len(rows)
        for route in ROUTES:
            cells = []
            for _, source in groups:
                group = [t for row, t in rows if row["route"] == route
                         and (row["src_ip"] == source if source else row["src_ip"] not in known)]
                attacks = sum(1 for t in group if t != BENIGN)
                cells.append(f"{len(group)} ({len(group) - attacks} / {attacks})")
            count = sum(1 for row, _ in rows if row["route"] == route)
            lines.append(f"| {scope} | {route} | " + " | ".join(cells) + f" | {count} | {100 * count / total:.1f}% |")
    sent = {scope: sum(1 for n in _names(report, scope) for row in first.rows[n] if row["llm"] is not None)
            for scope in report.scopes}
    minutes = {c.name: _minutes(c) for c in report.captures}
    minutes[POOLED] = sum(minutes.values())
    lines += ["", "LLM load and decisions inside the zones (the LLM's answer as each hybrid takes it, before the "
              "filter: for H1b an answer outside the window's zones counts as BENIGN):", "",
              "| detector | capture | sent to the LLM (% of windows) | traffic minutes | LLM calls per minute | "
              "cost USD | CONFIRM: confirmed / rejected (rejected right / wrong) | "
              "ESCALATE: called attack (right / wrong) / BENIGN (right / missed) |",
              "|---|---|---|---|---|---|---|---|"]
    for h in dev.hybrids:
        for scope in report.scopes:
            pairs = [(row, truth[n][i]) for n in _names(report, scope) for i, row in enumerate(h.rows[n])]
            confirm = [(row, t) for row, t in pairs if row["route"] == "CONFIRM"]
            rejected = [(row, t) for row, t in confirm if h.answer(row) == BENIGN]
            escalate = [(row, t) for row, t in pairs if row["route"] == "ESCALATE"]
            called = [(row, t) for row, t in escalate if h.answer(row) != BENIGN]
            quiet = [(row, t) for row, t in escalate if h.answer(row) == BENIGN]
            windows = len(pairs)
            c = h.detector.cost[scope]
            lines.append(
                f"| {h.detector.name} | {scope} | {sent[scope]} ({100 * sent[scope] / windows:.1f}%) | "
                f"{minutes[scope]:.1f} | {sent[scope] / minutes[scope]:.1f} | "
                f"{'–' if c.cost_usd is None else f'{c.cost_usd:.2f}'} | "
                f"{len(confirm) - len(rejected)} / {len(rejected)} "
                f"({sum(1 for _, t in rejected if t == BENIGN)} / {sum(1 for _, t in rejected if t != BENIGN)}) | "
                f"{len(called)} ({sum(1 for _, t in called if t != BENIGN)} / {sum(1 for _, t in called if t == BENIGN)})"
                f" / {len(quiet)} ({sum(1 for _, t in quiet if t == BENIGN)} / {sum(1 for _, t in quiet if t != BENIGN)}) |")
    return lines


#: T6b: which zone's ESCALATE band a window is in, in the order the table shows them.
ZONE_BANDS = (("SSH only", "ssh_bruteforce"), ("web only", "http_flood"), ("both", None))


def _escalate_band(zones, record: dict) -> str:
    """`SSH only` / `web only` / `both`: the zones whose ESCALATE band holds this record's value."""
    inside = {name for name, zone in zones.zones.items() if zone.escalate_min <= zone.value(record) < zone.threshold}
    if len(inside) > 1:
        return "both"
    for label, name in ZONE_BANDS:
        if name in inside:
            return label
    raise ValueError("the record is in no ESCALATE band")


def _t6b(dev: DevReport) -> list[str]:
    report = dev.report
    groups = [(f"client {report.client}", report.client),
              (f"attacker {report.attacker} outside episodes", report.attacker), ("all BENIGN windows", None)]
    lines = ["FPR per source of the hybrid rows (the same numbers as in T3, side by side):", "",
             "| detector | capture | " + " | ".join(label for label, _ in groups) + " |",
             "|---|---|" + "---|" * len(groups)]
    for h in dev.hybrids:
        for scope in report.scopes:
            cells = [rate(*source_fpr(h.detector.filtered[scope], source)) for _, source in groups]
            lines.append(f"| {h.detector.name} | {scope} | " + " | ".join(cells) + " |")
    by_name = {c.name: c for c in report.captures}
    lines += ["", f"The client's ({report.client}) ESCALATE windows by the zone whose ESCALATE band holds them "
              "(SSH: `ssh_bruteforce` [" + _band(dev.zones, "ssh_bruteforce") + "), web: `http_flood` ["
              + _band(dev.zones, "http_flood") + ")), and how many each hybrid turned into a false positive "
              "(after the filter). All of them are true BENIGN (T6).", "",
              "| capture | band | ESCALATE windows | " + " | ".join(f"FP {h.detector.name}" for h in dev.hybrids) + " |",
              "|---|---|---|" + "---|" * len(dev.hybrids)]
    for scope in report.scopes:
        windows = dict.fromkeys((label for label, _ in ZONE_BANDS), 0)
        fp = {label: [0] * len(dev.hybrids) for label, _ in ZONE_BANDS}
        for name in _names(report, scope):
            records = by_name[name].records
            for i, row in enumerate(dev.hybrids[0].rows[name]):
                if row["route"] != "ESCALATE" or row["src_ip"] != report.client:
                    continue
                band = _escalate_band(dev.zones, records[i])
                windows[band] += 1
                for k, h in enumerate(dev.hybrids):
                    fp[band][k] += h.detector.filtered[name].y_pred[i] != BENIGN
        total = sum(windows.values())
        for label, _ in ZONE_BANDS:
            share = f" ({100 * windows[label] / total:.1f}%)" if total else ""
            lines.append(f"| {scope} | {label} | {windows[label]}{share} | " + " | ".join(map(str, fp[label])) + " |")
    return lines


def _band(zones, name: str) -> str:
    zone = zones.zones[name]
    return f"{zone.escalate_min:g}, {zone.threshold:g}"


def _h8(dev: DevReport) -> list[str]:
    report = dev.report
    by_name = {d.name: d for d in report.detectors}
    rows = [by_name["rules"], by_name["rules-low (H8)"], *[h.detector for h in dev.hybrids]]
    lines = ["| detector | recall [95% CI] | FPR [95% CI] | FP | SSH_BRUTEFORCE recall | HTTP_FLOOD recall | "
             "SSH median ttd_s |", "|---|---|---|---|---|---|---|"]
    for d in rows:
        scores = d.filtered[POOLED]
        b = binary(scores)
        ttds = sorted(r.ttd_s for n in _names(report, POOLED) for r in d.episodes[n]
                      if r.attack_type == "SSH_BRUTEFORCE" and r.ttd_s is not None)
        median = ttds[len(ttds) // 2] if len(ttds) % 2 else (sum(ttds[len(ttds) // 2 - 1:len(ttds) // 2 + 1]) / 2
                                                            if ttds else None)
        lines.append(f"| {d.name} | {rate(b.tp, b.tp + b.fn)} | {rate(b.fp, b.fp + b.tn)} | {b.fp} | "
                     f"{rate(*class_recall(scores, 'SSH_BRUTEFORCE'))} | {rate(*class_recall(scores, 'HTTP_FLOOD'))} | "
                     f"{num(median, 1)} |")
    return lines


def _hybrid_provenance(dev: DevReport) -> list[str]:
    from ptyxiaki.detect.llm.offline import file_sha256

    report = dev.report
    llm_only = dataclass_replace(report, detectors=report.by_kind("llm"))
    lines = _provenance(llm_only)
    for capture in report.captures:
        lines.append(f"| rules | {capture.name} | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of "
                     "3A D10 | – |")
        lines.append(f"| rules-low (H8) | {capture.name} | in-process `run_rules` | – | thresholds "
                     f"{_thresholds_text(dev.rules_low)}, otherwise as `rules` | – |")
    for h in dev.hybrids:
        for capture in report.captures:
            path, header = h.detector.inputs[capture.name], h.headers[capture.name]
            if h.run.mode == "run":
                lines.append(f"| {h.detector.name} | {capture.name} | `{path.as_posix()}` | `{file_sha256(path)[:12]}` | "
                             f"hybrid run, {header.get('backend')} `{header.get('model')}`, prompt "
                             f"`{str(header.get('prompt_hash'))[:12]}`; zones `{str(header['zones_sha256'])[:12]}` | "
                             "pass: E2, frozen zones, the same routes and CLEAR rows as the router and rules now |")
                continue
            replaced = (f", replacements `{Path(header['llm_replacements']).name}` "
                        f"`{str(header['llm_replacements_sha256'])[:12]}`" if header.get("llm_replacements") else "")
            lines.append(f"| {h.detector.name} | {capture.name} | `{path.as_posix()}` | `{file_sha256(path)[:12]}` | "
                         f"synthesis of `{Path(header['llm_predictions']).name}` "
                         f"`{str(header['llm_predictions_sha256'])[:12]}`{replaced}; zones "
                         f"`{str(header['zones_sha256'])[:12]}` | pass: frozen zones, one row per record, LLM file "
                         "passes E2, a fresh synthesis gives the same rows |")
    return lines


def compare_with_3b(report: Report, summary: str | Path = SUMMARY_3B) -> tuple[list[str], int]:
    """The T1 lines of `rules` and the LLM-only rows that are not in the 3B summary's T1, and how many were checked."""
    text = Path(summary).read_text(encoding="utf-8")
    section = text.split("## T1 ", 1)[1].split("\n## ", 1)[0]
    old = {line for line in section.splitlines() if line.startswith("| ")}
    lines = [line for line in _t1(dataclass_replace(report, detectors=[d for d in report.detectors
                                                                       if d.name == "rules" or d.kind == "llm"]),
                                  unfiltered=False)[2:]]
    return [line for line in lines if line not in old], len(lines)


def crlf_sha256(path: str | Path) -> str:
    """SHA-256 of the file with LF line ends turned into CRLF (a Windows text-mode working copy)."""
    data = Path(path).read_bytes()
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()


def llm_inputs_as_in_3b(report: Report, summary: str | Path = SUMMARY_3B) -> list[str]:
    """For each LLM-only input: is its SHA-256 prefix in the 3B Inputs table, as is (LF) or as CRLF?"""
    from ptyxiaki.detect.llm.offline import file_sha256

    text = Path(summary).read_text(encoding="utf-8")
    inputs = text.split("## Inputs", 1)[1].split("\n## ", 1)[0]
    notes = []
    for detector in report.by_kind("llm"):
        for name, path in detector.inputs.items():
            line = next((x for x in inputs.splitlines() if f"| {detector.name} | {name} |" in x), "")
            lf, crlf = file_sha256(path)[:12], crlf_sha256(path)[:12]
            form = "LF" if f"`{lf}`" in line else "CRLF" if f"`{crlf}`" in line else None
            notes.append(f"`{path.as_posix()}`: " + (f"3B shows the {form} hash `{lf if form == 'LF' else crlf}`"
                                                     if form else "**not in the 3B Inputs table**"))
    return notes


def render(dev: DevReport) -> str:
    report = dev.report
    shown = dataclass_replace(report, detectors=report.detectors + [h.detector for h in dev.hybrids])
    draft = ["**DRAFT: built with --allow-uncommitted; not for the thesis.**", ""] if report.draft else []
    same = ("yes, all lines are identical" if not dev.same_as_3b
            else f"**no**: {len(dev.same_as_3b)} lines differ:\n\n" + "\n".join(dev.same_as_3b))
    return "\n".join([
        "# Phase 4A development summary: hybrid on eval-01/02 (spec A3)",
        "",
        *draft,
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"`python -m ptyxiaki.eval compare-hybrid`, code `{report.commit}`.",
        "",
        "**Development set (spec H9).** eval-01/02 were seen in Phase 3B. These tables are for developing the "
        "hybrid, not the result for RQ4; the blind test is eval-03.",
        "",
        "Conventions: as in the 3B summary (`ptyxiaki.eval.compare`): headline after the shared evaluation filter, "
        "`rate (hits/total) [95% Wilson interval]`, pooled = summed counts, any attack class on an attack window is "
        "a binary TP.",
        "",
        f"- Zones: `config/hybrid-zones.json`, SHA-256 `{dev.zones_sha256}` (frozen 2026-10-26).",
        "- Hybrid (spec H7) = synthesis: the router on every record, the rules' alerts for CLEAR_ATTACK / "
        "CLEAR_BENIGN, the 3B LLM-only answer for CONFIRM / ESCALATE. No new LLM call.",
        "- `hybrid <model>` is H1b, the main hybrid (zone consistency, spec H1b of 2026-10-30, chosen after this "
        "development set and before the pre-registration): the LLM's attack answer on a CONFIRM / ESCALATE window "
        "stands only if its class is that of a zone holding the window (SSH zone: SSH_BRUTEFORCE; web zone: "
        "HTTP_FLOOD); otherwise BENIGN. `hybrid <model> H1 (ablation)` is the original H1 from the same file.",
        f"- `rules-low (H8)` = the rules with thresholds {_thresholds_text(dev.rules_low)} (the ESCALATE bounds), no LLM.",
        "- `hybrid gemini-3.8-flash maxtok2048 (sensitivity)` uses the post-hoc maxtok2048 re-run of the 3B "
        "parse failures in place of those rows (3B deviation from E8); not a headline row.",
        f"- Check (A3): the `rules` and LLM-only rows of T1 against the 3B summary T1: {same} "
        f"({dev.checked_3b} lines checked).",
        "- LLM-only input files: the Inputs table below hashes the committed files (LF line ends). The 3B summary "
        "hashed the Windows working copies, written in text mode with CRLF line ends; git stores LF. Same "
        "content, different bytes. For each file, the form whose hash the 3B Inputs table shows:",
        *[f"  - {note}" for note in dev.input_notes],
        "",
        "## Inputs",
        "",
        *_hybrid_provenance(dev),
        "",
        "## T1 — Binary (attack vs BENIGN), after the filter",
        "",
        *_t1(shown, unfiltered=False),
        "",
        "The parse-failure column is for the LLM-only rows; for the hybrid rows see T5.",
        "",
        "### T1u — Binary, unfiltered",
        "",
        *_t1(shown, unfiltered=True),
        "",
        "## T2 — Recall per class, after the filter",
        "",
        *_t2(shown, unfiltered=False),
        "",
        "## T3 — FPR per source, after the filter",
        "",
        *_t3(shown, unfiltered=False),
        "",
        "### T3c — False positives per source by the class they fired as, after the filter",
        "",
        *_t3c(shown),
        "",
        "## T4 — Episodes, after the filter",
        "",
        "`ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an "
        "attack within 60 s after `t_end`.",
        "",
        *_t4(shown),
        "",
        "## T5 — Latency and cost",
        "",
        "Hybrid rows: only the calls the router sends (CONFIRM + ESCALATE), with the latency and tokens those calls "
        "had in the 3B LLM-only run; cost at the price on that run's date. Parse failures of a hybrid row = sent "
        "calls that failed to parse (fail-open BENIGN).",
        "",
        *_hybrid_t5(dev),
        "",
        "## T6 — Routing and LLM load",
        "",
        *_t6(dev),
        "",
        "### T6b — Hybrid FPR per source, and the client's ESCALATE windows by zone",
        "",
        *_t6b(dev),
        "",
        "## T7 — Per part of eval-03",
        "",
        "Not applicable: eval-01/02 have no parts Σ/Μ/Κ. T7 is computed on eval-03 (A6).",
        "",
        "## H8 — Hybrid against the rules with the lower threshold (pre-registered), pooled, after the filter",
        "",
        "Spec H8: if the hybrid has a lower FPR at a similar recall than `rules-low (H8)`, the LLM adds "
        "discrimination; if not, the hybrid's value is only the early warning. Both outcomes are reported.",
        "",
        *_h8(dev),
        "",
        "## Detail per detector (after the filter)",
        "",
        *_detail(shown),
    ]).rstrip() + "\n"


def build_dev_report(captures: Sequence[str | Path] = DEFAULT_CAPTURES, llm: Sequence[tuple[str, str]] = DEFAULT_LLM,
                     hybrid: Sequence[HybridRun] = DEFAULT_HYBRID, victim: str = "192.168.56.20",
                     client: str = "192.168.56.40", attacker: str = "192.168.56.10",
                     require_committed: bool = True, summary_3b: str | Path | None = SUMMARY_3B) -> DevReport:
    from ptyxiaki.detect.hybrid.zones import load_zones
    from ptyxiaki.detect.llm.offline import code_commit

    zones = load_zones()
    low = rules_low_thresholds(zones)
    loaded = [load_capture(path) for path in captures]
    detectors = [score_rules(loaded), score_rules(loaded, "rules-low (H8)", low)]
    detectors += [score_llm(name, template, loaded, require_committed) for name, template in llm]
    for detector in detectors:
        add_pooled(detector)
    hybrids = [score_hybrid(run, loaded, require_committed, variant) for run in hybrid for variant in (H1B, H1)]
    report = Report(loaded, detectors, victim, client, attacker, code_commit(), draft=not require_committed)
    differ, checked = compare_with_3b(report, summary_3b) if summary_3b else ([], 0)
    notes = llm_inputs_as_in_3b(report, summary_3b) if summary_3b else []
    return DevReport(report, hybrids, low, zones.sha256, differ, checked, notes, zones)


def write_dev_report(dev: DevReport, out: str | Path) -> None:
    out = Path(out)
    os.makedirs(out.parent, exist_ok=True)
    out.write_text(render(dev), encoding="utf-8", newline="\n")

