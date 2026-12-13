"""Phase 4A A6: the eval-03 summary (run list step 11).

    python -m ptyxiaki.eval compare-eval03 [-o experiments/evaluation-4a-eval03-summary.md]

The blind test of the hybrid (spec H9). The tables are those pre-registered
under the tag `prereg-eval-03` (spec "Μετρικές και πίνακες" and run list step
11), for the detectors of that section:

- `rules` and `rules-low (H8)`, computed here (no separate run);
- the LLM-only runs of step 5 (gemma3:4b) and step 10 (gemini-3.8-flash, which
  reuses the hybrid run's CONFIRM / ESCALATE answers, H13 amendment of
  2026-10-28);
- the real hybrid runs of steps 4 and 7, each as H1b (the main hybrid) and as
  the H1 ablation, scored by `hybrid_compare.score_hybrid` in `mode="run"`;
- Suricata default (`suricata`: HOME_NET [192.168.56.20], engine events
  excluded, the 3B main row) and tuned (`suricata-tuned`, E5b), step 6.

Every table comes from code that existed at the tag, or was added after it and
before the capture without a change of definitions (`eval.compare`,
`eval.hybrid_compare`, `eval.parts`). This module puts them together for one
capture: eval-03 has no pooled scope, so each table has one row per detector.

Printed in a separate "Post-hoc" section, because they are not pre-registered:
the criteria used to read the words of a hypothesis that carry no number
("similar recall", "of the order of"), and the split of the Gemini LLM-only
cost into new and reused calls.

The AI Studio balance is in no file. It is what the user read in AI Studio
before and after the Gemini runs (`AI_STUDIO_BALANCE`), and T5 shows it next to
the cost from `usageMetadata`.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from dataclasses import replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.compare import (
    Capture,
    CompareError,
    Cost,
    DetectorResult,
    Report,
    SuricataRun,
    _detail,
    _mean,
    _provenance,
    _suricata_section,
    _t1,
    _t2,
    _t3,
    _t3c,
    _t4,
    add_pooled,
    binary,
    llm_cost,
    load_capture,
    num,
    percentile,
    rate,
    score_llm,
    score_rules,
    score_suricata,
)
from ptyxiaki.eval.completeness import RunCheck
from ptyxiaki.eval.hybrid_compare import (
    EVAL03_HYBRID,
    H1,
    H1B,
    DevReport,
    HybridResult,
    _h8,
    _hybrid_provenance,
    _hybrid_t5,
    _t6,
    _t6b,
    rules_low_thresholds,
    score_hybrid,
)
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.metrics import wilson_interval
from ptyxiaki.eval.parts import part_scores, t7_lines

DEFAULT_CAPTURE = "data/evaluation/eval-03.labelled.jsonl"
DEFAULT_OUT = "experiments/evaluation-4a-eval03-summary.md"
DEFAULT_SCENARIO = "scenarios/eval-03.json"
EVAL03_LLM = (
    ("gemma3:4b", "experiments/llm/eval/{capture}.ollama.gemma3-4b.predictions.jsonl"),
    ("gemini-3.8-flash", "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.predictions.jsonl"),
)
EVAL03_SURICATA = (
    SuricataRun("suricata", "experiments/suricata/{capture}/home20/eve-alerts.json.gz", True),
    SuricataRun("suricata-tuned", "experiments/suricata/{capture}/tuned/eve-alerts.json.gz", True),
)
#: The determinism reports of run list steps 5 (H7) and 9 (H13 amendment), written by scripts/hybrid/.
DETERMINISM_REPORTS = (
    ("gemma3:4b, all windows (H7, `scripts/hybrid/determinism.py`)",
     "experiments/hybrid/eval/eval-03.determinism.gemma3-4b.md"),
    ("gemini-3.8-flash, sample of 50 (H13 amendment of 2026-10-28, `scripts/hybrid/determinism_sample.py`)",
     "experiments/hybrid/eval/eval-03.determinism-sample.gemini.md"),
)
GEMINI_SAMPLE = "experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.determinism-sample.predictions.jsonl"

#: The AI Studio balance in USD as the user read it on 2026-11-01: before step 7, after step 7 (before
#: steps 9-10), and after step 10. Not in any file; shown next to the usageMetadata cost in T5.
AI_STUDIO_BALANCE = {"before": 3.70, "after_hybrid": 2.00, "after": 0.20}
#: The estimate of run list step 8 (`detect.hybrid estimate`), USD per call of the hybrid run, as the user reported it.
STEP8_ESTIMATE_PER_CALL = 0.0034
STEP8_ESTIMATE_TOTAL = 2.19

ZONE_ROUTES = ("CONFIRM", "ESCALATE")


@dataclass
class OneCaptureReport(Report):
    """A `Report` of one capture: no pooled scope in the tables (pooled = the capture, kept for `_h8`)."""

    @property
    def scopes(self) -> list[str]:
        return [capture.name for capture in self.captures]


@dataclass
class Eval03Report:
    dev: DevReport  # the report, the hybrids, H8 thresholds and zones, as the dev summary has them
    suricata: list[DetectorResult]
    scenario_labels: list[str]  # one per manifest episode, in order
    sample_cost: Cost
    llm_gemini_new: Cost
    llm_gemini_reused: Cost
    determinism: list[tuple[str, str]]  # (title, the report's Markdown without its first heading)

    @property
    def report(self) -> Report:
        return self.dev.report

    @property
    def capture(self) -> Capture:
        return self.report.captures[0]

    @property
    def shown(self) -> Report:
        """Every detector row, in the order of the spec: rules, H8, LLM-only, hybrids, Suricata."""
        return dataclass_replace(self.report, detectors=self.report.detectors
                                 + [h.detector for h in self.dev.hybrids] + self.suricata)


# --- inputs --------------------------------------------------------------------------------------

def _rows_cost(path: Path, header: dict, rows: list[dict]) -> Cost:
    cost = llm_cost(RunCheck(path, {"backend": header.get("backend"), "created": header.get("created")},
                             [], rows, rows, {}))
    cost.runs = None
    return cost


def _llm_rows(path: Path) -> tuple[dict, list[dict]]:
    """The header and the decided LLM rows of a file (an LLM-only row, or the `llm` of a hybrid row)."""
    lines = read_jsonl(str(path))
    header = next((line for line in lines if line.get("header")), {})
    rows = []
    for line in lines:
        if line.get("header") or line.get("run"):
            continue
        row = line.get("llm") if "route" in line else line
        if row and not row.get("skipped_filtered") and not row.get("transient_error"):
            rows.append(row)
    return header, rows


def _determinism(title: str, path: str | Path) -> tuple[str, str]:
    """A determinism report, refused if a file it names no longer has the SHA-256 prefix it shows."""
    from ptyxiaki.detect.llm.offline import file_sha256

    text = Path(path).read_text(encoding="utf-8")
    for name, digest in re.findall(r"`([^`]+\.jsonl)` `([0-9a-f]{12})`", text):
        if not Path(name).exists() or file_sha256(name)[:12] != digest:
            raise CompareError(f"{path}: {name} is not the file the report was made from ({digest})")
    body = text.split("\n", 1)[1].strip() if text.startswith("# ") else text.strip()
    return title, body


def _scenario_labels(capture: Capture, scenario: str | Path) -> list[str]:
    """`HTTP_FLOOD 60 rps`, `SSH_BRUTEFORCE -t 1`, ...: the scenario's step for each manifest episode."""
    steps = json.loads(Path(scenario).read_text(encoding="utf-8"))["episodes"]
    if [s["type"] for s in steps] != [e.attack_type for e in capture.episodes]:
        raise CompareError(f"{scenario}: its episodes are not the manifest's episodes in order")
    labels = []
    for step in steps:
        args = step.get("args") or {}
        if step["type"] == "HTTP_FLOOD":
            labels.append(f"HTTP_FLOOD {args.get('rate')} rps")
        elif step["type"] == "SSH_BRUTEFORCE":
            labels.append(f"SSH_BRUTEFORCE -t {args.get('tasks')}")
        else:
            labels.append(step["type"])
    return labels


def build_eval03_report(capture: str | Path = DEFAULT_CAPTURE, victim: str = "192.168.56.20",
                        client: str = "192.168.56.40", attacker: str = "192.168.56.10",
                        require_committed: bool = True, scenario: str | Path = DEFAULT_SCENARIO) -> Eval03Report:
    from ptyxiaki.detect.hybrid.zones import load_zones
    from ptyxiaki.detect.llm.offline import code_commit

    zones = load_zones()
    low = rules_low_thresholds(zones)
    loaded = [load_capture(capture)]
    if len(loaded[0].parts) != 3:
        raise CompareError(f"{capture}: the manifest must have the three parts S, M, K")
    detectors = [score_rules(loaded), score_rules(loaded, "rules-low (H8)", low)]
    detectors += [score_llm(name, template, loaded, require_committed) for name, template in EVAL03_LLM]
    for detector in detectors:
        add_pooled(detector)
    suricata = [score_suricata(run, loaded) for run in EVAL03_SURICATA]
    if not all(d.run for d in suricata):
        raise CompareError("Suricata (run list step 6) has not run: an eve-alerts file is missing")
    for detector in suricata:
        add_pooled(detector)
    hybrids = [score_hybrid(run, loaded, require_committed, variant) for run in EVAL03_HYBRID for variant in (H1B, H1)]
    report = OneCaptureReport(loaded, detectors, victim, client, attacker, code_commit(), draft=not require_committed)
    dev = DevReport(report, hybrids, low, zones.sha256, [], 0, [], zones)

    name = loaded[0].name
    gemini = next(d for d in detectors if d.name == "gemini-3.8-flash")
    check = gemini.checks[name]
    decided = [row for row in check.latest if not row.get("skipped_filtered") and not row.get("transient_error")]
    new = [row for row in decided if not row.get("reused_from")]
    reused = [row for row in decided if row.get("reused_from")]
    path = gemini.inputs[name]
    sample_header, sample_rows = _llm_rows(Path(GEMINI_SAMPLE))
    return Eval03Report(dev, suricata, _scenario_labels(loaded[0], scenario),
                        _rows_cost(Path(GEMINI_SAMPLE), sample_header, sample_rows),
                        _rows_cost(path, check.header, new), _rows_cost(path, check.header, reused),
                        [_determinism(title, p) for title, p in DETERMINISM_REPORTS])


# --- numbers for the hypotheses ------------------------------------------------------------------

def _by_name(r: Eval03Report) -> dict[str, DetectorResult]:
    return {d.name: d for d in r.shown.detectors}


def _hybrid(r: Eval03Report, model: str, variant: str) -> HybridResult:
    return next(h for h in r.dev.hybrids if h.run.name == f"hybrid {model}" and h.variant == variant)


def _fpr(d: DetectorResult, name: str) -> tuple[float, str]:
    b = binary(d.filtered[name])
    return b.fp / (b.fp + b.tn), rate(b.fp, b.fp + b.tn)


def _recall(d: DetectorResult, name: str) -> tuple[float, tuple[float, float], str]:
    b = binary(d.filtered[name])
    return b.tp / (b.tp + b.fn), wilson_interval(b.tp, b.tp + b.fn), rate(b.tp, b.tp + b.fn)


def _part_recall(d: DetectorResult, capture: Capture, client: str, part: str) -> tuple[float, str]:
    row = next(p for p in part_scores(d, capture, client) if p.part == part)
    b = row.binary
    return b.tp / (b.tp + b.fn), rate(b.tp, b.tp + b.fn)


def _zone_fpr(h: HybridResult, capture: Capture) -> tuple[float, str]:
    """FPR over the BENIGN windows the router sent to the LLM (CONFIRM + ESCALATE), after the filter."""
    y_pred = h.detector.filtered[capture.name].y_pred
    benign = [i for i, (row, record) in enumerate(zip(h.rows[capture.name], capture.records))
              if row["route"] in ZONE_ROUTES and (record.get("label") or BENIGN) == BENIGN]
    fired = sum(1 for i in benign if y_pred[i] != BENIGN)
    return fired / len(benign), rate(fired, len(benign))


def _llm_share(r: Eval03Report) -> tuple[float, str]:
    rows = r.dev.hybrids[0].rows[r.capture.name]
    sent = sum(1 for row in rows if row["route"] in ZONE_ROUTES)
    return sent / len(rows), f"{sent}/{len(rows)} = {100 * sent / len(rows):.1f}%"


def _yes(value: bool) -> str:
    return "ναι" if value else "όχι"


def _overlap(a: tuple[float, float], b: tuple[float, float]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def _y3(r: Eval03Report, h: HybridResult) -> tuple[bool, str]:
    """Υ3: FPR below rules-low (H8), and recall similar († the 95% intervals overlap)."""
    name = r.capture.name
    low = _by_name(r)["rules-low (H8)"]
    f_h, f_h_text = _fpr(h.detector, name)
    f_l, f_l_text = _fpr(low, name)
    _, ci_h, rc_h_text = _recall(h.detector, name)
    _, ci_l, rc_l_text = _recall(low, name)
    lower, similar = f_h < f_l, _overlap(ci_h, ci_l)
    text = (f"FPR {f_h_text} έναντι H8 {f_l_text}: μικρότερο {_yes(lower)} · recall {rc_h_text} έναντι H8 "
            f"{rc_l_text}: παρόμοιο† {_yes(similar)}")
    return lower and similar, text


def hypothesis_lines(r: Eval03Report) -> list[str]:
    name, capture, client = r.capture.name, r.capture, r.report.client
    rules = _by_name(r)["rules"]
    share, share_text = _llm_share(r)
    lines = ["| υπόθεση | πρόβλεψη (spec) | διάταξη | αποτέλεσμα (eval-03, μετά το φίλτρο) | ισχύει; |",
             "|---|---|---|---|---|"]

    def add(label: str, prediction: str, detector: str, result: str, verdict: str) -> None:
        lines.append(f"| {label} | {prediction} | {detector} | {result} | {verdict} |")

    # The original Υ1-Υ4 (26/10), for each hybrid row.
    rules_m, rules_m_text = _part_recall(rules, capture, client, "M")
    for model in ("gemma3:4b", "gemini-3.8-flash"):
        for variant in (H1B, H1):
            h = _hybrid(r, model, variant)
            f, f_text = _fpr(h.detector, name)
            m, m_text = _part_recall(h.detector, capture, client, "M")
            add("Υ1", "FPR κοντά στους κανόνες (≤ 0,02) και μεγαλύτερο recall από αυτούς στο Μέρος Μ",
                h.detector.name, f"FPR {f_text}: ≤ 0,02 {_yes(f <= 0.02)} · recall Μ {m_text} έναντι κανόνων "
                f"{rules_m_text}: μεγαλύτερο {_yes(m > rules_m)}", _yes(f <= 0.02 and m > rules_m))
    add("Υ2", "ESCALATE + CONFIRM ≤ ~10% των παραθύρων. Live χωρίς drops, με αναμονή p95 < 30 s",
        "router (ίδιο για κάθε υβριδικό)", f"{share_text} · live: A7, δεν έχει τρέξει",
        f"offline: {_yes(share <= 0.10)} (≤ 10%) · live: εκκρεμεί (A7)")
    for model in ("gemma3:4b", "gemini-3.8-flash"):
        for variant in (H1B, H1):
            h = _hybrid(r, model, variant)
            holds, text = _y3(r, h)
            add("Υ3", "μικρότερο FPR από τους κανόνες με χαμηλό κατώφλι (H8), με παρόμοιο recall",
                h.detector.name, text, _yes(holds))
    for variant in (H1B, H1):
        g, b = _hybrid(r, "gemini-3.8-flash", variant), _hybrid(r, "gemma3:4b", variant)
        zg, zg_text = _zone_fpr(g, capture)
        zb, zb_text = _zone_fpr(b, capture)
        og, og_text = _fpr(g.detector, name)
        ob, ob_text = _fpr(b.detector, name)
        add("Υ4 και Υ4 (H1b)" if variant == H1B else "Υ4",
            "το υβριδικό Gemini έχει μικρότερο FPR από το υβριδικό 4b μέσα στη ζώνη", variant,
            f"μέσα στη ζώνη (BENIGN σε CONFIRM + ESCALATE): Gemini {zg_text} έναντι 4b {zb_text} · συνολικά: "
            f"Gemini {og_text} έναντι 4b {ob_text}",
            f"μέσα στη ζώνη: {_yes(zg < zb)} · συνολικά: {_yes(og < ob)}")

    # Υ1′-Υ3 of 28/10: for H1 since 30/10.
    g1, b1 = _hybrid(r, "gemini-3.8-flash", H1), _hybrid(r, "gemma3:4b", H1)
    fg, fg_text = _fpr(g1.detector, name)
    fb, fb_text = _fpr(b1.detector, name)
    add("Υ1′ (28/10, H1)", "υβριδικό Gemini FPR της τάξης 0,05–0,10, υβριδικό 4b FPR ≥ 0,15", "H1",
        f"Gemini {fg_text}: στο 0,05–0,10† {_yes(0.05 <= fg <= 0.10)} · 4b {fb_text}: ≥ 0,15 {_yes(fb >= 0.15)}",
        _yes(0.05 <= fg <= 0.10 and fb >= 0.15))
    add("Υ2′ (28/10)", "ESCALATE + CONFIRM ~20–30% των παραθύρων, πριν από τη συγχώνευση",
        "router", share_text, f"{_yes(0.20 <= share <= 0.30)} (20–30%†)")
    y3g, _ = _y3(r, g1)
    y3b, _ = _y3(r, b1)
    add("Υ3 (28/10, H1)", "ισχύει για το Gemini, όχι για το 4b", "H1",
        f"Υ3 Gemini H1: {_yes(y3g)} · Υ3 4b H1: {_yes(y3b)} (γραμμές Υ3 πάνω)", _yes(y3g and not y3b))

    # The H1b versions of 30/10.
    g, b = _hybrid(r, "gemini-3.8-flash", H1B), _hybrid(r, "gemma3:4b", H1B)
    fg, fg_text = _fpr(g.detector, name)
    fb, fb_text = _fpr(b.detector, name)
    parts = [f"Gemini {fg_text}: στο 0,03–0,08† {_yes(0.03 <= fg <= 0.08)}",
             f"4b {fb_text}: στο 0,05–0,12† {_yes(0.05 <= fb <= 0.12)}"]
    lower_same = []
    for h_b, h_1 in ((g, g1), (b, b1)):
        f_b, _ = _fpr(h_b.detector, name)
        f_1, f_1_text = _fpr(h_1.detector, name)
        _, _, rc_b = _recall(h_b.detector, name)
        _, _, rc_1 = _recall(h_1.detector, name)
        ok = f_b < f_1 and rc_b == rc_1
        lower_same.append(ok)
        parts.append(f"{h_b.run.name}: H1b < H1 ({f_1_text}) {_yes(f_b < f_1)}, ίδιο recall ({rc_b} / {rc_1}) "
                     f"{_yes(rc_b == rc_1)}")
    add("Υ1′ (H1b)", "υβριδικό Gemini FPR της τάξης 0,03–0,08, υβριδικό 4b της τάξης 0,05–0,12· το H1b έχει "
        "μικρότερο FPR από το H1 του ίδιου μοντέλου με το ίδιο recall", "H1b", " · ".join(parts),
        _yes(0.03 <= fg <= 0.08 and 0.05 <= fb <= 0.12 and all(lower_same)))
    add("Υ2′ (H1b)", "όπως πάνω, ~20–30%. Το H1b δεν αλλάζει τη δρομολόγηση", "router",
        f"{share_text} · ίδια δρομολόγηση στα H1b / H1 (ίδιο αρχείο)", f"{_yes(0.20 <= share <= 0.30)} (20–30%†)")
    y3g, _ = _y3(r, g)
    y3b, _ = _y3(r, b)
    add("Υ3 (H1b)", "ισχύει και για τα δύο μοντέλα", "H1b",
        f"Υ3 Gemini H1b: {_yes(y3g)} · Υ3 4b H1b: {_yes(y3b)} (γραμμές Υ3 πάνω)", _yes(y3g and y3b))
    return lines


# --- tables that only rearrange or add to the pre-registered ones ----------------------------------

def _episodes_by_scenario(r: Eval03Report) -> list[str]:
    shown = [d for d in r.shown.detectors if d.run]
    name = r.capture.name
    lines = ["Each cell: `ttd_s` (windows detected / windows of the episode), or `missed`. The same numbers as T4.",
             "", "| part | episode (scenario) | t_start–t_end | " + " | ".join(d.name for d in shown) + " |",
             "|---|---|---|" + "---|" * len(shown)]
    parts = {p.name: p for p in r.capture.parts}
    from ptyxiaki.eval.parts import episode_part

    for i, label in enumerate(r.scenario_labels):
        reference = shown[0].episodes[name][i]
        cells = []
        for d in shown:
            e = d.episodes[name][i]
            if e.attack_type != reference.attack_type or e.t_start != reference.t_start:
                raise CompareError(f"{d.name}: the episodes are not in manifest order")
            cells.append(f"missed (0/{e.windows})" if e.missed else f"{num(e.ttd_s, 1)} ({e.detected}/{e.windows})")
        part = episode_part(reference, list(parts.values())) or "–"
        lines.append(f"| {part} | {label} | {reference.t_start}–{reference.t_end[11:]} | " + " | ".join(cells) + " |")
    return lines


def _cost_lines(r: Eval03Report) -> list[str]:
    name = r.capture.name
    hybrid = next(h for h in r.dev.hybrids if h.run.name == "hybrid gemini-3.8-flash" and h.variant == H1B)
    h_cost = hybrid.detector.cost[name]
    b = AI_STUDIO_BALANCE
    usage_total = sum(c.cost_usd or 0.0 for c in (h_cost, r.sample_cost, r.llm_gemini_new))
    rows = [("hybrid (step 7)", h_cost, f"{b['before']:.2f} → {b['after_hybrid']:.2f}: "
                                        f"{b['before'] - b['after_hybrid']:.2f}"),
            ("determinism sample (step 9)", r.sample_cost, "with step 10"),
            ("LLM-only, new calls only (step 10)", r.llm_gemini_new,
             f"steps 9 + 10: {b['after_hybrid']:.2f} → {b['after']:.2f}: {b['after_hybrid'] - b['after']:.2f}")]
    lines = ["Gemini cost: `usageMetadata` (at the price of the run date, as in 3B) next to the AI Studio balance the "
             "user read on 2026-11-01 (no file; `AI_STUDIO_BALANCE`). The LLM-only file's 474 reused rows carry the "
             "hybrid run's usage, so they are not counted again here.", "",
             "| Gemini run | calls | p50 ms | p95 ms | mean prompt tokens | mean output tokens | "
             "mean thought tokens | cost from usageMetadata USD | USD per call | AI Studio balance change USD |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for label, c, balance in rows:
        per_call = f"{c.cost_usd / c.calls:.4f}" if c.cost_usd is not None and c.calls else "–"
        lines.append(f"| {label} | {c.calls} | {num(percentile(c.latencies_ms, 50), 0)} | "
                     f"{num(percentile(c.latencies_ms, 95), 0)} | {_mean(c.prompt_tokens)} | {_mean(c.output_tokens)} | "
                     f"{_mean(c.thought_tokens) if c.thought_tokens else '–'} | "
                     f"{'–' if c.cost_usd is None else f'{c.cost_usd:.2f}'} | {per_call} | {balance} |")
    calls = h_cost.calls + r.sample_cost.calls + r.llm_gemini_new.calls
    lines += [f"| total eval-03 | {calls} | | | | | | {usage_total:.2f} | | {b['before']:.2f} → {b['after']:.2f}: "
              f"{b['before'] - b['after']:.2f} |", "",
              f"Step 8 estimate (`detect.hybrid estimate`, as the user reported it): {STEP8_ESTIMATE_PER_CALL} USD per "
              f"call of the hybrid run, {STEP8_ESTIMATE_TOTAL:.2f} USD for steps 9-10 against a balance of "
              f"{b['after_hybrid']:.2f} USD; the user chose to go on, no top-up."]
    return lines


def _posthoc_lines(r: Eval03Report) -> list[str]:
    c_new, c_old = r.llm_gemini_new, r.llm_gemini_reused
    gemini = _by_name(r)["gemini-3.8-flash"]
    whole = gemini.cost[r.capture.name]
    return [
        "Not pre-registered. Nothing here changes a number of T1-T7.",
        "",
        "**P1 — Criteria for words of the hypotheses that carry no number (marked † in the table).** Chosen when "
        "this summary was written, after the results: \"similar recall\" (Υ3) = the 95% Wilson intervals of the two "
        "recalls overlap; \"of the order of a–b\" (Υ1′) and \"~20–30%\" (Υ2′) = the closed range [a, b]; "
        "\"≤ ~10%\" (Υ2) = ≤ 10%; Υ1 \"close to the rules (≤ 0.02)\" = the point FPR ≤ 0.020; Υ4 \"inside the "
        "zone\" = FPR over the truly BENIGN windows the router sent to the LLM (CONFIRM + ESCALATE), after the "
        "filter. Every row also prints the numbers, so another criterion can be read from them. Approved by the user on 2026-11-01, after the results; they stay post-hoc.",
        "",
        "**P2 — The Gemini LLM-only cost split by where the answer came from.** T5 counts every decided row of the "
        "LLM-only file, as in 3B; the reused rows carry the hybrid run's `usageMetadata`.",
        "",
        "| rows of the LLM-only Gemini file | calls | cost from usageMetadata USD |",
        "|---|---|---|",
        f"| new calls of step 10 | {c_new.calls} | {num(c_new.cost_usd, 2)} |",
        f"| reused from the hybrid run (step 7) | {c_old.calls} | {num(c_old.cost_usd, 2)} |",
        f"| all decided rows (the T5 row) | {whole.calls} | {num(whole.cost_usd, 2)} |",
    ]


def _check_lines(r: Eval03Report) -> list[str]:
    name = r.capture.name
    lines = []
    for h in r.dev.hybrids:
        if h.variant != H1B:
            continue
        rows = h.rows[name]
        sent = [row for row in rows if row["llm"] is not None]
        truncated = sum(1 for row in rows if row.get("error") == "truncated")
        rejected = sum(1 for row in rows if row.get("rejected_inconsistent"))
        lines.append(f"- `{h.run.name}`: `detect.hybrid check` pass (E2, frozen zones, the same routes and CLEAR rows "
                     f"as the router and rules now); {len(rows)} rows, {len(sent)} sent to the LLM, "
                     f"{sum(1 for row in sent if row.get('parse_ok') is False)} parse failures, {truncated} truncated, "
                     f"{rejected} answers rejected by H1b (`rejected_inconsistent`).")
    return lines


# --- render --------------------------------------------------------------------------------------

def render(r: Eval03Report) -> str:
    dev, report, shown = r.dev, r.report, r.shown
    draft = ["**DRAFT: built with --allow-uncommitted; not for the thesis.**", ""] if report.draft else []
    suricata_provenance = _provenance(dataclass_replace(report, detectors=r.suricata))[2 + len(report.captures):]
    suricata_report = dataclass_replace(report, detectors=r.suricata)
    determinism = []
    for title, body in r.determinism:
        determinism += [f"### {title}", "", body.replace("\n# ", "\n#### "), ""]
    return "\n".join([
        "# Phase 4A evaluation summary: eval-03, the blind test (spec A6, run list step 11)",
        "",
        *draft,
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"`python -m ptyxiaki.eval compare-eval03`, code `{report.commit}`.",
        "",
        "**Test set (spec H9).** eval-03 is the only blind test, pre-registered under the tag `prereg-eval-03` "
        "(H11): the detectors, the tables T1-T7 and the hypotheses were fixed before the capture. Every analysis "
        "that is not pre-registered is in the section \"Post-hoc\".",
        "",
        "Conventions: as in the 3B and dev summaries (`ptyxiaki.eval.compare`): headline after the shared "
        "evaluation filter, `rate (hits/total) [95% Wilson interval]`, any attack class on an attack window is a "
        "binary TP. One capture, so there is no pooled row.",
        "",
        f"- Zones: `config/hybrid-zones.json`, SHA-256 `{dev.zones_sha256}` (frozen 2026-10-26).",
        "- `hybrid <model>` = H1b, the main hybrid (zone consistency, spec H1b): the real hybrid run (H7, run list "
        "steps 4 and 7). `hybrid <model> H1 (ablation)` = the original H1 from the same file (`alerts` + "
        "`rejected_alerts`).",
        "- `gemma3:4b` / `gemini-3.8-flash` = LLM-only (steps 5 and 10). The Gemini LLM-only run reuses the hybrid "
        "run's answers on the CONFIRM / ESCALATE windows (H13 amendment of 2026-10-28), so on those windows the two "
        "are the same by construction and differ only on the CLEAR windows.",
        f"- `rules-low (H8)` = the rules with thresholds `ssh_bruteforce` min_attempts "
        f"{dev.rules_low['ssh_bruteforce']['min_attempts']}, `http_flood` min_http_rate "
        f"{dev.rules_low['http_flood']['min_http_rate']} (the ESCALATE bounds), no LLM.",
        "- `suricata` = Suricata default (ET Open, HOME_NET [192.168.56.20], engine events excluded); "
        "`suricata-tuned` = ET Open + `local.rules` (E5b). Step 6.",
        "- Gemini: `maxOutputTokens` 2048 (H12), one setting different from eval-01/02.",
        "",
        "## Inputs",
        "",
        *_hybrid_provenance(dev),
        *suricata_provenance,
        "",
        *_check_lines(r),
        "",
        "## T1 — Binary (attack vs BENIGN), after the filter",
        "",
        *_t1(shown, unfiltered=False),
        "",
        "The parse-failure column is for the LLM-only rows; for the hybrid rows see the Inputs lines and T5.",
        "",
        "### T1u — Binary, unfiltered",
        "",
        *_t1(shown, unfiltered=True),
        "",
        "## T2 — Recall per class, after the filter",
        "",
        "Known issue K13: in the LLM-only rows the UDP / ICMP windows of part S still carry the port-80 memory of "
        "the HTTP flood 200 before them; the binary result is not affected.",
        "",
        *_t2(shown, unfiltered=False),
        "",
        "## T3 — FPR per source, after the filter",
        "",
        "BENIGN windows that fired / BENIGN windows of that source. The attacker's row counts only its windows "
        "outside the episodes.",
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
        "### T4s — The episodes by their scenario step",
        "",
        "The T4 numbers again, one line per episode with the rate (HTTP) or the hydra tasks (SSH) of "
        "`scenarios/eval-03.json`.",
        "",
        *_episodes_by_scenario(r),
        "",
        "## T5 — Latency and cost",
        "",
        "LLM-only rows: per decided call, as in 3B (no progress log for eval-03, so no wall-clock). Hybrid rows: "
        "only the calls the router sends (CONFIRM + ESCALATE). Gemini cost from `usageMetadata` at the price in "
        "force on the run date (0.75 input / 3.75 output incl. thoughts / 0.075 cached USD per 1M tokens).",
        "",
        *_hybrid_t5(dev),
        "",
        "The `gemini-3.8-flash` LLM-only row counts every decided row of its file, as in 3B, the 474 rows reused "
        "from the hybrid run included; T5g and Post-hoc P2 count each call once.",
        "",
        "### T5g — Gemini cost on eval-03: usageMetadata and the AI Studio balance",
        "",
        *_cost_lines(r),
        "",
        "## T6 — Routing and LLM load",
        "",
        *_t6(dev),
        "",
        "Cost USD = `usageMetadata`; the AI Studio balance is in T5g.",
        "",
        "### T6b — Hybrid FPR per source, and the client's ESCALATE windows by zone",
        "",
        *_t6b(dev),
        "",
        "## T7 — Per part of eval-03 (Σ = S, Μ = M, Κ = K), after the filter",
        "",
        "`eval/parts.py`, written before the tag. The same predictions as T1-T4, split by part.",
        "",
        *t7_lines(report.captures, shown.detectors, report.client),
        "",
        "## H8 — Hybrid against the rules with the lower threshold (pre-registered), after the filter",
        "",
        "Spec H8: if the hybrid has a lower FPR at a similar recall than `rules-low (H8)`, the LLM adds "
        "discrimination; if not, the hybrid's value is only the early warning. Both outcomes are reported.",
        "",
        *_h8(dev),
        "",
        "## Determinism (H7, H13)",
        "",
        "The reports of run list steps 5 and 9, as written (their file hashes checked against the files now). "
        "Reported as numbers; nothing is corrected.",
        "",
        *determinism,
        "## Hypotheses: prediction / result / holds?",
        "",
        "The predictions are quoted from the spec (section \"Υποθέσεις\" and \"Αναθεωρημένες προβλέψεις μετά το "
        "dev\"). The original Υ1-Υ4 were written for the hybrid before H1b existed, so they are shown for H1b and "
        "for H1. Since 30/10 the Υ1′-Υ3 of 28/10 hold for H1 and the H1b versions for H1b (spec). "
        "† = a criterion chosen after the results (Post-hoc P1).",
        "",
        *hypothesis_lines(r),
        "",
        "## Post-hoc",
        "",
        *_posthoc_lines(r),
        "",
        "## Suricata signatures and their class (E5)",
        "",
        *_suricata_section(suricata_report),
        "## Detail per detector (after the filter)",
        "",
        *_detail(shown),
    ]).rstrip() + "\n"


def write_eval03_report(r: Eval03Report, out: str | Path) -> None:
    out = Path(out)
    os.makedirs(out.parent, exist_ok=True)
    out.write_text(render(r), encoding="utf-8", newline="\n")

