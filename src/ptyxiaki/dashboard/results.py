"""The "Results" page's data (Phase 4B spec D3, D4, T4): the summaries' own builders, nothing re-implemented.

Every number comes from the code that wrote the summaries:

- eval-03: `eval.eval03_summary.build_eval03_report` (T1-T7 of
  `experiments/evaluation-4a-eval03-summary.md`);
- the counts and rates from `eval.compare.binary` on the detector's filtered
  `Scores` (the evaluation filter: whitelist .1/.30, protected .20), the 95%
  intervals from `eval.metrics.wilson_interval`, as `compare.rate` does.

No Streamlit import here, so the tests (spec B1) can check these numbers
against the summary's T1 lines without a browser.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.compare import Binary, Capture, DetectorResult, binary
from ptyxiaki.eval.metrics import wilson_interval

#: The evaluation captures the page offers (spec D4, D7: a fixed list, never a path typed in the page).
CAPTURES = ("eval-03", "eval-01", "eval-02", "a7")
CAPTURE_TITLES = {
    "eval-03": "eval-03 (τελικό, προκαταχωρημένο)",
    "eval-01": "eval-01 (ανάπτυξη)",
    "eval-02": "eval-02 (ανάπτυξη)",
    "a7": "a7 (live επίδειξη, 02/11)",
}

#: The detectors' names in the summaries -> the page's labels.
DETECTOR_TITLES = {
    "rules": "Κανόνες",
    "rules-low (H8)": "Κανόνες, χαμηλά κατώφλια (H8)",
    "gemma3:4b": "LLM gemma3:4b",
    "gemma3:1b": "LLM gemma3:1b",
    "gemini-3.8-flash": "LLM Gemini 3.8 Flash",
    "hybrid gemma3:4b": "Υβριδικό 4b (H1b)",
    "hybrid gemma3:4b H1 (ablation)": "Υβριδικό 4b (H1, ablation)",
    "hybrid gemini-3.8-flash": "Υβριδικό Gemini (H1b)",
    "hybrid gemini-3.8-flash H1 (ablation)": "Υβριδικό Gemini (H1, ablation)",
    "suricata": "Suricata (ET Open)",
    "suricata-tuned": "Suricata tuned",
}

FILTER_NOTE = "Μετά το φίλτρο αξιολόγησης (whitelist .1/.30, protected .20)."


@contextmanager
def quiet_rule_warnings():
    """The rules log one WARNING per filtered window while the builders score them; the page does not need them.

    Only for the duration of the build: the level is put back after, so nothing else in the process changes.
    """
    logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = logger.level
    logger.setLevel(logging.ERROR)
    try:
        yield
    finally:
        logger.setLevel(level)


@dataclass(frozen=True)
class Detectors:
    """One capture's scored detectors, in the summary's row order."""

    capture: Capture
    detectors: dict[str, DetectorResult]  # summary name -> result
    hybrid_rows: dict[str, list[dict]] = field(default_factory=dict)  # hybrid name -> one row per record


def eval03_detectors(require_committed: bool = False) -> Detectors:
    """Every T1 row of the eval-03 summary, from `build_eval03_report` (spec T4).

    `require_committed=False`: the page shows the numbers, it does not certify
    a run; the E2 checks and the frozen zones still apply.
    """
    from ptyxiaki.eval.eval03_summary import build_eval03_report

    with quiet_rule_warnings():
        report = build_eval03_report(require_committed=require_committed)
    capture = report.dev.report.captures[0]
    found: dict[str, DetectorResult] = {}
    for detector in report.dev.report.detectors:
        found[detector.name] = detector
    rows: dict[str, list[dict]] = {}
    for hybrid in report.dev.hybrids:
        found[hybrid.detector.name] = hybrid.detector
        rows[hybrid.detector.name] = hybrid.rows.get(capture.name, [])
    for detector in report.suricata:
        found[detector.name] = detector
    return Detectors(capture, _ordered(found), rows)


def _ordered(found: dict[str, DetectorResult]) -> dict[str, DetectorResult]:
    order = [name for name in DETECTOR_TITLES if name in found] + [name for name in found if name not in DETECTOR_TITLES]
    return {name: found[name] for name in order}


#: The 3B rows the dev summary does not repeat (spec D4: every layout that exists).
DEV_EXTRA_LLM = (("gemma3:1b", "experiments/llm/eval/{capture}.ollama.gemma3-1b.predictions.jsonl"),)
DEV_SURICATA = ("suricata", "suricata-tuned")


def dev_detectors(require_committed: bool = False) -> dict[str, Detectors]:
    """eval-01 and eval-02 with the builders of the A3 dev summary and the 3B summary (spec T4).

    `build_dev_report` gives the rules, H8, the LLM-only 4b / Gemini and the
    hybrids (H1b, H1); `compare.score_llm` / `score_suricata` add gemma3:1b and
    the two Suricata rows of the 3B T1. The sensitivity run is left out (not a layout).
    """
    from ptyxiaki.eval.compare import DEFAULT_SURICATA, score_llm, score_suricata
    from ptyxiaki.eval.hybrid_compare import build_dev_report

    with quiet_rule_warnings():
        dev = build_dev_report(require_committed=require_committed, summary_3b=None)
        captures = dev.report.captures
        found: dict[str, DetectorResult] = {d.name: d for d in dev.report.detectors}
        found.update({name: score_llm(name, template, captures, require_committed)
                      for name, template in DEV_EXTRA_LLM})
        hybrids = [h for h in dev.hybrids if not h.run.sensitivity]
        found.update({h.detector.name: h.detector for h in hybrids})
        found.update({run.name: score_suricata(run, captures) for run in DEFAULT_SURICATA if run.name in DEV_SURICATA})
    ordered = _ordered(found)
    return {c.name: Detectors(c, ordered, {h.detector.name: h.rows.get(c.name, []) for h in hybrids}) for c in captures}


@dataclass(frozen=True)
class Card:
    """The metric cards of one detector on one capture (spec D4)."""

    counts: Binary
    precision_ci: tuple[float, float] | None
    recall_ci: tuple[float, float] | None
    fpr_ci: tuple[float, float] | None


def card(detector: DetectorResult, capture: str) -> Card:
    b = binary(detector.filtered[capture])
    return Card(b, wilson_interval(b.tp, b.tp + b.fp), wilson_interval(b.tp, b.tp + b.fn),
                wilson_interval(b.fp, b.fp + b.tn))


def epoch(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


#: The y order of the timeline: attacker, client, victim, then the rest.
HOST_ORDER = ("192.168.56.10", "192.168.56.40", "192.168.56.20", "192.168.56.30", "192.168.56.1")
#: The sources the evaluation filter leaves out (protected .20, whitelist .30 / .1).
EVAL_FILTERED = ("192.168.56.20", "192.168.56.30", "192.168.56.1")
HOST_ROLES = {"192.168.56.10": "attacker", "192.168.56.40": "client", "192.168.56.20": "victim",
              "192.168.56.30": "defender", "192.168.56.1": "host"}

TRUE_ATTACK, FALSE_ALARM, MISSED = "σωστή επίθεση", "ψευδής συναγερμός", "χαμένη επίθεση (FN)"


def host_label(ip: str) -> str:
    role = HOST_ROLES.get(ip)
    return f"{ip} · {role}" if role else ip


def timeline_rows(capture: Capture, detector: DetectorResult) -> tuple[list[dict], list[dict], list[dict]]:
    """(episodes, attack decisions, parts) of the timeline (spec D4), as plain rows for the chart.

    A decision row is a window the detector called an attack (after the
    filter): `outcome` is TRUE_ATTACK when the window's label is an attack,
    else FALSE_ALARM; an attack window it called BENIGN is a MISSED row (FN,
    drawn as an empty circle). `key` is the record's index, for the click selection.
    """
    scores = detector.filtered[capture.name]
    episodes = [{"host": host_label(e.src_ip), "start": datetime.fromtimestamp(e.t_start, timezone.utc),
                 "end": datetime.fromtimestamp(e.t_end, timezone.utc), "attack_type": e.attack_type}
                for e in capture.episodes]
    decisions = []
    for index, (record, true, pred) in enumerate(zip(capture.records, scores.y_true, scores.y_pred)):
        if pred == BENIGN and true == BENIGN:
            continue
        decisions.append({
            "key": index, "host": host_label(str(record.get("src_ip"))),
            "start": epoch(record["ts"]), "end": epoch(record["window_end"]),
            "predicted": pred, "label": true, "part": record.get("part") or "",
            "outcome": MISSED if pred == BENIGN else TRUE_ATTACK if true != BENIGN else FALSE_ALARM,
        })
    parts = [{"part": p.name, "start": datetime.fromtimestamp(p.t_start, timezone.utc),
              "end": datetime.fromtimestamp(p.t_end, timezone.utc)} for p in capture.parts]
    return episodes, decisions, parts


def host_domain(capture: Capture) -> list[str]:
    seen = {str(record.get("src_ip")) for record in capture.records}
    ordered = [ip for ip in HOST_ORDER if ip in seen] + sorted(seen - set(HOST_ORDER))
    return [host_label(ip) for ip in ordered]


def input_signature(paths: list[str | Path]) -> tuple:
    """The cache key of spec D6: (path, mtime, size) of every input; a missing file is (path, None, None)."""
    key = []
    for path in paths:
        try:
            stat = Path(path).stat()
            key.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            key.append((str(path), None, None))
    return tuple(key)


EVAL03_INPUTS = (
    "data/evaluation/eval-03.labelled.jsonl",
    "data/evaluation/eval-03.manifest.jsonl",
    "config/hybrid-zones.json",
    "experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl",
    "experiments/llm/eval/eval-03.gemini.gemini-3.8-flash.predictions.jsonl",
    "experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl",
    "experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl",
    "experiments/suricata/eval-03/home20/eve-alerts.json.gz",
    "experiments/suricata/eval-03/tuned/eve-alerts.json.gz",
)


DEV_INPUTS = (
    "data/evaluation/eval-01.labelled.jsonl", "data/evaluation/eval-01.manifest.jsonl",
    "data/evaluation/eval-02.labelled.jsonl", "data/evaluation/eval-02.manifest.jsonl",
    "config/hybrid-zones.json",
    *(f"experiments/llm/eval/{c}.{m}.predictions.jsonl" for c in ("eval-01", "eval-02")
      for m in ("ollama.gemma3-4b", "ollama.gemma3-1b", "gemini.gemini-3.8-flash")),
    *(f"experiments/hybrid/dev/{c}.hybrid.{m}.predictions.jsonl" for c in ("eval-01", "eval-02")
      for m in ("ollama.gemma3-4b", "gemini.gemini-3.8-flash")),
    *(f"experiments/suricata/{c}/{v}/eve-alerts.json.gz" for c in ("eval-01", "eval-02") for v in ("home20", "tuned")),
)


# --- Recall–FPR (spec D4, the RQ4 figure) ----------------------------------------------------------------

FAMILIES = {"rules": "Κανόνες", "llm": "LLM μόνο", "hybrid": "Υβριδικό", "suricata": "Suricata"}


def family(name: str) -> str:
    if name.startswith("rules"):
        return "rules"
    if name.startswith("suricata"):
        return "suricata"
    if name.startswith("hybrid"):
        return "hybrid"
    return "llm"


@dataclass(frozen=True)
class Point:
    """One layout on the Recall–FPR plane: the T1 counts, rates and Wilson intervals of the summary."""

    name: str
    title: str
    family: str
    counts: Binary
    recall_ci: tuple[float, float] | None
    fpr_ci: tuple[float, float] | None


def recall_fpr_points(data: Detectors) -> list[Point]:
    out = []
    for name, detector in data.detectors.items():
        if data.capture.name not in detector.filtered:
            continue
        c = card(detector, data.capture.name)
        if c.counts.recall is None or c.counts.fpr is None:
            continue
        out.append(Point(name, DETECTOR_TITLES.get(name, name), family(name), c.counts, c.recall_ci, c.fpr_ci))
    return out


# --- the confusion matrix (spec D4: 7 classes, numbers in the cells) -----------------------------------------

def confusion(detector: DetectorResult, capture: str) -> tuple[list[str], list[list[int]]]:
    """`compare.class_table` on the filtered scores: the summaries' scikit-learn matrix, rows = true, columns = predicted.

    The 7 classes; Suricata adds the column ATTACK_OTHER (an alert with no class of ours), as the summary's detail does.
    """
    from ptyxiaki.eval import CLASSES
    from ptyxiaki.eval.compare import class_table
    from ptyxiaki.eval.suricata import ATTACK_OTHER

    classes = list(CLASSES) + ([ATTACK_OTHER] if detector.kind == "suricata" else [])
    matrix, _ = class_table(detector.filtered[capture], classes)
    return classes, matrix


# --- per-source series: packet rate and the zone values (spec D4) --------------------------------------------

def zones():
    from ptyxiaki.detect.hybrid.zones import load_zones

    return load_zones()


def outcome_of(true: str, pred: str) -> str | None:
    if pred == BENIGN:
        return MISSED if true != BENIGN else None
    return TRUE_ATTACK if true != BENIGN else FALSE_ALARM


def source_series(records: list[dict], ip: str, outcomes: dict[int, str] | None = None) -> list[dict]:
    """One row per window of `ip`: time, packet rate, and every zone value as its rule computes it (`Zone.value`).

    `outcomes`: record index -> TRUE_ATTACK / FALSE_ALARM / MISSED, the marked windows.
    """
    z = zones()
    out = []
    for index, record in enumerate(records):
        if str(record.get("src_ip")) != ip:
            continue
        try:
            start, end = epoch(record["ts"]), epoch(record["window_end"])
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        rate = record.get("features", {}).get("packet_rate")
        row = {"key": index, "t": start + (end - start) / 2, "start": start,
               "packet_rate": float(rate) if isinstance(rate, (int, float)) and not isinstance(rate, bool) else 0.0,
               "outcome": (outcomes or {}).get(index)}
        for name, zone in z.zones.items():
            row[name] = float(zone.value(record))
        out.append(row)
    return out


def decision_outcomes(capture: Capture, detector: DetectorResult) -> dict[int, str]:
    scores = detector.filtered[capture.name]
    found = {}
    for index, (true, pred) in enumerate(zip(scores.y_true, scores.y_pred)):
        o = outcome_of(true, pred)
        if o is not None:
            found[index] = o
    return found


def zone_band(value: float, zone) -> str:
    if value < zone.escalate_min:
        return "κάτω από τις ζώνες"
    if value < zone.threshold:
        return "ESCALATE (στο LLM)"
    if value < zone.confirm_max:
        return "CONFIRM (κανόνας + LLM)"
    return "CLEAR_ATTACK"


# --- «Γιατί;» of one evaluation window (spec D4) -----------------------------------------------------------

#: The window features the card shows, in this order (all numbers; the rest stay in the record).
WHY_FEATURES = ("packet_count", "packet_rate", "syn_count", "syn_ack_ratio", "unique_ports", "new_conns",
                "http_requests", "window_seconds")
ZONE_TITLES = {"ssh_bruteforce": "SSH: ολοκληρωμένες συνδέσεις στη 22 (60 s)", "http_flood": "HTTP: αιτήματα / s"}


@dataclass(frozen=True)
class Why:
    index: int
    src_ip: str
    start: datetime
    part: str
    label: str
    predicted: str
    outcome: str | None
    features: list[tuple[str, str]]  # (name, value as the page writes it)
    zones: list[tuple[str, str, str, str]]  # (rule, value text, band, bounds text)
    decided_by: str
    route: str | None
    confidence: float | None
    reason: str | None  # the LLM's text: untrusted, shown with st.text only (D7)


def number_text(value) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "–"
    return f"{value:.4g}".replace(".", ",")


def _llm_row(detector: DetectorResult, capture: Capture, record: dict) -> dict | None:
    from ptyxiaki.eval.metrics import prediction_key

    check = detector.checks.get(capture.name)
    if check is None:
        return None
    key = prediction_key(record.get("ts"), record.get("window_end"), record.get("src_ip"))
    for row in check.latest:
        if prediction_key(row.get("ts"), row.get("window_end"), row.get("src_ip")) == key:
            return row
    return None


def _confidence(value) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if 0.0 <= number <= 1.0 else None


ROUTE_NAMES = frozenset({"CLEAR_ATTACK", "CONFIRM", "ESCALATE", "CLEAR_BENIGN"})


def why(data: Detectors, name: str, index: int) -> Why | None:
    capture, detector = data.capture, data.detectors[name]
    if not 0 <= index < len(capture.records):
        return None
    record = capture.records[index]
    scores = detector.filtered[capture.name]
    true, pred = scores.y_true[index], scores.y_pred[index]
    features = record.get("features", {})
    shown = [(f, number_text(features.get(f))) for f in WHY_FEATURES if f in features]
    zone_rows = []
    for rule, zone in zones().zones.items():
        value = float(zone.value(record))
        bounds = (f"ESCALATE [{number_text(zone.escalate_min)}, {number_text(zone.threshold)}) · "
                  f"κατώφλι {number_text(zone.threshold)} · CONFIRM ως {number_text(zone.confirm_max)}")
        zone_rows.append((rule, number_text(value), zone_band(value, zone), bounds))
    kind = family(name)
    decided_by = {"rules": "κανόνες", "suricata": "Suricata"}.get(kind, "LLM")
    route = confidence = reason = None
    if kind == "hybrid":
        rows = data.hybrid_rows.get(name) or []
        row = rows[index] if index < len(rows) else None
        if row is not None:
            route = row.get("route") if row.get("route") in ROUTE_NAMES else None
            by = row.get("decided_by")
            decided_by = {"llm": "LLM", "rules": "κανόνες", "rule": "κανόνες"}.get(by, "κανόνες")
            if row.get("rejected_inconsistent") is True:
                decided_by += " · η απάντηση απορρίφθηκε (H1b: κλάση εκτός ζώνης)"
            llm = row.get("llm") if isinstance(row.get("llm"), dict) else {}
            confidence = _confidence(row.get("confidence"))
            if confidence is None:
                confidence = _confidence(llm.get("confidence"))
            reason = llm.get("reason") if isinstance(llm.get("reason"), str) else None
    elif kind == "llm":
        row = _llm_row(detector, capture, record)
        if row is not None:
            confidence = _confidence(row.get("confidence"))
            reason = row.get("reason") if isinstance(row.get("reason"), str) else None
    return Why(index, str(record.get("src_ip")), epoch(record["ts"]), str(record.get("part") or ""), true, pred,
               outcome_of(true, pred), shown, zone_rows, decided_by, route, confidence, reason)


# --- a7: no labels, the T8 numbers (spec T3) --------------------------------------------------------------

A7_RECORDS = Path("data/lab/a7/a7-demo.jsonl")


def a7_records() -> list[dict] | None:
    """The A7 feature records, once the user copies them to data/lab/a7/ (spec T3); None until then."""
    if not A7_RECORDS.exists():
        return None
    from ptyxiaki.eval.t8 import read_lines

    return read_lines(A7_RECORDS)


# --- two layouts on one timeline (spec D4: e.g. the rules above, the hybrid below) ---------------------------

def short_host(ip: str) -> str:
    role = HOST_ROLES.get(ip)
    tail = "." + ip.rsplit(".", 1)[-1]
    return f"{tail} {role}" if role else ip


def compare_rows(capture: Capture, first: tuple[str, DetectorResult], second: tuple[str, DetectorResult]):
    """(episodes, decisions, parts, hosts) of `timeline_rows` for both layouts, the rows named "<layout> · .10 attacker"."""
    seen = {str(record.get("src_ip")) for record in capture.records}
    ips = [ip for ip in HOST_ORDER if ip in seen and ip not in EVAL_FILTERED] + sorted(seen - set(HOST_ORDER))
    hosts, episodes, decisions = [], [], []
    parts: list[dict] = []
    for title, detector in (first, second):
        rename = {host_label(ip): f"{title} · {short_host(ip)}" for ip in ips}
        ep, dec, parts = timeline_rows(capture, detector)
        hosts += [rename[host_label(ip)] for ip in ips]
        episodes += [{**e, "host": rename.get(e["host"], e["host"])} for e in ep]
        decisions += [{**d, "host": rename[d["host"]], "key": f"{title}-{d['key']}"} for d in dec if d["host"] in rename]
        episodes = [e for e in episodes if e["host"] in hosts]
    return episodes, decisions, parts, hosts
