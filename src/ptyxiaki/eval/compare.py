"""Phase 3B spec E4: the comparison tables T1-T5, every metric of E3, one Markdown file.

    python -m ptyxiaki.eval compare [-o experiments/evaluation-3b-summary.md]

Every detector is scored on the same labelled windows with the same functions:
the rules in-process (`run_rules`), each LLM from its predictions file, and
Suricata from its `eve.json` (E5), all through the shared evaluation filter
(3A D10). The headline numbers are after the filter; the unfiltered ones are
reported next to them (T1u-T3u). eval-01 and eval-02 are reported separately
and pooled, where pooled is the sum of the counts of both captures, never an
average of their rates (E3.8). Every recall and FPR carries its counts and a
95% Wilson interval (E3.6).

An LLM predictions file is used only if it passes the E2 check
(`completeness.check_run`); otherwise the command prints the problems and
exits 2 without writing anything. Suricata is optional until E5 has run: a
Suricata row with no eve file for any capture reads "not run".

Suricata rows (spec E5 amendments and E5b, 2026-10-21): each row is one eve
file per capture (plain or gzipped) and whether Suricata's engine/decoder
events ("SURICATA ...") are left out. The default rows are the main row
(HOME_NET = the Victim, engine events excluded), the same run with all alerts,
the /24 run of E5 as first written (all alerts; T1 notes how many of its
alerts are not engine events), and the tuned run of E5b (engine events
excluded, like the main row). Suricata is scored like
every detector in T1-T4 (T2 and T4 count a window only for the right class,
so ATTACK_OTHER never counts there); it has no T5 row.

Conventions fixed here, before any result is seen:

- Binary: an attack prediction of any class on an attack window is a TP (the
  class may be wrong); an attack prediction on a BENIGN window is an FP.
- Per-class P/R/F1 come from scikit-learn with `zero_division=nan`: an
  undefined value prints as "n/a". F1 is undefined only when a class is
  neither true nor predicted; a class that is true but never predicted has
  precision n/a and F1 0.
- Macro-F1 (E3.4) is scikit-learn's macro average over the six attack classes;
  a class with neither support nor predictions in that capture is left out
  (the number of classes averaged is printed).
- FPR per source (E3.3): BENIGN windows of the client, of the Victim, and of
  the attacker (its windows outside episodes are the BENIGN ones).
- Cost (E3.7): latency percentiles are nearest-rank over the decided rows
  (whitelisted sources are never sent); token means are per decided row;
  total time is the sum of every call's latency, retried calls included (the
  wall-clock start and end of each run are in experiments/llm/eval/logs/);
  the Gemini cost sums `usageMetadata` of every row at the price in force on
  the run's date.
- Parse failures (spec E4 addition of 2026-10-21): a decided row whose answer
  did not parse is a fail-open BENIGN (3A D4) and is scored like any BENIGN
  prediction. T1 and T5 show their count, % of the decided rows and cause; T1p
  splits them by source into true BENIGN (a TN by chance) and attack (an FN).
- T3c (added 2026-10-21, after the results were seen; descriptive, no new
  metric): the false positives of T3 split by the class they fired as, and
  T3t: each BENIGN window of the attacker (outside its episodes) with the
  attacker episode that ended last before it and whether it starts in that
  episode's 60 s tail (`episodes.TAIL_SECONDS`, as T4's tail FP).
- Post-hoc sensitivity analysis (spec, "Deviation from E8", 2026-10-21): with
  `sensitivity`, the parse failures of one LLM run are replaced by the rows of
  a re-run of only those rows, and S1-S4 show the run with and without them.
  It never changes T1-T5. The re-run must pass E2 on its subset input and must
  cover exactly the parse failures of the original run.
"""

from __future__ import annotations

import os
import re
import statistics
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from datetime import date, datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support

from ptyxiaki.eval import ATTACK_TYPES, BENIGN, CLASSES
from ptyxiaki.eval.completeness import RunCheck, check_run
from ptyxiaki.eval.episodes import TAIL_SECONDS, EpisodeResult, episode_metrics
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.label import Episode, Part, load_manifest, load_parts
from ptyxiaki.eval.metrics import predictions_from_alerts, wilson_interval
from ptyxiaki.eval.rule_baseline import evaluation_filter, run_rules
from ptyxiaki.eval.suricata import (
    ATTACK_OTHER,
    SuricataAlerts,
    filter_alerts,
    is_engine_event,
    map_alerts,
    read_eve_alerts,
)
from ptyxiaki.eval.timeutil import parse_iso, to_iso

DEFAULT_CAPTURES = ("data/evaluation/eval-01.labelled.jsonl", "data/evaluation/eval-02.labelled.jsonl")
DEFAULT_LLM = (
    ("gemma3:4b", "experiments/llm/eval/{capture}.ollama.gemma3-4b.predictions.jsonl"),
    ("gemma3:1b", "experiments/llm/eval/{capture}.ollama.gemma3-1b.predictions.jsonl"),
    ("gemini-3.8-flash", "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.predictions.jsonl"),
)


@dataclass(frozen=True)
class SuricataRun:
    """One Suricata row: its name, its eve file ({capture} in the path), and the engine-event rule."""

    name: str
    template: str
    exclude_engine_events: bool


DEFAULT_SURICATA = (
    SuricataRun("suricata", "experiments/suricata/{capture}/home20/eve-alerts.json.gz", True),
    SuricataRun("suricata-all-alerts", "experiments/suricata/{capture}/home20/eve-alerts.json.gz", False),
    SuricataRun("suricata-home24", "experiments/suricata/{capture}/home24/eve-alerts.json.gz", False),
    SuricataRun("suricata-tuned", "experiments/suricata/{capture}/tuned/eve-alerts.json.gz", True),
)
DEFAULT_OUT = "experiments/evaluation-3b-summary.md"
DEFAULT_PROGRESS = "experiments/llm/eval/logs/progress.txt"
#: The post-hoc re-run of the Gemini MAX_TOKENS rows at max_output_tokens 2048 (spec, "Deviation from E8"):
#: (detector, re-run predictions, subset input the re-run was made on), {capture} in both paths.
DEFAULT_SENSITIVITY = ("gemini-3.8-flash",
                       "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl",
                       "data/evaluation/maxtok2048-{capture}.jsonl")
DEFAULT_SENSITIVITY_PROGRESS = "experiments/llm/eval/logs/maxtok2048-progress.txt"
POOLED = "pooled"

#: Gemini 3.8 Flash Standard prices, USD per 1M (input, output incl. thoughts, cached input) tokens:
#: introductory until 2026-12-31, doubled from 2027-01-01 (3A spec amendment 22).
GEMINI_PRICES_INTRO = (0.75, 3.75, 0.075)
GEMINI_INTRO_UNTIL = date(2026, 12, 31)


def gemini_prices(day: date) -> tuple[float, float, float]:
    """The Gemini prices in force on `day` (E3.7)."""
    if day <= GEMINI_INTRO_UNTIL:
        return GEMINI_PRICES_INTRO
    return tuple(2 * price for price in GEMINI_PRICES_INTRO)


class CompareError(ValueError):
    """An input the comparison refuses (an incomplete run, a missing file)."""


@dataclass
class Capture:
    name: str
    labelled: Path
    records: list[dict]
    episodes: list[Episode]
    parts: list[Part] = field(default_factory=list)  # the manifest's part lines (eval-03, T7); empty before


@dataclass
class Scores:
    """One detector's per-record predictions on one capture (or the pooled captures)."""

    y_true: list[str]
    y_pred: list[str]
    sources: list[str]
    multi_alert_windows: int = 0


@dataclass
class Cost:
    """E3.7 inputs for one detector on one capture."""

    calls: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    prompt_tokens: list[float] = field(default_factory=list)
    output_tokens: list[float] = field(default_factory=list)
    thought_tokens: list[float] = field(default_factory=list)
    total_latency_ms: float = 0.0
    runs: int | None = None
    cost_usd: float | None = None
    wall_clock_s: float | None = None  # START to END of the run in the progress log, resumes included

    def merge(self, other: Cost) -> Cost:
        def add(a, b):
            return None if a is None and b is None else (a or 0) + (b or 0)
        return Cost(self.calls + other.calls, self.latencies_ms + other.latencies_ms,
                    self.prompt_tokens + other.prompt_tokens, self.output_tokens + other.output_tokens,
                    self.thought_tokens + other.thought_tokens, self.total_latency_ms + other.total_latency_ms,
                    add(self.runs, other.runs), add(self.cost_usd, other.cost_usd),
                    add(self.wall_clock_s, other.wall_clock_s))


@dataclass(frozen=True)
class ParseFailure:
    """A decided LLM row whose answer did not parse, scored as a fail-open BENIGN (3A D4)."""

    source: str
    true_label: str
    cause: str  # the row's error, with Gemini finishReason / Ollama done_reason


@dataclass
class DetectorResult:
    name: str
    kind: str  # rules | llm | suricata
    filtered: dict[str, Scores] = field(default_factory=dict)  # capture name (and POOLED) -> scores
    unfiltered: dict[str, Scores] = field(default_factory=dict)
    episodes: dict[str, list[EpisodeResult]] = field(default_factory=dict)
    cost: dict[str, Cost] = field(default_factory=dict)
    checks: dict[str, RunCheck] = field(default_factory=dict)
    inputs: dict[str, Path] = field(default_factory=dict)
    suricata: dict[str, SuricataAlerts] = field(default_factory=dict)
    parse_failures: dict[str, list[ParseFailure]] = field(default_factory=dict)  # LLM only
    run: bool = True  # False: Suricata not run yet
    note: str = ""  # Suricata: which alerts the row counts


def load_capture(labelled: str | Path, manifest: str | Path | None = None) -> Capture:
    labelled = Path(labelled)
    if manifest is None:
        manifest = labelled.with_name(labelled.name.replace(".labelled.jsonl", ".manifest.jsonl"))
    if not Path(manifest).exists():
        raise CompareError(f"manifest {manifest} not found (needed for the episode table)")
    return Capture(labelled.name.split(".", 1)[0], labelled, read_jsonl(str(labelled)), load_manifest(str(manifest)),
                   load_parts(str(manifest)))


def _scores(records: Sequence[dict], alerts: Sequence[dict], sources: list[str]) -> Scores:
    y_true, y_pred, multi = predictions_from_alerts(records, alerts)
    return Scores(y_true, y_pred, sources, multi)


def _pool(per_capture: dict[str, Scores]) -> Scores:
    pooled = Scores([], [], [], 0)
    for scores in per_capture.values():
        pooled.y_true += scores.y_true
        pooled.y_pred += scores.y_pred
        pooled.sources += scores.sources
        pooled.multi_alert_windows += scores.multi_alert_windows
    return pooled


def _usage_number(usage: dict, *names: str) -> float | None:
    for name in names:
        value = usage.get(name)
        if isinstance(value, (int, float)):
            return float(value)
    return None


def parse_failures(records: Sequence[dict], y_true: Sequence[str], latest: Sequence[dict]) -> list[ParseFailure]:
    """The decided rows of a predictions file that did not parse, with their record's true label."""
    from ptyxiaki.detect.llm.offline import record_key

    truth = {record_key(record): label for record, label in zip(records, y_true)}
    failures = []
    for row in latest:
        if row.get("skipped_filtered") or row.get("transient_error") or row.get("parse_ok") is not False:
            continue
        usage = row.get("usage") or {}
        parts = (row.get("error") or "unparsed", usage.get("finishReason") or usage.get("done_reason"))
        failures.append(ParseFailure(str(row.get("src_ip")), truth.get(record_key(row), BENIGN),
                                     "/".join(str(part) for part in parts if part)))
    return failures


def llm_cost(check: RunCheck) -> Cost:
    """E3.7 for one predictions file (see the module docstring for what is counted)."""
    decided = [row for row in check.latest
               if not row.get("skipped_filtered") and not row.get("transient_error")]
    cost = Cost(calls=len(decided), runs=len(check.runs))
    gemini = check.header.get("backend") == "gemini"
    for row in decided:
        usage = row.get("usage") or {}
        if row.get("latency_ms") is not None:
            cost.latencies_ms.append(float(row["latency_ms"]))
        for target, names in ((cost.prompt_tokens, ("prompt_eval_count", "promptTokenCount")),
                              (cost.output_tokens, ("eval_count", "candidatesTokenCount"))):
            value = _usage_number(usage, *names)
            if value is not None:
                target.append(value)
        if gemini:
            cost.thought_tokens.append(_usage_number(usage, "thoughtsTokenCount") or 0.0)
    cost.total_latency_ms = sum(float(row["latency_ms"]) for row in check.rows if row.get("latency_ms") is not None)
    if gemini:
        created = str(check.header.get("created", ""))[:10]
        day = date.fromisoformat(created) if created else datetime.now(timezone.utc).date()
        price_in, price_out, price_cached = gemini_prices(day)
        prices = (price_in, price_out, price_cached)
        cost.cost_usd = sum(gemini_row_cost(row.get("usage") or {}, prices) for row in check.rows)
    return cost


def gemini_row_cost(usage: dict, prices: tuple[float, float, float]) -> float:
    """USD of one Gemini call from its usageMetadata, at (input, output, cached) prices per 1M tokens."""
    price_in, price_out, price_cached = prices
    prompt = _usage_number(usage, "promptTokenCount") or 0.0
    cached = _usage_number(usage, "cachedContentTokenCount") or 0.0
    output = (_usage_number(usage, "candidatesTokenCount") or 0.0) + (_usage_number(usage, "thoughtsTokenCount") or 0.0)
    return ((prompt - cached) * price_in + cached * price_cached + output * price_out) / 1e6


_PROGRESS_MARK = re.compile(r"^=== (?P<model>\S+) (?P<capture>\S+) (?P<event>START|END) (?P<when>\S+ \S+)\s*$")
_PROGRESS_TIME = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*$")


def run_wall_clock(path: str | Path) -> dict[tuple[str, str], float]:
    """Wall-clock seconds per (model, capture) from `run_llm_eval.sh`'s progress log (E3.7).

    A run is the span from its `=== MODEL CAPTURE START` line to its `END`
    line, all attempts (resumes and the 30 s pauses between them) included. A
    run stopped before its END line (exit 2/3) ends at its last timestamped
    line; when it is restarted, the spans of the same model and capture add up.
    """
    totals: dict[tuple[str, str], float] = {}
    current: tuple[tuple[str, str], datetime] | None = None
    last: datetime | None = None

    def close(end: datetime | None) -> None:
        if current is not None and end is not None:
            key, start = current
            totals[key] = totals.get(key, 0.0) + max(0.0, (end - start).total_seconds())

    with open(path, encoding="utf-8") as handle:
        for line in handle:
            mark = _PROGRESS_MARK.match(line.strip())
            stamp = _PROGRESS_TIME.search(line)
            when = datetime.strptime(stamp.group(1), "%Y-%m-%d %H:%M:%S") if stamp else None
            if mark and mark.group("event") == "START":
                close(last)
                current, last = ((mark.group("model"), mark.group("capture")), when), when
            elif mark:
                close(when)
                current = None
            elif when is not None:
                last = when
    close(last)
    return totals


def _clock(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    whole = round(seconds)
    return f"{whole // 3600}:{whole % 3600 // 60:02d}:{whole % 60:02d}"


def _source_labels(records: Sequence[dict]) -> list[str]:
    return [str(record.get("src_ip")) for record in records]


def score_rules(captures: Sequence[Capture], name: str = "rules", thresholds: dict | None = None) -> DetectorResult:
    result = DetectorResult(name, "rules", note="" if thresholds is None else str(thresholds))
    for capture in captures:
        sources = _source_labels(capture.records)
        timings: list[float] = []
        filtered = run_rules(capture.records, timings_ms=timings, thresholds=thresholds)
        raw = run_rules(capture.records, apply_filter=False, thresholds=thresholds)
        result.filtered[capture.name] = _scores(capture.records, filtered, sources)
        result.unfiltered[capture.name] = _scores(capture.records, raw, sources)
        result.episodes[capture.name] = episode_metrics(capture.episodes, capture.records,
                                                        result.filtered[capture.name].y_pred)
        result.cost[capture.name] = Cost(calls=len(capture.records), latencies_ms=timings,
                                         total_latency_ms=sum(timings))
    return result


def score_llm(name: str, template: str, captures: Sequence[Capture], require_committed: bool = True) -> DetectorResult:
    # Imported here, so the rest of the eval package does not depend on the LLM package.
    from ptyxiaki.detect.llm.detector import prediction_alerts

    result = DetectorResult(name, "llm")
    problems: list[str] = []
    for capture in captures:
        path = Path(template.format(capture=capture.name))
        result.inputs[capture.name] = path
        if not path.exists():
            problems.append(f"{name} {capture.name}: {path} not found")
            continue
        check = check_run(path, capture.labelled, capture.records, require_committed=require_committed)
        result.checks[capture.name] = check
        problems += [f"{name} {capture.name} ({path.name}): {problem}" for problem in check.problems]
        if not check.ok:
            continue
        sources = _source_labels(capture.records)
        result.filtered[capture.name] = _scores(
            capture.records, prediction_alerts(capture.records, check.latest, evaluation_filter()), sources)
        result.unfiltered[capture.name] = _scores(
            capture.records, prediction_alerts(capture.records, check.latest, None), sources)
        result.episodes[capture.name] = episode_metrics(capture.episodes, capture.records,
                                                        result.filtered[capture.name].y_pred)
        result.cost[capture.name] = llm_cost(check)
        result.parse_failures[capture.name] = parse_failures(
            capture.records, result.filtered[capture.name].y_true, check.latest)
    if problems:
        raise CompareError("not a complete run (spec E2):\n  " + "\n  ".join(problems))
    return result


def score_suricata(run: SuricataRun, captures: Sequence[Capture]) -> DetectorResult:
    note = "engine events excluded" if run.exclude_engine_events else "all alerts"
    result = DetectorResult(run.name, "suricata", note=note)
    paths = {capture.name: Path(run.template.format(capture=capture.name)) for capture in captures}
    present = {name for name, path in paths.items() if path.exists()}
    if not present:
        result.run = False
        return result
    if present != set(paths):
        missing = ", ".join(str(path) for name, path in paths.items() if name not in present)
        raise CompareError(f"{run.name}: Suricata eve file missing for some captures: {missing}")
    for capture in captures:
        path = paths[capture.name]
        result.inputs[capture.name] = path
        mapped = map_alerts(capture.records, read_eve_alerts(path), run.exclude_engine_events)
        result.suricata[capture.name] = mapped
        sources = _source_labels(capture.records)
        result.filtered[capture.name] = _scores(capture.records, filter_alerts(mapped.alerts, evaluation_filter()),
                                                sources)
        result.unfiltered[capture.name] = _scores(capture.records, mapped.alerts, sources)
        result.episodes[capture.name] = episode_metrics(capture.episodes, capture.records,
                                                        result.filtered[capture.name].y_pred)
    return result


@dataclass(frozen=True)
class ReplacedRow:
    """One parse failure of the original run and the re-run's answer for it."""

    capture: str
    ts: str
    src_ip: str
    true_label: str
    label_pred: str  # the re-run's answer
    counted: str  # the prediction after the evaluation filter, as scored in S1-S3
    parse_ok: bool


@dataclass
class Sensitivity:
    """The post-hoc sensitivity analysis: one LLM run with its parse failures replaced by a re-run."""

    base: DetectorResult
    replaced: DetectorResult
    rows: list[ReplacedRow]
    checks: dict[str, RunCheck] = field(default_factory=dict)
    inputs: dict[str, tuple[Path, Path]] = field(default_factory=dict)  # capture -> (predictions, subset input)
    cost: dict[str, Cost] = field(default_factory=dict)  # of the re-run alone


def score_sensitivity(base: DetectorResult, template: str, subset_template: str, captures: Sequence[Capture],
                      require_committed: bool = True) -> Sensitivity:
    from ptyxiaki.detect.llm.detector import prediction_alerts
    from ptyxiaki.detect.llm.offline import record_key

    replaced = DetectorResult(f"{base.name} (re-run rows)", "llm")
    result = Sensitivity(base, replaced, [])
    problems: list[str] = []
    for capture in captures:
        path, subset = Path(template.format(capture=capture.name)), Path(subset_template.format(capture=capture.name))
        result.inputs[capture.name] = (path, subset)
        if not path.exists() or not subset.exists():
            problems.append(f"{capture.name}: {path if not path.exists() else subset} not found")
            continue
        check = check_run(path, subset, read_jsonl(str(subset)), require_committed=require_committed)
        result.checks[capture.name] = check
        problems += [f"{capture.name} ({path.name}): {problem}" for problem in check.problems]
        original = base.checks[capture.name].latest
        failed = {record_key(row) for row in original if not row.get("skipped_filtered")
                  and not row.get("transient_error") and row.get("parse_ok") is False}
        rerun = {record_key(row) for row in check.latest}
        if rerun != failed:
            problems.append(f"{capture.name}: the re-run covers {len(rerun)} rows, the original run has "
                            f"{len(failed)} parse failures, {len(rerun ^ failed)} keys differ")
        if problems:
            continue
        by_key = {record_key(row): row for row in original}
        by_key.update({record_key(row): row for row in check.latest})
        latest = list(by_key.values())
        sources = _source_labels(capture.records)
        filtered = _scores(capture.records, prediction_alerts(capture.records, latest, evaluation_filter()), sources)
        replaced.filtered[capture.name] = filtered
        replaced.unfiltered[capture.name] = _scores(
            capture.records, prediction_alerts(capture.records, latest, None), sources)
        replaced.parse_failures[capture.name] = parse_failures(capture.records, filtered.y_true, latest)
        replaced.cost[capture.name] = base.cost[capture.name]  # the same decided rows; _parse_cell needs the count
        result.cost[capture.name] = llm_cost(check)
        index = {record_key(record): i for i, record in enumerate(capture.records)}
        for row in check.latest:
            i = index[record_key(row)]
            result.rows.append(ReplacedRow(capture.name, str(row.get("ts")), str(row.get("src_ip")),
                                           filtered.y_true[i], str(row.get("label_pred", BENIGN)),
                                           filtered.y_pred[i], row.get("parse_ok") is not False))
    if problems:
        raise CompareError("the sensitivity re-run is not usable:\n  " + "\n  ".join(problems))
    add_pooled(replaced)
    replaced.cost[POOLED] = base.cost[POOLED]
    pooled = Cost()
    for cost in result.cost.values():
        pooled = pooled.merge(cost)
    result.cost[POOLED] = pooled
    return result


def add_pooled(result: DetectorResult) -> None:
    if not result.run:
        return
    result.filtered[POOLED] = _pool(result.filtered)
    result.unfiltered[POOLED] = _pool(result.unfiltered)
    if result.cost:
        pooled = Cost()
        for cost in result.cost.values():
            pooled = pooled.merge(cost)
        result.cost[POOLED] = pooled
    if result.parse_failures:
        result.parse_failures[POOLED] = [f for failures in result.parse_failures.values() for f in failures]


# --- metrics on Scores --------------------------------------------------------------------------

@dataclass(frozen=True)
class Binary:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> float | None:
        return 2 * self.tp / (2 * self.tp + self.fp + self.fn) if self.tp + self.fp + self.fn else None

    @property
    def fpr(self) -> float | None:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else None


def binary(scores: Scores) -> Binary:
    tp = fp = fn = tn = 0
    for true, pred in zip(scores.y_true, scores.y_pred):
        attack_true, attack_pred = true != BENIGN, pred != BENIGN
        if attack_true and attack_pred:
            tp += 1
        elif attack_pred:
            fp += 1
        elif attack_true:
            fn += 1
        else:
            tn += 1
    return Binary(tp, fp, fn, tn)


def macro_f1(scores: Scores) -> tuple[float | None, int]:
    """Macro-F1 over the six attack classes and how many classes it averages (module docstring)."""
    present = [name for name in ATTACK_TYPES if name in scores.y_true or name in scores.y_pred]
    if not present:
        return None, 0
    value = f1_score(scores.y_true, scores.y_pred, labels=present, average="macro", zero_division=np.nan)
    return (None if np.isnan(value) else float(value)), len(present)


def class_recall(scores: Scores, name: str) -> tuple[int, int]:
    hits = sum(1 for true, pred in zip(scores.y_true, scores.y_pred) if true == name and pred == name)
    return hits, sum(1 for true in scores.y_true if true == name)


def source_fpr(scores: Scores, source: str | None) -> tuple[int, int]:
    """(benign windows that fired, benign windows) of one source, or of all sources (None)."""
    fired = total = 0
    for true, pred, src in zip(scores.y_true, scores.y_pred, scores.sources):
        if true != BENIGN or (source is not None and src != source):
            continue
        total += 1
        fired += pred != BENIGN
    return fired, total


def class_table(scores: Scores, classes: Sequence[str]) -> tuple[list[list[int]], dict[str, tuple]]:
    """Confusion matrix and per-class (support, P, R, F1) from scikit-learn (E3.1)."""
    matrix = confusion_matrix(scores.y_true, scores.y_pred, labels=list(classes)).tolist()
    precision, recall, f1, support = precision_recall_fscore_support(
        scores.y_true, scores.y_pred, labels=list(classes), zero_division=np.nan)

    def clean(value):
        return None if np.isnan(value) else float(value)

    return matrix, {name: (int(support[i]), clean(precision[i]), clean(recall[i]), clean(f1[i]))
                    for i, name in enumerate(classes)}


# --- formatting ---------------------------------------------------------------------------------

def num(value: float | None, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def rate(hits: int, total: int) -> str:
    """`0.912 (52/57) [0.811, 0.962]`: the rate, its counts and its 95% Wilson interval."""
    interval = wilson_interval(hits, total)
    if interval is None:
        return f"n/a ({hits}/{total})"
    return f"{hits / total:.3f} ({hits}/{total}) [{interval[0]:.3f}, {interval[1]:.3f}]"


def percentile(values: Sequence[float], q: float) -> float | None:
    from ptyxiaki.detect.llm.worker import percentile as nearest_rank

    return nearest_rank(list(values), q)


def _mean(values: Sequence[float]) -> str:
    return num(statistics.fmean(values), 1) if values else "–"


@dataclass
class Report:
    captures: list[Capture]
    detectors: list[DetectorResult]
    victim: str
    client: str
    attacker: str
    commit: str
    draft: bool = False
    sensitivity: Sensitivity | None = None

    @property
    def scopes(self) -> list[str]:
        return [capture.name for capture in self.captures] + [POOLED]

    def by_kind(self, *kinds: str) -> list[DetectorResult]:
        return [d for d in self.detectors if d.kind in kinds]


def _t1(report: Report, unfiltered: bool) -> list[str]:
    lines = ["| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | "
             "macro-F1 (classes) | parse failures (% of decided; cause) |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for detector in report.detectors:
        for scope in report.scopes:
            if not detector.run:
                lines.append(f"| {detector.name} | {scope} | not run | | | | | | | | | |")
                continue
            scores = (detector.unfiltered if unfiltered else detector.filtered)[scope]
            b = binary(scores)
            macro, classes = macro_f1(scores)
            lines.append(f"| {detector.name} | {scope} | {b.tp} | {b.fp} | {b.fn} | {b.tn} | {num(b.precision)} | "
                         f"{rate(b.tp, b.tp + b.fn)} | {num(b.f1)} | {rate(b.fp, b.fp + b.tn)} | "
                         f"{num(macro)} ({classes}) | {_parse_cell(detector, scope)} |")
    return lines


def _parse_cell(detector: DetectorResult, scope: str) -> str:
    """`76 (7.8% of 976 decided; truncated/MAX_TOKENS 76)`; "–" for a detector that does not parse answers."""
    if detector.kind != "llm":
        return "–"
    failures, decided = detector.parse_failures[scope], detector.cost[scope].calls
    share = f"{100 * len(failures) / decided:.1f}%" if decided else "n/a"
    causes = Counter(failure.cause for failure in failures)
    detail = "".join(f"; {cause} {count}" for cause, count in sorted(causes.items()))
    return f"{len(failures)} ({share} of {decided} decided{detail})"


def _t1p(report: Report) -> list[str]:
    groups = [(f"client {report.client}", report.client), (f"Victim {report.victim}", report.victim),
              (f"attacker {report.attacker}", report.attacker)]
    known = {source for _, source in groups}
    detectors = report.by_kind("llm")
    other = any(f.source not in known for d in detectors for f in d.parse_failures[POOLED])
    if other:
        groups.append(("other sources", None))
    lines = ["| detector | capture | " + " | ".join(f"{label}: BENIGN / attack" for label, _ in groups)
             + " | total: BENIGN (TN by fail-open) / attack (lost, FN) | attack classes lost |",
             "|---|---|" + "---|" * (len(groups) + 2)]
    for detector in detectors:
        for scope in report.scopes:
            failures = detector.parse_failures[scope]
            cells = []
            for _, source in groups:
                group = [f for f in failures if (f.source == source if source else f.source not in known)]
                attacks = sum(1 for f in group if f.true_label != BENIGN)
                cells.append(f"{len(group) - attacks} / {attacks}")
            lost = Counter(f.true_label for f in failures if f.true_label != BENIGN)
            classes = ", ".join(f"{name} {lost[name]}" for name in ATTACK_TYPES if lost[name]) or "–"
            lines.append(f"| {detector.name} | {scope} | " + " | ".join(cells) + f" | "
                         f"{len(failures) - sum(lost.values())} / {sum(lost.values())} | {classes} |")
    return lines


def _t2(report: Report, unfiltered: bool) -> list[str]:
    detectors = [d for d in report.detectors if d.run]
    lines = ["| class | capture | " + " | ".join(d.name for d in detectors) + " |",
             "|---|---|" + "---|" * len(detectors)]
    for name in ATTACK_TYPES:
        for scope in report.scopes:
            cells = [rate(*class_recall((d.unfiltered if unfiltered else d.filtered)[scope], name))
                     for d in detectors]
            lines.append(f"| {name} | {scope} | " + " | ".join(cells) + " |")
    return lines


def _t3(report: Report, unfiltered: bool) -> list[str]:
    groups = [(f"client {report.client}", report.client), (f"Victim {report.victim} (replies)", report.victim),
              (f"attacker {report.attacker} outside episodes", report.attacker), ("all BENIGN windows", None)]
    lines = ["| source | capture | " + " | ".join(d.name for d in report.detectors) + " |",
             "|---|---|" + "---|" * len(report.detectors)]
    for label, source in groups:
        for scope in report.scopes:
            cells = [rate(*source_fpr((d.unfiltered if unfiltered else d.filtered)[scope], source)) if d.run
                     else "not run" for d in report.detectors]
            lines.append(f"| {label} | {scope} | " + " | ".join(cells) + " |")
    return lines


def fp_classes(scores: Scores, source: str | None) -> Counter:
    """The BENIGN windows of one source (or of all, None) that fired, counted by the class they fired as."""
    return Counter(pred for true, pred, src in zip(scores.y_true, scores.y_pred, scores.sources)
                   if true == BENIGN and pred != BENIGN and (source is None or src == source))


def _class_counts(counts: Counter) -> str:
    """`HTTP_FLOOD 375, SSH_BRUTEFORCE 30`: most frequent first, ties in class order; "–" for none."""
    order = list(ATTACK_TYPES) + sorted(set(counts) - set(ATTACK_TYPES))
    ranked = sorted(counts, key=lambda name: (-counts[name], order.index(name)))
    return ", ".join(f"{name} {counts[name]}" for name in ranked) or "–"


def _t3c(report: Report) -> list[str]:
    groups = [(f"client {report.client}", report.client), (f"Victim {report.victim} (replies)", report.victim),
              (f"attacker {report.attacker} outside episodes", report.attacker), ("all BENIGN windows", None)]
    lines = ["| source | capture | " + " | ".join(d.name for d in report.detectors) + " |",
             "|---|---|" + "---|" * len(report.detectors)]
    for label, source in groups:
        for scope in report.scopes:
            cells = [_class_counts(fp_classes(d.filtered[scope], source)) if d.run else "not run"
                     for d in report.detectors]
            lines.append(f"| {label} | {scope} | " + " | ".join(cells) + " |")
    return lines


@dataclass(frozen=True)
class AttackerBenignWindow:
    """A BENIGN window of the attacker and the attacker episode that ended last before it starts."""

    capture: str
    index: int  # into the capture's records
    ts: str
    window_end: str
    episode: Episode | None
    after_end_s: float | None  # window start − that episode's t_end

    @property
    def in_tail(self) -> bool:
        return self.after_end_s is not None and 0 < self.after_end_s <= TAIL_SECONDS


def attacker_benign_windows(report: Report) -> list[AttackerBenignWindow]:
    windows = []
    for capture in report.captures:
        for i, record in enumerate(capture.records):
            if record.get("src_ip") != report.attacker or (record.get("label") or BENIGN) != BENIGN:
                continue
            start = parse_iso(record.get("ts"))
            before = [e for e in capture.episodes if e.src_ip == report.attacker and start is not None
                      and e.t_end < start]
            episode = max(before, key=lambda e: e.t_end) if before else None
            windows.append(AttackerBenignWindow(capture.name, i, str(record.get("ts")),
                                                str(record.get("window_end")), episode,
                                                None if episode is None else start - episode.t_end))
    return windows


def _t3t(report: Report) -> list[str]:
    detectors = [d for d in report.detectors if d.run]
    windows = attacker_benign_windows(report)
    lines = ["| capture | window | previous attacker episode (t_end) | s after t_end | in the 60 s tail | "
             + " | ".join(d.name for d in detectors) + " |",
             "|---|---|---|---|---|" + "---|" * len(detectors)]
    for w in windows:
        episode = "none" if w.episode is None else f"{w.episode.attack_type} ({to_iso(w.episode.t_end)})"
        cells = [d.filtered[w.capture].y_pred[w.index] for d in detectors]
        lines.append(f"| {w.capture} | {w.ts}–{w.window_end[11:]} | {episode} | {num(w.after_end_s, 0)} | "
                     f"{'yes' if w.in_tail else 'no'} | " + " | ".join(cells) + " |")
    tail = [w for w in windows if w.in_tail]
    after = Counter(w.episode.attack_type for w in tail)
    lines += ["", f"{len(tail)} of {len(windows)} BENIGN windows of the attacker start within "
              f"{TAIL_SECONDS:.0f} s after the end of one of its episodes"
              + (" (after: " + _class_counts(after) + ")" if tail else "") + "; a fired one is also a tail FP in T4."]
    return lines


def _episode_order(episodes: Sequence[EpisodeResult]) -> list[int]:
    first = {"SSH_BRUTEFORCE": 0, "HTTP_FLOOD": 1}
    return sorted(range(len(episodes)), key=lambda i: (first.get(episodes[i].attack_type, 2), i))


def _t4(report: Report) -> list[str]:
    detectors = [d for d in report.detectors if d.run]
    lines = ["| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first "
             "| tail FP |",
             "|---|---|---|---|---|---|---|---|---|"]
    for capture in report.captures:
        reference = detectors[0].episodes[capture.name]
        for index in _episode_order(reference):
            for detector in detectors:
                r = detector.episodes[capture.name][index]
                episode = f"{r.attack_type} {r.src_ip} {r.t_start}–{r.t_end[11:]}"
                lines.append(f"| {capture.name} | {episode} | {detector.name} | {r.windows} | {r.detected} | "
                             f"{rate(r.detected, r.windows)} | {num(r.ttd_s, 1)} | "
                             f"{'n/a' if r.windows_before_first is None else r.windows_before_first} | {r.tail_fp} |")
    lines += ["", "Per attack type (pooled = the episodes of both captures):", "",
              "| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |",
              "|---|---|---|---|---|---|---|"]
    order = sorted(ATTACK_TYPES, key=lambda name: ({"SSH_BRUTEFORCE": 0, "HTTP_FLOOD": 1}.get(name, 2),
                                                   ATTACK_TYPES.index(name)))
    for name in order:
        for scope in report.scopes:
            for detector in detectors:
                names = [c.name for c in report.captures] if scope == POOLED else [scope]
                group = [r for n in names for r in detector.episodes[n] if r.attack_type == name]
                if not group:
                    continue
                ttds = [r.ttd_s for r in group if r.ttd_s is not None]
                lines.append(f"| {name} | {scope} | {detector.name} | {len(group)} | "
                             f"{num(statistics.median(ttds) if ttds else None, 1)} | "
                             f"{sum(1 for r in group if r.missed)} | {sum(r.tail_fp for r in group)} |")
    return lines


def _t5(report: Report) -> list[str]:
    lines = ["| detector | capture | calls | parse failures (% of decided; cause) | p50 ms | p95 ms | "
             "mean prompt tokens | mean output tokens | mean thought tokens | total latency (s) | "
             "wall-clock (h:mm:ss) | runs | cost USD |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for detector in report.by_kind("rules", "llm"):
        digits = 3 if detector.kind == "rules" else 0
        for scope in report.scopes:
            c = detector.cost[scope]
            thought = _mean(c.thought_tokens) if detector.kind == "llm" and c.thought_tokens else "–"
            lines.append(f"| {detector.name} | {scope} | {c.calls} | {_parse_cell(detector, scope)} | "
                         f"{num(percentile(c.latencies_ms, 50), digits)} | "
                         f"{num(percentile(c.latencies_ms, 95), digits)} | {_mean(c.prompt_tokens)} | "
                         f"{_mean(c.output_tokens)} | {thought} | {c.total_latency_ms / 1000:.1f} | "
                         f"{'–' if detector.kind == 'rules' else _clock(c.wall_clock_s)} | "
                         f"{'–' if c.runs is None else c.runs} | "
                         f"{'–' if c.cost_usd is None else f'{c.cost_usd:.2f}'} |")
    return lines


def _detail(report: Report) -> list[str]:
    lines: list[str] = []
    for detector in report.detectors:
        if not detector.run:
            continue
        classes = list(CLASSES) + ([ATTACK_OTHER] if detector.kind == "suricata" else [])
        for scope in report.scopes:
            scores = detector.filtered[scope]
            matrix, per_class = class_table(scores, classes)
            accuracy = sum(t == p for t, p in zip(scores.y_true, scores.y_pred)) / len(scores.y_true)
            lines += [f"### {detector.name}, {scope}", "",
                      f"Windows: {len(scores.y_true)} | accuracy (secondary): {accuracy:.3f} | "
                      f"windows with >1 alert: {scores.multi_alert_windows}", "",
                      "| class | support | precision | recall | F1 |", "|---|---|---|---|---|"]
            for name in classes:
                support, precision, recall, f1 = per_class[name]
                lines.append(f"| {name} | {support} | {num(precision)} | {num(recall)} | {num(f1)} |")
            lines += ["", "| true \\ pred | " + " | ".join(classes) + " |", "|" + "---|" * (len(classes) + 1)]
            for i, name in enumerate(classes):
                lines.append(f"| {name} | " + " | ".join(str(v) for v in matrix[i]) + " |")
            lines.append("")
    return lines


def _without_engine_events(report: Report) -> list[str]:
    """For each all-alerts Suricata row: how many of its alerts are not engine events, per capture."""
    lines = []
    for detector in report.by_kind("suricata"):
        if not detector.run or detector.note != "all alerts":
            continue
        counts = {capture.name: sum(count for (signature, _, _), count
                                    in detector.suricata[capture.name].signatures.items()
                                    if not is_engine_event(signature))
                  for capture in report.captures}
        per_capture = ", ".join(f"{name} {count}" for name, count in counts.items())
        lines.append(f"`{detector.name}` without engine events: {sum(counts.values())} alerts ({per_capture}).")
    return lines


def _suricata_section(report: Report) -> list[str]:
    detectors = report.by_kind("suricata")
    if not any(d.run for d in detectors):
        return ["Suricata has not run yet (E5): no eve.json, so its columns read \"not run\".", ""]
    lines = ["Every row lists all its signatures. In a row that excludes engine/decoder events (signature starting "
             "with \"SURICATA \") they are counted here but never mapped to a window (spec E5 amendment of "
             "2026-10-21). Windows = distinct windows the signature's alerts were mapped to, before the filter.", ""]
    for detector in detectors:
        lines += [f"### {detector.name} ({detector.note})", ""]
        if not detector.run:
            lines += ["Not run.", ""]
            continue
        lines += ["| capture | signature | category | class | alerts | windows |", "|---|---|---|---|---|---|"]
        for capture in report.captures:
            mapped = detector.suricata[capture.name]
            for key, count in sorted(mapped.signatures.items(), key=lambda kv: (-kv[1], kv[0])):
                signature, category, name = key
                shown = f"excluded (engine event; {name})" if mapped.excluded[key] else name
                lines.append(f"| {capture.name} | {signature} | {category} | {shown} | {count} | "
                             f"{len(mapped.windows[key])} |")
            lines.append(f"| {capture.name} | (unmatched: no record of the alert's src_ip contains its timestamp) "
                         f"| | | {mapped.unmatched} | |")
        lines.append("")
    return lines


def _provenance(report: Report) -> list[str]:
    from ptyxiaki.detect.llm.offline import file_sha256

    lines = ["| detector | capture | input | SHA-256 | model / options | E2 |", "|---|---|---|---|---|---|"]
    for capture in report.captures:
        lines.append(f"| labels | {capture.name} | `{capture.labelled.as_posix()}` | "
                     f"`{file_sha256(capture.labelled)[:12]}` | {len(capture.records)} records, "
                     f"{len(capture.episodes)} episodes | – |")
    for detector in report.detectors:
        for capture in report.captures:
            if detector.kind == "rules":
                lines.append(f"| rules | {capture.name} | in-process `run_rules` | – | cooldown 0, min_conf 0.5, "
                             f"filter of 3A D10 | – |")
            elif not detector.run:
                lines.append(f"| {detector.name} | {capture.name} | not run | | | |")
            else:
                path = detector.inputs[capture.name]
                check = detector.checks.get(capture.name)
                if check is None:
                    digest = f"`{file_sha256(path)[:12]}`" if path.exists() else "missing"
                    lines.append(f"| {detector.name} | {capture.name} | `{path.as_posix()}` | {digest} | "
                                 f"{detector.note} | |")
                    continue
                header, counts = check.header, check.counts
                options = header.get("options") or {}
                shown = ", ".join(f"{k} {options[k]}" for k in ("temperature", "seed", "num_ctx", "num_predict",
                                                               "max_output_tokens", "thinking_config")
                                  if options.get(k) is not None)
                lines.append(
                    f"| {detector.name} | {capture.name} | `{path.as_posix()}` | `{file_sha256(path)[:12]}` | "
                    f"{header.get('model')}, prompt `{str(header.get('prompt_hash'))[:12]}`, {shown} | "
                    f"pass: {counts['rows']}/{counts['records']} rows, decided {counts['decided']}, skipped "
                    f"{counts['skipped_filtered']}, parse failures {counts['parse_failures']}, transient "
                    f"{counts['transient_error']}, http_400 {counts['http_400']}, runs {counts['runs']} |")
    return lines


def _sensitivity_section(report: Report) -> list[str]:
    from ptyxiaki.detect.llm.offline import file_sha256

    s = report.sensitivity
    if s is None:
        return []
    pair = dataclass_replace(report, detectors=[s.base, s.replaced])
    rows = s.rows
    lines = [
        "## Post-hoc sensitivity analysis: parse failures re-run (deviation from E8)",
        "",
        (f"**Post-hoc, deviation from E8; not a headline result.** Approved 2026-10-21 after the results were seen "
        f"(spec, \"Deviation from E8\"). The {len(rows)} `{s.base.name}` rows that failed to parse (finishReason "
        "MAX_TOKENS at max_output_tokens 512) were re-run once with max_output_tokens 2048; prompt, thinking, "
        f"temperature 0 and seed 42 the same. `{s.base.name}` = the original run, as in T1-T5; "
        f"`{s.replaced.name}` = the same run with those rows replaced by the re-run's answers. Every other row and "
        "every table above are unchanged. Gemini is not fully deterministic at temperature 0, so a changed answer "
        "is not attributed to the cap alone. Added in summary v1.1."),
        "",
        "| capture | re-run input | SHA-256 | predictions | SHA-256 | options | E2 (on the subset) |",
        "|---|---|---|---|---|---|---|",
    ]
    for capture in report.captures:
        path, subset = s.inputs[capture.name]
        check = s.checks[capture.name]
        options, counts = check.header.get("options") or {}, check.counts
        lines.append(f"| {capture.name} | `{subset.as_posix()}` | `{file_sha256(subset)[:12]}` | `{path.as_posix()}` | "
                     f"`{file_sha256(path)[:12]}` | max_output_tokens {options.get('max_output_tokens')}, "
                     f"prompt `{str(check.header.get('prompt_hash'))[:12]}` | pass: {counts['rows']}/"
                     f"{counts['records']} rows, parse failures {counts['parse_failures']}, transient "
                     f"{counts['transient_error']}, http_400 {counts['http_400']}, runs {counts['runs']} |")
    lines += ["", "### S1 — Binary, after the filter (as T1)", "", *_t1(pair, unfiltered=False), "",
              "### S2 — Recall per class, after the filter (as T2)", "", *_t2(pair, unfiltered=False), "",
              "### S3 — FPR per source, after the filter (as T3)", "", *_t3(pair, unfiltered=False), "",
              "### S4 — The re-run rows by true label and re-run answer", "",
              "Answer = the re-run's label; counted = the prediction after the evaluation filter, as in S1-S3.", ""]
    answers = sorted({row.label_pred for row in rows}, key=lambda name: (name != BENIGN, name))
    lines += ["| capture | true label | rows | " + " | ".join(f"answer {name}" for name in answers)
              + " | still unparsed |", "|---|---|---|" + "---|" * (len(answers) + 1)]
    for scope in report.scopes:
        group = [row for row in rows if scope == POOLED or row.capture == scope]
        for true in sorted({row.true_label for row in group}, key=lambda name: (name != BENIGN, name)):
            cell = [row for row in group if row.true_label == true]
            counts = Counter(row.label_pred for row in cell)
            lines.append(f"| {scope} | {true} | {len(cell)} | " + " | ".join(str(counts[name]) for name in answers)
                         + f" | {sum(1 for row in cell if not row.parse_ok)} |")
    attacks = [row for row in rows if row.label_pred != BENIGN]
    lines += ["", f"Re-run rows answered as an attack: {len(attacks)} of {len(rows)}.", ""]
    if attacks:
        lines += ["| capture | ts | src_ip | true label | answer | counted after the filter | outcome |",
                  "|---|---|---|---|---|---|---|"]
        for row in sorted(attacks, key=lambda r: (r.capture, r.ts, r.src_ip)):
            if row.counted == BENIGN:
                outcome = "dropped by the filter"
            elif row.true_label == BENIGN:
                outcome = "FP"
            else:
                outcome = "TP, class " + ("right" if row.counted == row.true_label else "wrong")
            lines.append(f"| {row.capture} | {row.ts} | {row.src_ip} | {row.true_label} | {row.label_pred} | "
                         f"{row.counted} | {outcome} |")
        lines.append("")
    lines += ["Cost of the re-run alone (not in T5):", "",
              ("| capture | calls | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens "
               "| wall-clock (h:mm:ss) | cost USD |"), "|---|---|---|---|---|---|---|---|---|"]
    for scope in report.scopes:
        c = s.cost[scope]
        lines.append(f"| {scope} | {c.calls} | {num(percentile(c.latencies_ms, 50), 0)} | "
                     f"{num(percentile(c.latencies_ms, 95), 0)} | {_mean(c.prompt_tokens)} | "
                     f"{_mean(c.output_tokens)} | {_mean(c.thought_tokens)} | {_clock(c.wall_clock_s)} | "
                     f"{'–' if c.cost_usd is None else f'{c.cost_usd:.2f}'} |")
    return lines + [""]


def render(report: Report) -> str:
    lines = ["# Phase 3B evaluation summary (spec E4)", ""]
    if report.draft:
        lines += ["**DRAFT: built with --allow-uncommitted; not for the thesis (spec E2 needs committed runs).**", ""]
    lines += [
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by "
        f"`python -m ptyxiaki.eval compare`, code `{report.commit}`. Every number in the thesis comes from "
        "this file.",
        "",
        "Conventions (fixed before any result was seen; module docstring of `ptyxiaki.eval.compare`):",
        "",
        "- Headline = after the shared evaluation filter (3A D10: cooldown 0, min_conf 0.5, whitelist "
        "{.1, .30}, protected {.20} drops only port_scan/icmp_flood). Unfiltered tables T1u-T3u follow.",
        "- Rates print as `rate (hits/total) [95% Wilson interval]`. `pooled` = the sum of both captures' "
        "counts, not an average of rates.",
        "- Binary: attack = any of the six classes (Suricata: also ATTACK_OTHER). A TP may have the wrong class.",
        "- Suricata rows (spec E5 amendments of 2026-10-21): `suricata` = HOME_NET [192.168.56.20] with engine/decoder "
        "events (\"SURICATA ...\") excluded, the main row; `suricata-all-alerts` = the same run, every alert; "
        "`suricata-home24` = HOME_NET [192.168.56.0/24] as E5 was first written, every alert (for transparency); "
        "`suricata-tuned` = E5b, ET Open + local.rules, HOME_NET [192.168.56.20], engine events excluded, the "
        "local port scan (sid 1000001) counted for its dest_ip. "
        "Same windows, filter and metrics as every detector; in T2 and T4 only a mapped class counts.",
        "- Macro-F1 = scikit-learn macro F1 over the attack classes present (true or predicted) in that scope; "
        "the number of classes averaged is in brackets.",
        "",
        "## Inputs",
        "",
        *_provenance(report),
        "",
        "## T1 — Binary (attack vs BENIGN), after the filter",
        "",
        *_t1(report, unfiltered=False),
        "",
        "Parse failures count as BENIGN (fail-open, 3A D4); see the parse-failure table (T1p) for their effect.",
        *[line for note in _without_engine_events(report) for line in ("", note)],
        "",
        "### T1p — Parse failures by true label and source",
        "",
        "Each cell: parse failures whose window was truly BENIGN (fail-open scored them correct by chance, as TN) "
        "/ truly an attack (an attack lost, scored as FN). Only decided rows can fail (whitelisted sources are "
        "never sent).",
        "",
        *_t1p(report),
        "",
        "### T1u — Binary, unfiltered",
        "",
        *_t1(report, unfiltered=True),
        "",
        "Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.",
        "",
        "## T2 — Recall per class, after the filter",
        "",
        *_t2(report, unfiltered=False),
        "",
        "### T2u — Recall per class, unfiltered",
        "",
        *_t2(report, unfiltered=True),
        "",
        "Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.",
        "",
        "## T3 — FPR per source, after the filter",
        "",
        "BENIGN windows that fired / BENIGN windows of that source.",
        "",
        *_t3(report, unfiltered=False),
        "",
        "### T3c — False positives per source by the class they fired as, after the filter",
        "",
        ("The FP of T3 (BENIGN windows that fired), split by predicted class. Added after the results were seen "
         "(descriptive; it changes no number of T1-T5)."),
        "",
        *_t3c(report),
        "",
        "### T3t — The attacker's BENIGN windows and the episode before them",
        "",
        ("Each BENIGN window of the attacker (outside its episodes), the attacker episode that ended last before "
         "the window starts, and what each detector predicted (after the filter)."),
        "",
        *_t3t(report),
        "",
        "### T3u — FPR per source, unfiltered",
        "",
        *_t3(report, unfiltered=True),
        "",
        "Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.",
        "",
        "## T4 — Episodes (3A D11), after the filter",
        "",
        "Traffic time; `ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source "
        "predicted as an attack within 60 s after `t_end`. SSH and HTTP episodes first.",
        "",
        *_t4(report),
        "",
        "## T5 — Latency and cost (RQ3)",
        "",
        "LLM: per decided call (whitelisted sources are never sent). Rules: in-process engine + filter time per "
        "record on this machine. Total latency = sum of every call's latency, retries included. Wall-clock = START "
        "to END of each run in `experiments/llm/eval/logs/progress.txt`, resumes and pauses included (pooled = "
        "the sum). Gemini cost from `usageMetadata` at the price in force on the "
        "run date (USD per 1M tokens: 0.75 input / 3.75 output incl. thoughts / 0.075 cached, introductory until "
        "2026-12-31); the warm-up probe of each run is not in the rows.",
        "",
        *_t5(report),
        "",
        *_sensitivity_section(report),
        "## Suricata signatures and their class (E5)",
        "",
        *_suricata_section(report),
        "## Detail per detector (E3.1, after the filter)",
        "",
        *_detail(report),
    ]
    return "\n".join(lines).rstrip() + "\n"


def build_report(captures: Sequence[str | Path], llm: Sequence[tuple[str, str]], suricata: Sequence[SuricataRun],
                 victim: str, client: str, attacker: str, require_committed: bool = True,
                 progress_log: str | Path | None = DEFAULT_PROGRESS,
                 sensitivity: tuple[str, str, str] | None = None,
                 sensitivity_progress_log: str | Path | None = DEFAULT_SENSITIVITY_PROGRESS) -> Report:
    from ptyxiaki.detect.llm.offline import code_commit

    loaded = [load_capture(path) for path in captures]
    detectors = [score_rules(loaded)]
    problems: list[str] = []
    for name, template in llm:
        try:
            detectors.append(score_llm(name, template, loaded, require_committed))
        except CompareError as exc:
            problems.append(str(exc))
    if problems:
        raise CompareError("\n".join(problems))
    clock = run_wall_clock(progress_log) if progress_log and Path(progress_log).exists() else {}
    for detector in detectors:
        for name, check in detector.checks.items():
            detector.cost[name].wall_clock_s = clock.get((str(check.header.get("model")), name))
    detectors += [score_suricata(run, loaded) for run in suricata]
    for detector in detectors:
        add_pooled(detector)
    analysis = None
    if sensitivity:
        name, template, subset_template = sensitivity
        base = next((d for d in detectors if d.kind == "llm" and d.name == name), None)
        if base is None:
            raise CompareError(f"sensitivity analysis of {name}: no such LLM run in the comparison")
        analysis = score_sensitivity(base, template, subset_template, loaded, require_committed)
        clock = (run_wall_clock(sensitivity_progress_log)
                 if sensitivity_progress_log and Path(sensitivity_progress_log).exists() else {})
        # run_maxtok2048.sh marks its runs "=== maxtok2048 eval-0N START/END".
        spans = [clock.get(("maxtok2048", n)) for n in analysis.checks]
        for n, span in zip(analysis.checks, spans):
            analysis.cost[n].wall_clock_s = span
        analysis.cost[POOLED].wall_clock_s = sum(spans) if all(x is not None for x in spans) else None
    return Report(loaded, detectors, victim, client, attacker, code_commit(), draft=not require_committed,
                  sensitivity=analysis)


def write_report(report: Report, out: str | Path) -> None:
    out = Path(out)
    os.makedirs(out.parent, exist_ok=True)
    out.write_text(render(report), encoding="utf-8")
