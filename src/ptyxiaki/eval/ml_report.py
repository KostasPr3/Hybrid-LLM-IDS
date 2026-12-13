"""Phase 5A reports: the development check on eval-01/02 (M6, acceptance A2) and the final training (M8).

    python -m ptyxiaki.eval ml-dev   [-o experiments/evaluation-5a-ml-dev.md]
    python -m ptyxiaki.eval ml-train [--out-dir experiments/ml]

`ml-dev` trains each model on one of eval-01/02 and tests it on the other (leave-one-capture-out), and
writes the T1-T4 tables of the 3B summary for them, next to the rules on the same windows, plus the cost
(M10) and what the models looked at (M11). It never reads eval-03.

`ml-train` trains the two final models on eval-01 + eval-02 together (M1) and writes them with a
manifest of SHA-256 hashes (training files, model files) and library versions. The freeze of M8 takes
these hashes; until then no capture outside eval-01/02 can be predicted (`ml_baseline.check_frozen`).

Conventions are those of the 3B summary (`ptyxiaki.eval.compare`): the headline is after the shared
evaluation filter, `rate (hits/total) [95% Wilson interval]`, pooled = summed counts, and any attack class
on an attack window is a binary TP. In the development tables, the eval-02 column of an ML model is the
model trained on eval-01, and the reverse; pooled sums the two held-out captures.
"""

from __future__ import annotations

import json
import platform
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.compare import (
    DEFAULT_CAPTURES,
    Capture,
    Cost,
    DetectorResult,
    Report,
    _scores,
    _source_labels,
    _t1,
    _t2,
    _t3,
    _t4,
    add_pooled,
    load_capture,
    num,
    percentile,
    score_rules,
)
from ptyxiaki.eval.episodes import episode_metrics

DEFAULT_DEV_OUT = "experiments/evaluation-5a-ml-dev.md"
DEFAULT_MODEL_DIR = "experiments/ml"
TOP = 10


def versions() -> dict[str, str]:
    import numpy
    import sklearn
    import xgboost

    return {"python": platform.python_version(), "numpy": numpy.__version__, "scikit-learn": sklearn.__version__,
            "xgboost": xgboost.__version__}


def load_training_captures(paths: Sequence[str | Path] = DEFAULT_CAPTURES) -> list[Capture]:
    ml.check_training_captures([ml.capture_name(path) for path in paths])
    return [load_capture(path) for path in paths]


# --- ml-dev (M6, A2) ----------------------------------------------------------------------------

@dataclass
class DevModel:
    name: str
    folds: list[ml.Fold]
    detector: DetectorResult


def dev_detector(name: str, captures: Sequence[Capture], folds: Sequence[ml.Fold]) -> DetectorResult:
    result = DetectorResult(f"{ml.MODEL_LABELS[name]} (LOCO)", "ml")
    by_name = {capture.name: capture for capture in captures}
    for fold in folds:
        capture = by_name[fold.test]
        sources = _source_labels(capture.records)
        result.filtered[capture.name] = _scores(capture.records, fold.filtered, sources)
        result.unfiltered[capture.name] = _scores(capture.records, fold.unfiltered, sources)
        result.episodes[capture.name] = episode_metrics(capture.episodes, capture.records,
                                                        result.filtered[capture.name].y_pred)
        result.cost[capture.name] = Cost(calls=len(capture.records), latencies_ms=list(fold.timings_ms),
                                         total_latency_ms=sum(fold.timings_ms))
    add_pooled(result)
    return result


@dataclass
class DevReport:
    report: Report
    models: list[DevModel]
    inputs: dict[str, str]  # capture -> SHA-256 of its labelled file
    versions: dict[str, str]


def build_dev_report(paths: Sequence[str | Path] = DEFAULT_CAPTURES, victim: str = "192.168.56.20",
                     client: str = "192.168.56.40", attacker: str = "192.168.56.10") -> DevReport:
    from ptyxiaki.detect.llm.offline import code_commit, file_sha256

    captures = load_training_captures(paths)
    rules = score_rules(captures)
    add_pooled(rules)
    models = []
    for name in ml.MODEL_NAMES:
        folds = ml.leave_one_capture_out(name, {capture.name: capture.records for capture in captures})
        models.append(DevModel(name, folds, dev_detector(name, captures, folds)))
    report = Report(captures, [rules, *(m.detector for m in models)], victim, client, attacker, code_commit())
    return DevReport(report, models, {c.name: file_sha256(c.labelled) for c in captures}, versions())


def _cost_table(dev: DevReport) -> list[str]:
    lines = [("| detector | test capture (trained on) | windows | train s | model size KiB | p50 ms/window | "
             "p95 ms/window |"), "|---|---|---|---|---|---|---|"]
    rules = dev.report.detectors[0]
    for capture in dev.report.captures:
        cost = rules.cost[capture.name]
        lines.append(f"| rules | {capture.name} | {cost.calls} | – | – | {num(percentile(cost.latencies_ms, 50))} | "
                     f"{num(percentile(cost.latencies_ms, 95))} |")
    for model in dev.models:
        for fold in model.folds:
            lines.append(f"| {ml.MODEL_LABELS[model.name]} | {fold.test} ({', '.join(fold.model.trained_on)}) | "
                         f"{len(fold.timings_ms)} | {fold.model.train_seconds:.2f} | {fold.size_bytes / 1024:.0f} | "
                         f"{num(percentile(fold.timings_ms, 50))} | {num(percentile(fold.timings_ms, 95))} |")
    return lines


def _importance_tables(dev: DevReport) -> list[str]:
    lines: list[str] = []
    for model in dev.models:
        label = ml.MODEL_LABELS[model.name]
        impurity = {fold.test: ml.impurity_scores(fold.model) for fold in model.folds}
        perm = {column: statistics.fmean(fold.permutation[column][0] for fold in model.folds)
                for column in ml.FEATURE_COLUMNS}
        kind = "total gain, normalised" if model.name == "xgb" else "mean decrease in impurity"
        lines += [f"**{label}: {kind}** (from the model of each fold; the column names the held-out capture)", "",
                  "| rank | " + " | ".join(f"trained on {fold.model.trained_on[0]}" for fold in model.folds) + " |",
                  "|---|" + "---|" * len(model.folds)]
        ranked = {test: sorted(scores, key=lambda c: (-scores[c], ml.FEATURE_COLUMNS.index(c)))
                  for test, scores in impurity.items()}
        for rank in range(TOP):
            cells = [f"`{ranked[f.test][rank]}` {impurity[f.test][ranked[f.test][rank]]:.3f}" for f in model.folds]
            lines.append(f"| {rank + 1} | " + " | ".join(cells) + " |")
        lines += ["", (f"**{label}: permutation importance** (drop in seven-class macro-F1 on the held-out capture, "
                  "no filter, 10 repeats; mean over the two folds, then each fold)"), "",
                  "| rank | feature | mean | " + " | ".join(f"held out {f.test}" for f in model.folds) + " |",
                  "|---|---|---|" + "---|" * len(model.folds)]
        order = sorted(perm, key=lambda c: (-perm[c], ml.FEATURE_COLUMNS.index(c)))
        for rank, column in enumerate(order[:TOP]):
            cells = [f"{f.permutation[column][0]:.3f} ± {f.permutation[column][1]:.3f}" for f in model.folds]
            lines.append(f"| {rank + 1} | `{column}` | {perm[column]:.3f} | " + " | ".join(cells) + " |")
        lines.append("")
    return lines


def render_dev(dev: DevReport) -> str:
    report = dev.report
    inputs = "\n".join(f"- `{c.labelled.as_posix()}`: {len(c.records)} windows, {len(c.episodes)} episodes, "
                       f"SHA-256 `{dev.inputs[c.name]}`" for c in report.captures)
    columns = ", ".join(f"`{c}`" for c in ml.FEATURE_COLUMNS)
    versions_line = ", ".join(f"{k} {v}" for k, v in dev.versions.items())
    return "\n".join([
        "# Phase 5A development check: ML baseline, leave-one-capture-out on eval-01/02 (spec M6, A2)",
        "",
        (f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by `python -m ptyxiaki.eval ml-dev`, "
        f"code `{report.commit}`."),
        "",
        ("**Development only (spec M6).** Each ML model is trained on one of eval-01/02 and tested on the other. "
        "These numbers inform the discussion; they change neither the features (M3) nor the hyperparameters (M5). "
        "The result for the thesis is the one eval-03 run after the freeze (M8). eval-03 is not read here."),
        "",
        ("Conventions: as in the 3B summary (`ptyxiaki.eval.compare`): headline after the shared evaluation filter "
        "(cooldown 0, confidence floor 0.5, protected host .20 drops only PORT_SCAN / ICMP_FLOOD, whitelist .1 / .30), "
        "`rate (hits/total) [95% Wilson interval]`, pooled = summed counts of the two held-out captures, any attack "
        "class on an attack window is a binary TP. The rules row is the calibrated rules on the same windows, for "
        "reference (identical to the 3B summary)."),
        "",
        "## Inputs",
        "",
        inputs,
        f"- Versions: {versions_line}.",
        ("- Random Forest: `n_estimators=300`, `class_weight=\"balanced_subsample\"`, `random_state=20261119`, "
        "other parameters default."),
        ("- XGBoost: `n_estimators=300`, `max_depth=4`, `learning_rate=0.1`, `objective=\"multi:softprob\"`, "
        "`random_state=20261119`, `n_jobs=1`, sample weights balanced by class."),
        f"- Features (M3, {len(ml.FEATURE_COLUMNS)} columns): {columns}.",
        ("- Prediction (M7): the most probable of the seven classes; a non-BENIGN class becomes an alert with its "
        "probability as the confidence, then the shared filter."),
        "",
        "## T1: binary detection, after the filter",
        "",
        *_t1(report, unfiltered=False),
        "",
        "## T1u: binary detection, no filter",
        "",
        *_t1(report, unfiltered=True),
        "",
        "## T2: recall per attack class, after the filter",
        "",
        *_t2(report, unfiltered=False),
        "",
        "## T3: FPR per source, after the filter",
        "",
        *_t3(report, unfiltered=False),
        "",
        "## T4: episodes, after the filter",
        "",
        *_t4(report),
        "",
        "T7 (per part S/M/K) has no development rows: eval-01/02 have no parts (only eval-03 does).",
        "",
        "## Cost (M10, development)",
        "",
        ("Per-window time is one window on its own: features, probabilities and argmax, as a live path would do it "
        "(the rules: engine and filter). The eval-03 numbers of M10 come from the eval-03 run."),
        "",
        *_cost_table(dev),
        "",
        "## What the models looked at (M11, development folds)",
        "",
        *_importance_tables(dev),
        "## Caveats (spec)",
        "",
        ("- eval-01 and eval-02 come from the same lab and the same scenario structure, so this check is optimistic "
        "about eval-03, whose part M holds attacks below the rule thresholds that no training capture has."),
        ("- PORT_SCAN has 3 windows in eval-01 and 2 in eval-02; each fold trains on 2 or 3 of them. Its per-class "
        "numbers are read only with their interval."),
        "",
    ])


def write_dev_report(out: str | Path = DEFAULT_DEV_OUT, paths: Sequence[str | Path] = DEFAULT_CAPTURES) -> DevReport:
    dev = build_dev_report(paths)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_dev(dev))
    return dev


# --- ml-train (M1, M8) --------------------------------------------------------------------------

def train_final(out_dir: str | Path = DEFAULT_MODEL_DIR, paths: Sequence[str | Path] = DEFAULT_CAPTURES,
                overwrite: bool = False) -> dict:
    """Train both models on eval-01 + eval-02 and write them with their manifest; return the manifest.

    It refuses to replace an existing model file or manifest unless `overwrite` is set: after the freeze
    (M8) those files are the frozen models, and a new training must not silently take their place.
    """
    from ptyxiaki.detect.llm.offline import code_commit, file_sha256

    existing = [Path(out_dir) / name for name in (*(f"{m}.pkl" for m in ml.MODEL_NAMES), "models.json")]
    existing = [path.as_posix() for path in existing if path.exists()]
    if existing and not overwrite:
        raise ml.MlError(f"will not overwrite {', '.join(existing)} (the frozen models, spec M8); "
                         "pass --overwrite to train new ones")
    captures = load_training_captures(paths)
    records = [record for capture in captures for record in capture.records]
    names = [capture.name for capture in captures]
    out = Path(out_dir)
    manifest = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "code": code_commit(),
        "versions": versions(),
        "training": {capture.name: {"path": capture.labelled.as_posix(), "sha256": file_sha256(capture.labelled),
                                    "windows": len(capture.records)} for capture in captures},
        "features": list(ml.FEATURE_COLUMNS),
        "models": {},
    }
    for name in ml.MODEL_NAMES:
        model = ml.train(name, records, names)
        path = out / f"{name}.pkl"
        digest = ml.save_model(model, path)
        manifest["models"][name] = {"path": path.as_posix(), "sha256": digest, "bytes": path.stat().st_size,
                                    "train_seconds": round(model.train_seconds, 3)}
    with open(out / "models.json", "w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
    return manifest

