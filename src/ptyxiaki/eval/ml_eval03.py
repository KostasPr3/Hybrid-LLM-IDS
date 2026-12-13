"""Phase 5A A4: the one eval-03 run of the frozen ML models, and its summary (spec M8-M12).

    python -m ptyxiaki.eval ml-report [-o experiments/evaluation-5a-ml-summary.md] [--rescore]

The run predicts eval-03 once with each frozen model (`ml_baseline.load_model`: the M8 guard checks the
file's SHA-256 against `FROZEN_MODEL_SHA256` before it unpickles it) and writes one predictions file per
model, `experiments/ml/eval-03.<model>.predictions.jsonl`. The first line is a header (model, model and
input SHA-256, code, versions). Then comes one row per window: the predicted class, its probability, the
seven probabilities, and the time to predict that window on its own (M10). The run refuses to overwrite
an existing predictions file. `--rescore` rebuilds the summary from the committed files without
predicting again, and it refuses a file whose header does not name the frozen model and the same labelled
capture.

Every score comes from the rows through the same path (`alerts_from_rows`). The rows go through the shared
evaluation filter, then `predictions_from_alerts`, and the tables T1-T4 and T7 of the eval-03 summary.
The existing rows (rules, rules-low, LLM-only, hybrids, Suricata) come from
`eval03_summary.build_eval03_report`, so from their committed predictions. Nothing of the 4A summary is
rewritten (M9).
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.detect.rules.filters import AlertFilter
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.compare import (
    Capture,
    Cost,
    DetectorResult,
    _scores,
    _source_labels,
    _t1,
    _t2,
    _t3,
    _t4,
    add_pooled,
    num,
    percentile,
)
from ptyxiaki.eval.episodes import episode_metrics
from ptyxiaki.eval.ml_report import DEFAULT_DEV_OUT, DEFAULT_MODEL_DIR, TOP, versions
from ptyxiaki.eval.parts import t7_lines
from ptyxiaki.eval.rule_baseline import evaluation_filter

DEFAULT_OUT = "experiments/evaluation-5a-ml-summary.md"
DEFAULT_CAPTURE = "data/evaluation/eval-03.labelled.jsonl"
PREDICTIONS = "{model_dir}/{capture}.{model}.predictions.jsonl"


class PredictionsExist(ml.MlError):
    """The run was about to overwrite an existing predictions file (one run only, spec A4)."""


def predictions_path(capture: str, model: str, model_dir: str | Path = DEFAULT_MODEL_DIR) -> Path:
    return Path(PREDICTIONS.format(model_dir=Path(model_dir).as_posix(), capture=capture, model=model))


# --- the run ------------------------------------------------------------------------------------

def predict_rows(model: ml.TrainedModel, records: Sequence[dict]) -> list[dict]:
    """One row per record, each window predicted on its own and timed (M10)."""
    return ml.prediction_rows(model, records, timed=True)


def _refuse_existing(path: Path) -> None:
    if path.exists():
        raise PredictionsExist(f"{path} exists: eval-03 is predicted once (spec A4); use --rescore to rebuild the "
                               "summary from it")


def write_predictions(path: str | Path, header: dict, rows: Sequence[dict]) -> None:
    path = Path(path)
    _refuse_existing(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps({"header": header}) + "\n")
        handle.writelines(json.dumps(row) + "\n" for row in rows)


def read_predictions(path: str | Path) -> tuple[dict, list[dict]]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ml.MlError(f"{path} is empty")
    first = json.loads(lines[0])
    if "header" not in first:
        raise ml.MlError(f"{path} has no header line")
    return first["header"], [json.loads(line) for line in lines[1:] if line.strip()]


def check_header(header: dict, model: str, capture: Capture, labelled_sha256: str,
                 frozen: dict[str, str] | None = None) -> None:
    """Refuse a predictions file that is not this frozen model's run on this labelled capture."""
    frozen = ml.FROZEN_MODEL_SHA256 if frozen is None else frozen
    problems = []
    if header.get("model") != model:
        problems.append(f"model {header.get('model')!r}, not {model!r}")
    expected = frozen.get(model)
    if expected is None:
        problems.append(f"no frozen {model} model")
    elif header.get("model_sha256") != expected:
        problems.append(f"model file {str(header.get('model_sha256'))[:12]} is not the frozen one")
    if header.get("capture") != capture.name or header.get("labelled_sha256") != labelled_sha256:
        problems.append("another labelled capture")
    if header.get("windows") != len(capture.records):
        problems.append(f"{header.get('windows')} windows, the capture has {len(capture.records)}")
    if problems:
        raise ml.MlError("predictions file refused: " + "; ".join(problems))


def alerts_from_rows(records: Sequence[dict], rows: Sequence[dict], model: str,
                     alert_filter: AlertFilter | None) -> list[dict]:
    """M7 from saved rows: the one path of `ml_baseline.alerts_from_rows`."""
    return ml.alerts_from_rows(records, rows, model, alert_filter)


#: The libraries a pickle depends on. Python itself is compared on major.minor only.
CHECKED_LIBRARIES = ("numpy", "scikit-learn", "xgboost")


def check_versions(trained: dict, running: dict) -> None:
    """Refuse to unpickle the models under other library versions than those they were trained with."""
    problems = [f"{name} {running.get(name)} (trained with {trained.get(name)})" for name in CHECKED_LIBRARIES
                if running.get(name) != trained.get(name)]
    minor = [str(v).rsplit(".", 1)[0] for v in (trained.get("python"), running.get("python"))]
    if minor[0] != minor[1]:
        problems.append(f"python {running.get('python')} (trained with {trained.get('python')})")
    if problems:
        raise ml.MlError("the frozen models need the libraries of experiments/ml/models.json: " + "; ".join(problems))


def check_manifest(manifest: dict, frozen: dict[str, str] | None = None) -> None:
    """Refuse a models.json that does not describe the frozen model files (its sizes and times are reported)."""
    frozen = ml.FROZEN_MODEL_SHA256 if frozen is None else frozen
    models = manifest.get("models") or {}
    bad = [name for name in ml.MODEL_NAMES if frozen.get(name) is None
           or (models.get(name) or {}).get("sha256") != frozen.get(name)]
    if bad:
        raise ml.MlError(f"models.json does not describe the frozen model(s) {', '.join(bad)}")


def load_frozen_models(capture: str, model_dir: str | Path = DEFAULT_MODEL_DIR,
                       frozen: dict[str, str] | None = None) -> dict[str, ml.TrainedModel]:
    """Every model of MODEL_NAMES, each through the M8 guard; any failure stops before a prediction."""
    loaded = {}
    for name in ml.MODEL_NAMES:
        path = Path(model_dir) / f"{name}.pkl"
        if not path.exists():
            raise ml.MlError(f"{path} not found")
        loaded[name] = ml.load_model(name, path, capture, frozen)
    return loaded


def predict_capture(capture: Capture, labelled_sha256: str, model_dir: str | Path = DEFAULT_MODEL_DIR,
                    frozen: dict[str, str] | None = None) -> list[Path]:
    """Predict `capture` once with every frozen model and write one predictions file per model.

    Everything that can refuse is checked first, for all models: no output file may exist, and every
    model must load through the guard. Only then is any window predicted, so a refusal never leaves one
    model's file behind.
    """
    from ptyxiaki.detect.llm.offline import code_commit

    outputs = [predictions_path(capture.name, name, model_dir) for name in ml.MODEL_NAMES]
    for out in outputs:
        _refuse_existing(out)
    loaded = load_frozen_models(capture.name, model_dir, frozen)
    for name, out in zip(ml.MODEL_NAMES, outputs):
        header = {"model": name, "model_sha256": loaded[name].sha256, "capture": capture.name,
                  "labelled": capture.labelled.as_posix(), "labelled_sha256": labelled_sha256,
                  "windows": len(capture.records), "code": code_commit(), "versions": versions(),
                  "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        write_predictions(out, header, predict_rows(loaded[name], capture.records))
    return outputs


def ml_detector(model: str, capture: Capture, rows: Sequence[dict]) -> DetectorResult:
    result = DetectorResult(ml.MODEL_LABELS[model], "ml")
    sources = _source_labels(capture.records)
    result.filtered[capture.name] = _scores(capture.records,
                                            alerts_from_rows(capture.records, rows, model, evaluation_filter()),
                                            sources)
    result.unfiltered[capture.name] = _scores(capture.records, alerts_from_rows(capture.records, rows, model, None),
                                              sources)
    result.episodes[capture.name] = episode_metrics(capture.episodes, capture.records,
                                                    result.filtered[capture.name].y_pred)
    timings = [float(row["ms"]) for row in rows]
    result.cost[capture.name] = Cost(calls=len(rows), latencies_ms=timings, total_latency_ms=sum(timings))
    add_pooled(result)
    return result


# --- the summary --------------------------------------------------------------------------------

@dataclass
class MlSummary:
    base: object  # eval03_summary.Eval03Report
    ml: list[DetectorResult]
    headers: dict[str, dict]
    manifest: dict  # experiments/ml/models.json
    impurity: dict[str, dict[str, float]]
    model_dir: Path = Path(DEFAULT_MODEL_DIR)

    @property
    def report(self):
        shown = self.base.shown
        return dataclass_replace(shown, detectors=shown.detectors + self.ml)


def build_summary(capture_path: str | Path = DEFAULT_CAPTURE, model_dir: str | Path = DEFAULT_MODEL_DIR,
                  rescore: bool = False) -> MlSummary:
    from ptyxiaki.detect.llm.offline import file_sha256
    from ptyxiaki.eval.eval03_summary import build_eval03_report

    manifest = json.loads((Path(model_dir) / "models.json").read_text(encoding="utf-8"))
    check_manifest(manifest)
    check_versions(manifest.get("versions") or {}, versions())
    base = build_eval03_report(capture_path)
    capture = base.capture
    labelled_sha256 = file_sha256(capture.labelled)
    if not rescore:
        predict_capture(capture, labelled_sha256, model_dir)
    loaded = load_frozen_models(capture.name, model_dir)
    detectors, headers, impurity = [], {}, {}
    for model in ml.MODEL_NAMES:
        header, rows = read_predictions(predictions_path(capture.name, model, model_dir))
        check_header(header, model, capture, labelled_sha256)
        headers[model] = header
        detectors.append(ml_detector(model, capture, rows))
        impurity[model] = ml.impurity_scores(loaded[model])
    return MlSummary(base, detectors, headers, manifest, impurity, Path(model_dir))


def _cost_lines(s: MlSummary) -> list[str]:
    report = s.report
    name = report.captures[0].name
    lines = ["| detector | windows | train s | model size KiB | p50 ms/window | p95 ms/window |",
             "|---|---|---|---|---|---|"]
    for detector in report.detectors:
        if detector.kind not in ("rules", "llm", "ml") or name not in detector.cost:
            continue
        cost = detector.cost[name]
        if not cost.latencies_ms:
            continue
        model = next((m for m in ml.MODEL_NAMES if ml.MODEL_LABELS[m] == detector.name), None)
        train = f"{s.manifest['models'][model]['train_seconds']:.2f}" if model else "–"
        size = f"{s.manifest['models'][model]['bytes'] / 1024:.0f}" if model else "–"
        digits = 0 if detector.kind == "llm" else 3
        lines.append(f"| {detector.name} | {cost.calls} | {train} | {size} | "
                     f"{num(percentile(cost.latencies_ms, 50), digits)} | {num(percentile(cost.latencies_ms, 95), digits)} |")
    return lines


def _impurity_lines(s: MlSummary) -> list[str]:
    lines = ["| rank | Random Forest (mean decrease in impurity) | XGBoost (total gain, normalised) |",
             "|---|---|---|"]
    ranked = {m: sorted(s.impurity[m], key=lambda c: (-s.impurity[m][c], ml.FEATURE_COLUMNS.index(c)))
              for m in ml.MODEL_NAMES}
    for rank in range(TOP):
        cells = [f"`{ranked[m][rank]}` {s.impurity[m][ranked[m][rank]]:.3f}" for m in ml.MODEL_NAMES]
        lines.append(f"| {rank + 1} | " + " | ".join(cells) + " |")
    return lines


def _input_lines(s: MlSummary) -> list[str]:
    lines = []
    for model in ml.MODEL_NAMES:
        h = s.headers[model]
        path = predictions_path(h["capture"], model, s.model_dir).as_posix()
        lines.append(f"- {ml.MODEL_LABELS[model]}: `{(s.model_dir / f'{model}.pkl').as_posix()}` SHA-256 "
                     f"`{h['model_sha256']}` "
                     f"(frozen, tag `prereg-ml-eval-03`); predictions `{path}`, {h['windows']} windows, predicted "
                     f"{h['created']} with code `{h['code']}`.")
    first = s.headers[ml.MODEL_NAMES[0]]
    training = ", ".join(f"`{v['path']}` `{v['sha256'][:12]}`" for v in s.manifest["training"].values())
    lines += [f"- eval-03: `{first['labelled']}`, SHA-256 `{first['labelled_sha256']}`.",
              f"- Training (M1): {training}.",
              "- Versions: " + ", ".join(f"{k} {v}" for k, v in first["versions"].items()) + "."]
    return lines


def render(s: MlSummary) -> str:
    from ptyxiaki.detect.llm.offline import code_commit

    report = s.report
    capture = report.captures[0]
    return "\n".join([
        "# Phase 5A summary: ML baseline on eval-03 (spec A4)",
        "",
        (f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} by `python -m ptyxiaki.eval "
        f"ml-report`, code `{code_commit()}`."),
        "",
        ("**Held-out test (spec M2, M8).** Random Forest and XGBoost were trained on eval-01 + eval-02 with the "
        "features (M3) and hyperparameters (M5) of the spec, frozen under the tag `prereg-ml-eval-03`, and "
        "predicted eval-03 once. The other rows are those of `experiments/evaluation-4a-eval03-summary.md`, "
        "rebuilt here from their committed predictions; that summary is not rewritten."),
        "",
        ("Conventions: as in the eval-03 summary: headline after the shared evaluation filter (the ML alert "
        "keeps its class probability as the confidence, so the 0.5 floor applies to it, M7), `rate "
        "(hits/total) [95% Wilson interval]`, any attack class on an attack window is a binary TP, one capture "
        "so no pooled row. The development check on eval-01/02 (M6) is in "
        f"`{DEFAULT_DEV_OUT}`."),
        "",
        "## Inputs",
        "",
        *_input_lines(s),
        "",
        "## T1 — Binary (attack vs BENIGN), after the filter",
        "",
        *_t1(report, unfiltered=False),
        "",
        "### T1u — Binary, unfiltered",
        "",
        *_t1(report, unfiltered=True),
        "",
        "## T2 — Recall per class, after the filter",
        "",
        *_t2(report, unfiltered=False),
        "",
        "## T3 — FPR per source, after the filter",
        "",
        *_t3(report, unfiltered=False),
        "",
        "## T4 — Episodes, after the filter",
        "",
        *_t4(report),
        "",
        "## T7 — Per part (S, M, K), after the filter",
        "",
        *t7_lines([capture], report.detectors, report.client),
        "",
        "## Cost (M10)",
        "",
        ("Per-window time: rules = engine and filter; LLM rows = the call latency of their runs; ML = one window "
        "predicted on its own (features, probabilities, argmax). Training time and model size are those of "
        "`experiments/ml/models.json`."),
        "",
        *_cost_lines(s),
        "",
        ("Prediction is fast enough for a live path (milliseconds per window, one window every 2 s per "
        "source); a live `--detector ml` is future work, not a limit of the method (M12)."),
        "",
        "## What the models looked at (M11)",
        "",
        ("Impurity importance of the two frozen models (from training only, eval-03 is not used). The permutation "
        f"importance on held-out windows is in `{DEFAULT_DEV_OUT}`."),
        "",
        *_impurity_lines(s),
        "",
        "## Caveats (spec)",
        "",
        ("- The models are trained on traffic of the same lab, so they \"know the network\" like the calibrated "
        "rules: a fair baseline for this thesis, not a test of generalisation."),
        "- PORT_SCAN has 5 training windows; its per-class numbers are read only with their interval.",
        "- Part M of eval-03 holds attacks below the rule thresholds, which no training capture has.",
        "",
    ])


def write_summary(out: str | Path = DEFAULT_OUT, rescore: bool = False) -> MlSummary:
    summary = build_summary(rescore=rescore)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(summary))
    return summary
