"""Phase 5A: a classic machine-learning baseline (Random Forest, XGBoost) on the same features.

Spec: `docs/specs/phase-5a-ml-baseline.md` (M1-M12). Everything here is offline (M12).

- `feature_matrix` turns records into the 24 numeric columns of M3: the numbers the rules and the LLM
  see, and nothing that identifies a host (no `src_ip`, `src_macs`, time, `label` or `part`).
- `make_model` builds the two models of M5 with their fixed hyperparameters. Both predict the seven
  classes (M4), with the class index of `CLASSES` as the target, so `predict_proba` columns are in
  `CLASSES` order and a tie goes to the earlier class (BENIGN first).
- `predict_alerts` is M7: a window whose most probable class is not BENIGN becomes an alert with that
  class and its probability as the confidence, and then goes through the evaluation filter of every
  other detector (`rule_baseline.evaluation_filter`), record by record in capture order.
- `leave_one_capture_out` is M6, the development check on eval-01/02 only.
- `check_frozen` is the guard of M8: a model file is loaded only if its SHA-256 is the frozen one, whatever
  capture it is for. The hash is checked before the file is unpickled.

Training refuses any capture other than eval-01/02 (M1, M2), so eval-03 cannot leak into a model.
"""

from __future__ import annotations

import hashlib
import io
import pickle
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from ptyxiaki.detect.llm.detector import SEVERITY as LLM_SEVERITY
from ptyxiaki.detect.rules.engine import Alert, record_src_macs
from ptyxiaki.detect.rules.filters import AlertFilter
from ptyxiaki.eval import BENIGN, CLASSES

#: M5: the seed of both models.
SEED = 20261119

#: M1: the only captures a model may be trained on.
TRAINING_CAPTURES = ("eval-01", "eval-02")

#: The scalar features of M3, in column order.
SCALAR_FEATURES = (
    "packet_count",
    "packet_rate",
    "syn_count",
    "ack_count",
    "syn_ack_ratio",
    "unique_ports",
    "conns_per_ip",
    "new_conns",
    "http_requests",
)
PROTOCOLS = ("tcp", "udp", "icmp")
#: The per-port dicts of M3; each gives three columns: port 22, port 80, largest value at any other port.
PORT_DICTS = (
    "new_conns_per_port",
    "completed_conns_per_port",
    "recent_new_conns_per_port",
    "recent_completed_conns_per_port",
)
PORT_COLUMNS = ("22", "80", "other_max")

#: M3: the 24 columns, in order. A test pins this list.
FEATURE_COLUMNS: tuple[str, ...] = (
    *SCALAR_FEATURES,
    *(f"protocol_counts.{name}" for name in PROTOCOLS),
    *(f"{name}.{column}" for name in PORT_DICTS for column in PORT_COLUMNS),
)

MODEL_NAMES = ("rf", "xgb")
MODEL_LABELS = {"rf": "Random Forest", "xgb": "XGBoost"}

#: The severity each class gets: the LLM path's table (the same as the rule for that class), not a copy of it.
SEVERITY = LLM_SEVERITY

#: M8: the SHA-256 of each frozen model file (`experiments/ml/<name>.pkl`, commit 52cd668), set at the freeze
#: (spec A3, tag `prereg-ml-eval-03`). `load_model` loads only these files.
FROZEN_MODEL_SHA256: dict[str, str] = {
    "rf": "007ff7f8734f48b572f0c60d8c84c6350ed0c2b15eb7d5fafe38cf7e00aa3866",
    "xgb": "245ed919cd2f95c8f1495a88ea29fec354d1c7d6fc925559a0b39c58076c117a",
}


class MlError(ValueError):
    """An input the ML baseline refuses (a missing feature, a training capture outside M1)."""


class ModelNotFrozen(MlError):
    """A model file that is not the frozen one was about to be loaded (spec M8)."""


# --- features (M3) ------------------------------------------------------------------------------

def _as_number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MlError(f"{what} is not a number: {value!r}")
    return float(value)


def _number(features: dict, key: str) -> float:
    if key not in features:
        raise MlError(f"record has no feature {key!r}")
    return _as_number(features[key], f"feature {key!r}")


def _port_columns(features: dict, key: str) -> tuple[float, float, float]:
    if key not in features:
        raise MlError(f"record has no feature {key!r}")
    counts = features[key]
    if not isinstance(counts, dict):
        raise MlError(f"feature {key!r} is not a per-port dict: {counts!r}")
    values = {str(port): _as_number(count, f"{key}[{port!r}]") for port, count in counts.items()}
    other = [count for port, count in values.items() if port not in ("22", "80")]
    return values.get("22", 0.0), values.get("80", 0.0), max(other, default=0.0)


def feature_row(record: dict) -> list[float]:
    """The 24 values of one record, in `FEATURE_COLUMNS` order."""
    features = record.get("features")
    if not isinstance(features, dict):
        raise MlError("record has no features dict")
    row = [_number(features, key) for key in SCALAR_FEATURES]
    protocols = features.get("protocol_counts")
    if not isinstance(protocols, dict):
        raise MlError("record has no protocol_counts dict")
    row += [_number(protocols, name) for name in PROTOCOLS]
    for key in PORT_DICTS:
        row += _port_columns(features, key)
    return row


def feature_matrix(records: Sequence[dict]) -> tuple[np.ndarray, list[str]]:
    """(X, columns): one row per record, the columns of M3."""
    matrix = np.array([feature_row(record) for record in records], dtype=np.float64).reshape(-1, len(FEATURE_COLUMNS))
    return matrix, list(FEATURE_COLUMNS)


def target(records: Sequence[dict]) -> np.ndarray:
    """The class index (into `CLASSES`) of each record; a missing label is BENIGN, as in the metrics."""
    index = {name: i for i, name in enumerate(CLASSES)}
    labels = []
    for record in records:
        label = record.get("label") or BENIGN
        if label not in index:
            raise MlError(f"unknown label {label!r}")
        labels.append(index[label])
    return np.array(labels, dtype=np.int64)


# --- models (M5) --------------------------------------------------------------------------------

def make_model(name: str):
    """A fresh, untrained model of M5."""
    if name == "rf":
        from sklearn.ensemble import RandomForestClassifier

        return RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample", random_state=SEED)
    if name == "xgb":
        from xgboost import XGBClassifier

        return XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, objective="multi:softprob",
                             random_state=SEED, n_jobs=1)
    raise MlError(f"unknown model {name!r} (one of {', '.join(MODEL_NAMES)})")


def capture_name(path: str | Path) -> str:
    """`eval-01` for `data/evaluation/eval-01.labelled.jsonl`."""
    return Path(path).name.split(".", 1)[0]


def check_training_captures(names: Sequence[str]) -> None:
    """Raise MlError unless every training capture is eval-01 or eval-02 (M1, M2)."""
    bad = [name for name in names if name not in TRAINING_CAPTURES]
    if bad:
        raise MlError(f"a model is trained only on {', '.join(TRAINING_CAPTURES)} (spec M1), not on {', '.join(bad)}")


@dataclass
class TrainedModel:
    name: str
    estimator: object
    trained_on: tuple[str, ...]
    train_seconds: float
    sha256: str | None = None  # the file's SHA-256 when the model was loaded through the M8 guard


def train(name: str, records: Sequence[dict], trained_on: Sequence[str]) -> TrainedModel:
    """Fit model `name` on `records` (the windows of the captures `trained_on`)."""
    check_training_captures(trained_on)
    x, _ = feature_matrix(records)
    y = target(records)
    missing = [CLASSES[i] for i in range(len(CLASSES)) if i not in set(y.tolist())]
    if missing:
        # Both models need every class in training, or their probability columns stop lining up with CLASSES.
        raise MlError(f"no training window of class {', '.join(missing)}")
    model = make_model(name)
    start = time.perf_counter()
    if name == "xgb":
        from sklearn.utils.class_weight import compute_sample_weight

        model.fit(x, y, sample_weight=compute_sample_weight("balanced", y))
    else:
        model.fit(x, y)
    return TrainedModel(name, model, tuple(trained_on), time.perf_counter() - start)


def probabilities(model: TrainedModel, records: Sequence[dict]) -> np.ndarray:
    """(n, 7) class probabilities, columns in `CLASSES` order."""
    x, _ = feature_matrix(records)
    if len(x) == 0:
        return np.zeros((0, len(CLASSES)))
    _check_classes(model)
    return np.asarray(model.estimator.predict_proba(x), dtype=np.float64)


def _check_classes(model: TrainedModel) -> None:
    classes = list(getattr(model.estimator, "classes_", range(len(CLASSES))))
    if classes != list(range(len(CLASSES))):
        raise MlError(f"model classes {classes} are not the seven of CLASSES")


# --- from prediction to alert (M7) --------------------------------------------------------------

def alert_for(record: dict, label: str, confidence: float, model_name: str) -> Alert | None:
    """The alert for one window's prediction, or None for BENIGN. Identity comes from the record."""
    if label == BENIGN:
        return None
    return Alert(
        ts=record.get("ts"),
        window_end=record.get("window_end"),
        src_ip=record.get("src_ip"),
        rule=label.lower(),
        attack_type=label,
        severity=SEVERITY[label],
        confidence=float(confidence),
        evidence={"detector": "ml", "model": model_name},
        description=f"ML {MODEL_LABELS.get(model_name, model_name)}: {label} p={confidence:.3f}",
        src_macs=record_src_macs(record),
    )


def _row(record: dict, proba: np.ndarray) -> dict:
    best = int(np.argmax(proba))  # a tie goes to the earlier class of CLASSES
    return {"ts": record.get("ts"), "window_end": record.get("window_end"), "src_ip": record.get("src_ip"),
            "label_pred": CLASSES[best], "confidence": float(proba[best]), "proba": [float(p) for p in proba]}


def prediction_rows(model: TrainedModel, records: Sequence[dict], timed: bool = False) -> list[dict]:
    """One row per record: identity, the most probable class, its probability, the seven probabilities.

    With `timed`, each window is predicted on its own (features, probabilities, argmax), as a live path
    would do it, and its row gets `ms`, the time that took (M10). Otherwise the windows go in one batch.
    """
    if not timed:
        return [_row(record, row) for record, row in zip(records, probabilities(model, records))]
    _check_classes(model)
    rows = []
    for record in records:
        start = time.perf_counter()
        x = np.array([feature_row(record)], dtype=np.float64)
        row = _row(record, np.asarray(model.estimator.predict_proba(x)[0], dtype=np.float64))
        row["ms"] = (time.perf_counter() - start) * 1000
        rows.append(row)
    return rows


def alerts_from_rows(records: Sequence[dict], rows: Sequence[dict], model_name: str,
                     alert_filter: AlertFilter | None) -> list[dict]:
    """M7: the alerts (as dicts) of prediction rows, through `alert_filter` when one is given.

    Rows are joined to records on (ts, window_end, src_ip), so the identity of every alert comes from the
    record. Records are visited in their own order, the order the filter expects. Every record must have
    exactly one row.
    """
    by_key = {(row["ts"], row["window_end"], row["src_ip"]): row for row in rows}
    if len(by_key) != len(records) or len(rows) != len(records):
        raise MlError(f"{len(rows)} prediction rows for {len(records)} records")
    alerts: list[dict] = []
    for record in records:
        row = by_key.get((record.get("ts"), record.get("window_end"), record.get("src_ip")))
        if row is None:
            raise MlError(f"no prediction row for {record.get('src_ip')} {record.get('ts')}")
        alert = alert_for(record, row["label_pred"], row["confidence"], model_name)
        if alert is None:
            continue
        kept = alert_filter.apply([alert]) if alert_filter is not None else [alert]
        alerts.extend(asdict(item) for item in kept)
    return alerts


def predict_alerts(model: TrainedModel, records: Sequence[dict], alert_filter: AlertFilter | None) -> list[dict]:
    """M7: the model's alerts on `records` (as dicts), through `alert_filter` when one is given."""
    return alerts_from_rows(records, prediction_rows(model, records), model.name, alert_filter)


# --- serialisation and the freeze guard (M8) ----------------------------------------------------

def model_bytes(model: TrainedModel) -> bytes:
    """The model file's content: the fitted estimator, pickled with protocol 5."""
    buffer = io.BytesIO()
    pickle.dump(model.estimator, buffer, protocol=5)
    return buffer.getvalue()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def save_model(model: TrainedModel, path: str | Path) -> str:
    """Write the model file and return its SHA-256."""
    data = model_bytes(model)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(data)
    return sha256_bytes(data)


def check_frozen(name: str, digest: str, capture: str, frozen: dict[str, str] | None = None) -> None:
    """Raise ModelNotFrozen unless `digest` is the frozen hash of model `name`.

    Every model file is checked, whatever capture it is about to predict: a capture's name is only its
    file name, so it is no reason to trust an unchecked pickle. The M6 fold models live in memory and are
    never loaded from a file.
    """
    frozen = FROZEN_MODEL_SHA256 if frozen is None else frozen
    expected = frozen.get(name)
    if expected is None:
        raise ModelNotFrozen(f"{capture}: no frozen {name} model (spec M8, tag prereg-ml-eval-03)")
    if digest != expected:
        raise ModelNotFrozen(f"{capture} is predicted only by the frozen {name} model {expected[:12]}, "
                             f"not {digest[:12]} (spec M8)")


def load_model(name: str, path: str | Path, capture: str, frozen: dict[str, str] | None = None) -> TrainedModel:
    """Load a model file to predict `capture`, after the M8 guard.

    The hash is checked before unpickling, on the same bytes that are then unpickled, and is returned
    as `sha256`.
    """
    data = Path(path).read_bytes()
    digest = sha256_bytes(data)
    check_frozen(name, digest, capture, frozen)
    return TrainedModel(name, pickle.loads(data), TRAINING_CAPTURES, 0.0, digest)


# --- development check (M6) and importances (M11) -----------------------------------------------

@dataclass
class Fold:
    """One leave-one-capture-out fold: a model trained on one capture, tested on the other."""

    model: TrainedModel
    test: str
    filtered: list[dict]
    unfiltered: list[dict]
    timings_ms: list[float] = field(default_factory=list)
    size_bytes: int = 0
    permutation: dict[str, tuple[float, float]] = field(default_factory=dict)  # column -> (mean, std)


def permutation_scores(model: TrainedModel, records: Sequence[dict], repeats: int = 10) -> dict[str, tuple[float, float]]:
    """Permutation importance on held-out windows: the drop in macro-F1 (seven classes, no filter)."""
    from sklearn.inspection import permutation_importance

    x, columns = feature_matrix(records)
    result = permutation_importance(model.estimator, x, target(records), scoring="f1_macro", n_repeats=repeats,
                                    random_state=SEED, n_jobs=1)
    return {column: (float(result.importances_mean[i]), float(result.importances_std[i]))
            for i, column in enumerate(columns)}


def impurity_scores(model: TrainedModel) -> dict[str, float]:
    """Random Forest: mean decrease in impurity. XGBoost: total gain per feature, normalised to sum 1."""
    if model.name == "xgb":
        gains = model.estimator.get_booster().get_score(importance_type="total_gain")
        values = [gains.get(f"f{i}", 0.0) for i in range(len(FEATURE_COLUMNS))]
    else:
        values = list(model.estimator.feature_importances_)
    total = sum(values)
    return {column: (float(value) / total if total else 0.0) for column, value in zip(FEATURE_COLUMNS, values)}


def leave_one_capture_out(name: str, captures: dict[str, Sequence[dict]], timings: bool = True,
                          permutation: bool = True) -> list[Fold]:
    """M6: for each of the two training captures, train on the other one and test on it."""
    if sorted(captures) != sorted(TRAINING_CAPTURES):
        raise MlError(f"leave-one-capture-out runs on {', '.join(TRAINING_CAPTURES)} only (spec M6), "
                      f"got {', '.join(sorted(captures)) or 'none'}")
    from ptyxiaki.eval.rule_baseline import evaluation_filter

    folds = []
    for test in TRAINING_CAPTURES:
        train_name = next(c for c in TRAINING_CAPTURES if c != test)
        model = train(name, captures[train_name], [train_name])
        records = captures[test]
        rows = prediction_rows(model, records, timed=timings)
        fold = Fold(model, test, alerts_from_rows(records, rows, name, evaluation_filter()),
                    alerts_from_rows(records, rows, name, None), size_bytes=len(model_bytes(model)))
        if timings:
            fold.timings_ms = [row["ms"] for row in rows]
        if permutation:
            fold.permutation = permutation_scores(model, records)
        folds.append(fold)
    return folds
