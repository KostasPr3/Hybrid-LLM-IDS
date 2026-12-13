"""Phase 2D metrics (spec R9): score any decision layer against the labels.

One function, `compute_metrics`, turns ground-truth labels and per-record
predictions into a confusion matrix, per-class precision/recall/F1, accuracy,
and the false-positive rate (benign windows that fired / all benign windows).
The rule measurement here (R7) and the Phase 3B LLM/hybrid measurement both
call it, so every decision layer is scored identically on the same captures.

How a prediction is formed (spec R9, A3): a detector emits an alert only when
it fires, so a record with no alert is an implicit `BENIGN` prediction - that
is how recall and FPR are counted. When one `(window, src_ip)` raises more than
one alert, the alert with the highest confidence wins; a tie is broken by the
fixed class order in `CLASSES`. The number of such multi-alert windows is
reported so the tie-break is not silent.

A class with zero support (never in the labels) has an undefined recall, and a
class never predicted has an undefined precision; these are reported as `None`,
not `0.0`, so an empty class is not mistaken for a perfectly-wrong one.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from ptyxiaki.eval import BENIGN, CLASSES

# Rank of each class for the confidence tie-break (lower wins).
_CLASS_RANK = {name: index for index, name in enumerate(CLASSES)}


@dataclass(frozen=True)
class Metrics:
    """The scores for one decision layer on one labelled capture."""

    classes: tuple[str, ...]
    confusion: list[list[int]]  # rows = true class, cols = predicted class, in `classes` order
    precision: dict[str, float | None]
    recall: dict[str, float | None]
    f1: dict[str, float | None]
    support: dict[str, int]  # number of true records per class
    accuracy: float
    fpr: float | None  # benign windows that fired / all benign windows; None if no benign
    n_benign: int
    n_benign_fired: int
    multi_alert_windows: int  # how many (window, src) had more than one alert (A3)


def prediction_key(ts: object, window_end: object, src_ip: object) -> tuple:
    """The join key between a record and the alert(s) on it."""
    return (ts, window_end, src_ip)


def predictions_from_alerts(
    records: Sequence[dict],
    alerts: Sequence[dict],
) -> tuple[list[str], list[str], int]:
    """Align alerts to records and return (y_true, y_pred, multi_alert_windows).

    `records` are labelled extractor records; `alerts` are the detector's JSON
    alerts (each with `ts`, `window_end`, `src_ip`, `attack_type`,
    `confidence`). A record with no alert predicts BENIGN. A record with more
    than one alert predicts the highest-confidence attack type, ties broken by
    the fixed class order.
    """
    best: dict[tuple, tuple[float, int, str]] = {}
    counts: dict[tuple, int] = {}
    for alert in alerts:
        key = prediction_key(alert.get("ts"), alert.get("window_end"), alert.get("src_ip"))
        attack_type = alert.get("attack_type", BENIGN)
        confidence = float(alert.get("confidence", 0.0))
        rank = _CLASS_RANK.get(attack_type, len(CLASSES))
        counts[key] = counts.get(key, 0) + 1
        # Higher confidence wins; on a tie the smaller class rank wins. Store
        # (confidence, -rank) so a plain max() picks the winner deterministically.
        candidate = (confidence, -rank, attack_type)
        if key not in best or candidate > best[key]:
            best[key] = candidate

    y_true: list[str] = []
    y_pred: list[str] = []
    for record in records:
        key = prediction_key(record.get("ts"), record.get("window_end"), record.get("src_ip"))
        # An unlabelled record (label missing or null) counts as BENIGN: that is
        # the labeller's own default for a window no episode claims.
        y_true.append(record.get("label") or BENIGN)
        y_pred.append(best[key][2] if key in best else BENIGN)

    multi = sum(1 for count in counts.values() if count > 1)
    return y_true, y_pred, multi


def compute_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    classes: Sequence[str] = CLASSES,
    multi_alert_windows: int = 0,
) -> Metrics:
    """Confusion matrix, per-class P/R/F1, accuracy and FPR for one layer.

    `classes` fixes the row/column order and the set of reported classes, so
    two captures with different class mixes still produce comparable matrices.
    Precision/recall/F1 are computed with scikit-learn; a class that is never a
    true label (undefined recall) or never predicted (undefined precision) is
    reported as None rather than 0.0.
    """
    classes = tuple(classes)
    y_true = list(y_true)
    y_pred = list(y_pred)

    matrix = confusion_matrix(y_true, y_pred, labels=classes)
    accuracy = float(accuracy_score(y_true, y_pred)) if y_true else 0.0

    # zero_division=np.nan: undefined P/R come back as nan, which we turn into None.
    precision_arr, recall_arr, f1_arr, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=classes, zero_division=np.nan
    )

    support = {name: 0 for name in classes}
    for label in y_true:
        if label in support:
            support[label] += 1
    predicted = {name: 0 for name in classes}
    for label in y_pred:
        if label in predicted:
            predicted[label] += 1

    def _clean(value: float, defined: bool) -> float | None:
        if not defined or (isinstance(value, float) and np.isnan(value)):
            return None
        return float(value)

    precision = {name: _clean(precision_arr[i], predicted[name] > 0) for i, name in enumerate(classes)}
    recall = {name: _clean(recall_arr[i], support[name] > 0) for i, name in enumerate(classes)}
    f1 = {
        name: (None if precision[name] is None or recall[name] is None else _clean(f1_arr[i], True))
        for i, name in enumerate(classes)
    }

    # FPR: of the records whose true label is BENIGN, how many were predicted
    # as any attack (i.e. the detector fired on a benign window).
    n_benign = sum(1 for label in y_true if label == BENIGN)
    n_benign_fired = sum(1 for true, pred in zip(y_true, y_pred) if true == BENIGN and pred != BENIGN)
    fpr = (n_benign_fired / n_benign) if n_benign else None

    return Metrics(
        classes=classes,
        confusion=matrix.tolist(),
        precision=precision,
        recall=recall,
        f1=f1,
        support=support,
        accuracy=accuracy,
        fpr=fpr,
        n_benign=n_benign,
        n_benign_fired=n_benign_fired,
        multi_alert_windows=multi_alert_windows,
    )


def false_positive_rate(y_true: Sequence[str], y_pred: Sequence[str]) -> float | None:
    """FPR on a subset: benign windows that fired / all benign windows (None if none).

    Used by the report (R7) to split FPR by source - call it on the records of
    one source IP group.
    """
    n_benign = sum(1 for label in y_true if label == BENIGN)
    if not n_benign:
        return None
    fired = sum(1 for true, pred in zip(y_true, y_pred) if true == BENIGN and pred != BENIGN)
    return fired / n_benign


#: z for a two-sided 95% interval.
Z_95 = 1.959963984540054


def wilson_interval(successes: int, trials: int, z: float = Z_95) -> tuple[float, float] | None:
    """The Wilson score interval of `successes / trials` (95% by default), or None if no trials.

    Used for every recall and FPR of the Phase 3B report (spec E3.6): it stays
    inside [0, 1] and is honest for the small counts there (PORT_SCAN has five
    windows in total), where the normal approximation is not.
    """
    if trials <= 0:
        return None
    if not 0 <= successes <= trials:
        raise ValueError(f"successes {successes} not in 0..{trials}")
    p = successes / trials
    denominator = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denominator
    half = z * ((p * (1 - p) / trials + z * z / (4 * trials * trials)) ** 0.5) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)
