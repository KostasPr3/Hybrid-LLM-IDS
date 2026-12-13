"""Phase 2D metrics tests (spec R10).

A known confusion matrix on a tiny hand-built label/prediction set, FPR and
per-class recall matched to hand calculation, a zero-support class reported as
undefined (None) rather than 0.0, and the alert-to-prediction join with the
A3 tie-break.
"""

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.metrics import (
    compute_metrics,
    false_positive_rate,
    predictions_from_alerts,
)


def test_known_scores():
    y_true = [BENIGN, BENIGN, "SYN_FLOOD", "SYN_FLOOD", "PORT_SCAN"]
    y_pred = [BENIGN, "SYN_FLOOD", "SYN_FLOOD", BENIGN, "PORT_SCAN"]
    m = compute_metrics(y_true, y_pred)

    assert m.accuracy == 0.6  # 3 of 5 correct
    assert m.support["SYN_FLOOD"] == 2
    assert m.support[BENIGN] == 2

    # FPR: one benign window (index 1) fired, of two benign windows.
    assert m.fpr == 0.5
    assert m.n_benign == 2
    assert m.n_benign_fired == 1

    # SYN_FLOOD: 1 TP, predicted twice, true twice -> P = R = 0.5.
    assert m.precision["SYN_FLOOD"] == 0.5
    assert m.recall["SYN_FLOOD"] == 0.5
    # PORT_SCAN: perfect.
    assert m.recall["PORT_SCAN"] == 1.0
    assert m.precision["PORT_SCAN"] == 1.0

    # BENIGN as a predicted class also exists; confusion row for BENIGN.
    benign_row = m.confusion[m.classes.index(BENIGN)]
    assert benign_row[m.classes.index(BENIGN)] == 1  # one benign predicted benign
    assert benign_row[m.classes.index("SYN_FLOOD")] == 1  # one benign predicted syn


def test_zero_support_class_is_undefined_not_zero():
    y_true = [BENIGN, "SYN_FLOOD"]
    y_pred = [BENIGN, "SYN_FLOOD"]
    m = compute_metrics(y_true, y_pred)
    # UDP_FLOOD never appears: recall and precision undefined, not 0.0.
    assert m.recall["UDP_FLOOD"] is None
    assert m.precision["UDP_FLOOD"] is None
    assert m.f1["UDP_FLOOD"] is None
    assert m.support["UDP_FLOOD"] == 0


def test_fpr_none_when_no_benign():
    assert false_positive_rate(["SYN_FLOOD"], ["SYN_FLOOD"]) is None
    m = compute_metrics(["SYN_FLOOD"], ["SYN_FLOOD"])
    assert m.fpr is None


def test_predictions_highest_confidence_wins():
    records = [{"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "label": "SYN_FLOOD"}]
    alerts = [
        {"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "attack_type": "PORT_SCAN", "confidence": 0.6},
        {"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "attack_type": "SYN_FLOOD", "confidence": 0.9},
    ]
    y_true, y_pred, multi = predictions_from_alerts(records, alerts)
    assert y_true == ["SYN_FLOOD"]
    assert y_pred == ["SYN_FLOOD"]  # 0.9 > 0.6
    assert multi == 1


def test_predictions_tie_breaks_by_class_order():
    records = [{"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "label": "PORT_SCAN"}]
    alerts = [
        {"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "attack_type": "SYN_FLOOD", "confidence": 0.7},
        {"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.10", "attack_type": "PORT_SCAN", "confidence": 0.7},
    ]
    _, y_pred, multi = predictions_from_alerts(records, alerts)
    # Equal confidence -> PORT_SCAN wins, earlier in CLASSES than SYN_FLOOD.
    assert y_pred == ["PORT_SCAN"]
    assert multi == 1


def test_no_alert_is_implicit_benign():
    records = [{"ts": "t1", "window_end": "t2", "src_ip": "192.168.56.40", "label": BENIGN}]
    _, y_pred, multi = predictions_from_alerts(records, [])
    assert y_pred == [BENIGN]
    assert multi == 0
