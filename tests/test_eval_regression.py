"""Phase 2D regression (spec R10): the rule baseline fires nothing on pure benign.

The committed `tests/fixtures/benign_synthetic.jsonl` is a tiny synthetic
benign capture (regenerate with `tests/data/regenerate_benign_synthetic.py`).
With no attack episode, the rule baseline must raise zero alerts and the
labeller must mark every record BENIGN - a pure-benign FPR floor that catches a
rule drifting into benign traffic, in CI, without a network.
"""

import os

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.label import label_histogram, label_records
from ptyxiaki.eval.metrics import compute_metrics, predictions_from_alerts
from ptyxiaki.eval.rule_baseline import run_rules

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "benign_synthetic.jsonl")


def test_rule_baseline_silent_on_benign():
    records = read_jsonl(FIXTURE)
    assert records
    assert run_rules(records) == []


def test_empty_manifest_labels_all_benign():
    records = read_jsonl(FIXTURE)
    labelled = label_records(records, [])
    histogram = label_histogram(labelled)
    assert set(histogram) == {BENIGN}
    assert histogram[BENIGN] == len(records)


def test_metrics_on_benign_zero_fpr():
    records = label_records(read_jsonl(FIXTURE), [])
    alerts = run_rules(records)
    y_true, y_pred, multi = predictions_from_alerts(records, alerts)
    metrics = compute_metrics(y_true, y_pred, multi_alert_windows=multi)
    assert metrics.fpr == 0.0
    assert metrics.n_benign_fired == 0
    assert metrics.multi_alert_windows == 0
