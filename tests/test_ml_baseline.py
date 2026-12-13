"""Phase 5A: the ML baseline (spec docs/specs/phase-5a-ml-baseline.md, M3-M8)."""

from __future__ import annotations

import copy
import json
import random
from pathlib import Path

import numpy as np
import pytest

from ptyxiaki.detect.llm.detector import decision_alert
from ptyxiaki.eval import ATTACK_TYPES, BENIGN, CLASSES
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.rule_baseline import evaluation_filter

GOLDEN = Path(__file__).parent / "data" / "extractor_golden.json"


def golden_record() -> dict:
    """A record with the real extractor's shape (the pinned `--pcap` output)."""
    return copy.deepcopy(json.loads(GOLDEN.read_text(encoding="utf-8"))[0])


# The shape of each class in the synthetic training set: (feature overrides, per-port values).
SHAPES = {
    BENIGN: ({"packet_count": 20, "syn_count": 1, "ack_count": 18, "http_requests": 1}, {"80": 1}),
    "PORT_SCAN": ({"packet_count": 900, "syn_count": 900, "ack_count": 0, "unique_ports": 900}, {"1000": 1}),
    "SYN_FLOOD": ({"packet_count": 4000, "syn_count": 4000, "ack_count": 0, "unique_ports": 1}, {"80": 4000}),
    "UDP_FLOOD": ({"packet_count": 4000, "syn_count": 0, "ack_count": 0}, {}),
    "ICMP_FLOOD": ({"packet_count": 2000, "syn_count": 0, "ack_count": 0}, {}),
    "HTTP_FLOOD": ({"packet_count": 1500, "syn_count": 150, "ack_count": 1300, "http_requests": 300}, {"80": 150}),
    "SSH_BRUTEFORCE": ({"packet_count": 300, "syn_count": 20, "ack_count": 250}, {"22": 20}),
}


def synthetic(label: str, rng: random.Random, src_ip: str = "192.168.56.10", second: int = 0) -> dict:
    record = golden_record()
    overrides, ports = SHAPES[label]
    features = record["features"]
    for key, value in overrides.items():
        features[key] = int(value * rng.uniform(0.8, 1.2))
    features["packet_rate"] = features["packet_count"] / 2.0
    features["syn_ack_ratio"] = features["syn_count"] / max(1, features["ack_count"])
    tcp = features["packet_count"] if label not in ("UDP_FLOOD", "ICMP_FLOOD") else 0
    features["protocol_counts"] = {"tcp": tcp, "udp": features["packet_count"] if label == "UDP_FLOOD" else 0,
                                   "icmp": features["packet_count"] if label == "ICMP_FLOOD" else 0}
    scaled = {port: int(count * rng.uniform(0.8, 1.2)) or 1 for port, count in ports.items()}
    for key in ml.PORT_DICTS:
        features[key] = dict(scaled)
    record.update(src_ip=src_ip, label=label, ts=f"2026-10-17T10:{second // 60:02d}:{second % 60:02d}Z",
                  window_end=f"2026-10-17T10:{(second + 2) // 60:02d}:{(second + 2) % 60:02d}Z")
    return record


def synthetic_set(seed: int = 1, per_class: int = 12) -> list[dict]:
    rng = random.Random(seed)
    records = []
    for i in range(per_class):
        for label in CLASSES:
            records.append(synthetic(label, rng, second=2 * len(records)))
    return records


# --- M3: the columns ----------------------------------------------------------------------------

EXPECTED_COLUMNS = [
    "packet_count", "packet_rate", "syn_count", "ack_count", "syn_ack_ratio", "unique_ports", "conns_per_ip",
    "new_conns", "http_requests", "protocol_counts.tcp", "protocol_counts.udp", "protocol_counts.icmp",
    "new_conns_per_port.22", "new_conns_per_port.80", "new_conns_per_port.other_max",
    "completed_conns_per_port.22", "completed_conns_per_port.80", "completed_conns_per_port.other_max",
    "recent_new_conns_per_port.22", "recent_new_conns_per_port.80", "recent_new_conns_per_port.other_max",
    "recent_completed_conns_per_port.22", "recent_completed_conns_per_port.80",
    "recent_completed_conns_per_port.other_max",
]


def test_columns_are_the_24_of_m3():
    assert list(ml.FEATURE_COLUMNS) == EXPECTED_COLUMNS
    assert len(ml.FEATURE_COLUMNS) == 24


def test_no_column_identifies_a_host_or_a_time():
    forbidden = ("src_ip", "src_macs", "ts", "window_end", "label", "part")
    for column in ml.FEATURE_COLUMNS:
        top = column.split(".", 1)[0]
        assert top not in forbidden
        assert top in golden_record()["features"], column


def test_columns_cover_every_extractor_feature_but_the_two_constants():
    """A new feature key in the extractor makes this fail, so M3 is revisited deliberately."""
    used = {column.split(".", 1)[0] for column in ml.FEATURE_COLUMNS}
    assert set(golden_record()["features"]) - used == {"window_seconds", "recent_horizon_seconds"}


def test_identity_fields_do_not_change_the_row():
    a = golden_record()
    b = copy.deepcopy(a)
    b.update(src_ip="192.168.56.40", src_macs=["08:00:27:00:00:40"], ts="2026-10-31T10:00:00Z",
             window_end="2026-10-31T10:00:02Z", label="SYN_FLOOD", part="M")
    assert ml.feature_row(a) == ml.feature_row(b)


@pytest.mark.parametrize("counts, expected", [
    ({"22": 3, "80": 5, "443": 7, "8080": 2}, (3.0, 5.0, 7.0)),
    ({}, (0.0, 0.0, 0.0)),
    ({"22": 4}, (4.0, 0.0, 0.0)),
    ({"80": 9, "21": 1}, (0.0, 9.0, 1.0)),
])
def test_per_port_dicts_flatten_to_22_80_and_the_largest_other(counts, expected):
    record = golden_record()
    for key in ml.PORT_DICTS:
        record["features"][key] = dict(counts)
    row = dict(zip(ml.FEATURE_COLUMNS, ml.feature_row(record)))
    for key in ml.PORT_DICTS:
        assert (row[f"{key}.22"], row[f"{key}.80"], row[f"{key}.other_max"]) == expected


def test_golden_record_row():
    row = dict(zip(ml.FEATURE_COLUMNS, ml.feature_row(golden_record())))
    assert row["packet_count"] == 10 and row["syn_ack_ratio"] == 10.0
    assert row["protocol_counts.tcp"] == 10
    # Ports 20..29 at 1 each: port 22 is 1, port 80 absent, the largest other is 1.
    assert (row["new_conns_per_port.22"], row["new_conns_per_port.80"], row["new_conns_per_port.other_max"]) == (1, 0, 1)
    assert row["completed_conns_per_port.other_max"] == 0


@pytest.mark.parametrize("break_it", [
    lambda f: f.pop("syn_count"),
    lambda f: f.pop("recent_new_conns_per_port"),
    lambda f: f.update(packet_rate="fast"),
    lambda f: f.update(protocol_counts=None),
])
def test_a_missing_or_bad_feature_is_refused(break_it):
    record = golden_record()
    break_it(record["features"])
    with pytest.raises(ml.MlError):
        ml.feature_row(record)


def test_target_uses_class_order_and_missing_label_is_benign():
    records = [golden_record() for _ in range(3)]
    records[0]["label"] = None
    records[1]["label"] = "SSH_BRUTEFORCE"
    records[2]["label"] = "PORT_SCAN"
    assert ml.target(records).tolist() == [0, CLASSES.index("SSH_BRUTEFORCE"), CLASSES.index("PORT_SCAN")]


# --- M1/M2: what a model may be trained on ------------------------------------------------------

@pytest.mark.parametrize("names", [["eval-03"], ["eval-01", "eval-03"], ["calibration"]])
def test_training_refuses_any_capture_but_eval_01_02(names):
    with pytest.raises(ml.MlError, match="M1"):
        ml.train("rf", synthetic_set(), names)


def test_leave_one_capture_out_refuses_other_captures():
    with pytest.raises(ml.MlError, match="M6"):
        ml.leave_one_capture_out("rf", {"eval-01": synthetic_set(1), "eval-03": synthetic_set(2)})


def test_training_needs_every_class():
    records = [r for r in synthetic_set() if r["label"] != "PORT_SCAN"]
    with pytest.raises(ml.MlError, match="PORT_SCAN"):
        ml.train("rf", records, ["eval-01"])


def test_capture_name():
    assert ml.capture_name("data/evaluation/eval-01.labelled.jsonl") == "eval-01"


# --- M5: determinism ----------------------------------------------------------------------------

@pytest.mark.parametrize("name", ml.MODEL_NAMES)
def test_two_trainings_give_the_same_model_and_predictions(name):
    records = synthetic_set(1)
    test = synthetic_set(2, per_class=4)
    a = ml.train(name, records, ["eval-01"])
    b = ml.train(name, records, ["eval-01"])
    assert np.array_equal(ml.probabilities(a, test), ml.probabilities(b, test))
    assert ml.sha256_bytes(ml.model_bytes(a)) == ml.sha256_bytes(ml.model_bytes(b))


@pytest.mark.parametrize("name", ml.MODEL_NAMES)
def test_models_learn_the_synthetic_classes(name):
    model = ml.train(name, synthetic_set(1), ["eval-01"])
    test = synthetic_set(2, per_class=3)
    predicted = [CLASSES[i] for i in np.argmax(ml.probabilities(model, test), axis=1)]
    right = sum(p == r["label"] for p, r in zip(predicted, test))
    assert right >= 0.9 * len(test)


def test_hyperparameters_are_those_of_m5():
    rf = ml.make_model("rf").get_params()
    assert (rf["n_estimators"], rf["class_weight"], rf["random_state"]) == (300, "balanced_subsample", 20261119)
    xgb = ml.make_model("xgb").get_params()
    assert (xgb["n_estimators"], xgb["max_depth"], xgb["learning_rate"], xgb["objective"], xgb["random_state"],
            xgb["n_jobs"]) == (300, 4, 0.1, "multi:softprob", 20261119, 1)
    with pytest.raises(ml.MlError):
        ml.make_model("svm")


# --- M7: from prediction to alert, the filter of the other detectors -----------------------------

class FixedProba:
    """A stand-in estimator that returns given probability rows."""

    classes_ = np.arange(len(CLASSES))

    def __init__(self, rows):
        self.rows = np.array(rows, dtype=float)

    def predict_proba(self, x):
        return self.rows[: len(x)]


def one_hot(label: str, p: float) -> list[float]:
    rest = (1 - p) / (len(CLASSES) - 1)
    return [p if name == label else rest for name in CLASSES]


@pytest.mark.parametrize("src_ip", ["192.168.56.10", "192.168.56.20", "192.168.56.30", "192.168.56.1",
                                    "192.168.56.40"])
@pytest.mark.parametrize("label", ATTACK_TYPES)
@pytest.mark.parametrize("confidence", [0.3, 0.49, 0.5, 0.9])
def test_filter_parity_with_the_llm_path(src_ip, label, confidence):
    """The same class, source and confidence survive the evaluation filter for ML exactly as for the LLM."""
    record = golden_record()
    record["src_ip"] = src_ip
    ml_kept = evaluation_filter().apply([ml.alert_for(record, label, confidence, "rf")])
    llm_kept = evaluation_filter().apply([decision_alert(record, label, confidence, "reason")])
    assert len(ml_kept) == len(llm_kept)


def test_protected_host_drops_only_reply_shaped_classes():
    record = golden_record()
    record["src_ip"] = "192.168.56.20"
    kept = {label for label in ATTACK_TYPES
            if evaluation_filter().apply([ml.alert_for(record, label, 0.9, "rf")])}
    assert kept == set(ATTACK_TYPES) - {"PORT_SCAN", "ICMP_FLOOD"}


def test_predict_alerts_filtered_and_unfiltered():
    records = [golden_record() for _ in range(4)]
    for i, record in enumerate(records):
        record["ts"] = f"2026-10-17T10:00:0{2 * i}Z"
    model = ml.TrainedModel("rf", FixedProba([one_hot("SYN_FLOOD", 0.9), one_hot(BENIGN, 0.9),
                                              one_hot("HTTP_FLOOD", 0.4), one_hot("SSH_BRUTEFORCE", 0.6)]),
                            ("eval-01",), 0.0)
    unfiltered = ml.predict_alerts(model, records, None)
    filtered = ml.predict_alerts(model, records, evaluation_filter())
    assert [a["attack_type"] for a in unfiltered] == ["SYN_FLOOD", "HTTP_FLOOD", "SSH_BRUTEFORCE"]
    assert [a["attack_type"] for a in filtered] == ["SYN_FLOOD", "SSH_BRUTEFORCE"]
    assert filtered[0]["confidence"] == pytest.approx(0.9)
    assert filtered[0]["evidence"] == {"detector": "ml", "model": "rf"}
    assert filtered[0]["rule"] == "syn_flood"


def test_a_tie_goes_to_the_earlier_class():
    record = golden_record()
    row = [0.0] * len(CLASSES)
    row[CLASSES.index("SYN_FLOOD")] = row[CLASSES.index("HTTP_FLOOD")] = 0.5
    model = ml.TrainedModel("rf", FixedProba([row]), ("eval-01",), 0.0)
    assert [a["attack_type"] for a in ml.predict_alerts(model, [record], None)] == ["SYN_FLOOD"]
    row = [0.5 if name in (BENIGN, "PORT_SCAN") else 0.0 for name in CLASSES]
    model = ml.TrainedModel("rf", FixedProba([row]), ("eval-01",), 0.0)
    assert ml.predict_alerts(model, [record], None) == []


def test_alerts_carry_the_record_identity_and_macs():
    record = golden_record()
    record.update(src_ip="192.168.56.10", src_macs=["08:00:27:00:00:10"])
    model = ml.TrainedModel("xgb", FixedProba([one_hot("UDP_FLOOD", 0.8)]), ("eval-01",), 0.0)
    alert = ml.predict_alerts(model, [record], evaluation_filter())[0]
    assert (alert["ts"], alert["window_end"], alert["src_ip"]) == (record["ts"], record["window_end"], record["src_ip"])
    assert list(alert["src_macs"]) == ["08:00:27:00:00:10"]


def test_model_classes_must_be_the_seven():
    bad = FixedProba([one_hot(BENIGN, 0.9)])
    bad.classes_ = np.arange(6)
    with pytest.raises(ml.MlError):
        ml.probabilities(ml.TrainedModel("rf", bad, ("eval-01",), 0.0), [golden_record()])


# --- M6: leave-one-capture-out ------------------------------------------------------------------

def test_leave_one_capture_out_trains_on_the_other_capture():
    captures = {"eval-01": synthetic_set(1), "eval-02": synthetic_set(2)}
    folds = ml.leave_one_capture_out("rf", captures, timings=True, permutation=False)
    assert [(f.test, f.model.trained_on) for f in folds] == [("eval-01", ("eval-02",)), ("eval-02", ("eval-01",))]
    assert all(len(f.timings_ms) == len(captures[f.test]) for f in folds)
    assert all(f.size_bytes > 0 for f in folds)
    assert all(len(f.unfiltered) >= len(f.filtered) for f in folds)


@pytest.mark.parametrize("name", ml.MODEL_NAMES)
def test_importances_name_every_column(name):
    model = ml.train(name, synthetic_set(1), ["eval-01"])
    impurity = ml.impurity_scores(model)
    assert list(impurity) == list(ml.FEATURE_COLUMNS)
    assert sum(impurity.values()) == pytest.approx(1.0)
    perm = ml.permutation_scores(model, synthetic_set(2, per_class=3), repeats=2)
    assert list(perm) == list(ml.FEATURE_COLUMNS)


# --- M8: the freeze guard -----------------------------------------------------------------------

def test_every_capture_needs_the_frozen_hash():
    for capture in ("eval-01", "eval-02", "eval-03"):
        ml.check_frozen("rf", "a" * 64, capture, frozen={"rf": "a" * 64})
        with pytest.raises(ml.ModelNotFrozen):
            ml.check_frozen("rf", "0" * 64, capture, frozen={"rf": "a" * 64})


def test_the_frozen_hashes_are_those_of_a3():
    assert ml.FROZEN_MODEL_SHA256 == {
        "rf": "007ff7f8734f48b572f0c60d8c84c6350ed0c2b15eb7d5fafe38cf7e00aa3866",
        "xgb": "245ed919cd2f95c8f1495a88ea29fec354d1c7d6fc925559a0b39c58076c117a",
    }
    with pytest.raises(ml.ModelNotFrozen, match="no frozen"):
        ml.check_frozen("rf", "0" * 64, "eval-03", frozen={})
    with pytest.raises(ml.ModelNotFrozen, match="not"):
        ml.check_frozen("rf", "0" * 64, "eval-03")


def test_the_committed_model_files_are_the_frozen_ones():
    for name, digest in ml.FROZEN_MODEL_SHA256.items():
        path = Path(__file__).resolve().parents[1] / "experiments" / "ml" / f"{name}.pkl"
        assert ml.sha256_bytes(path.read_bytes()) == digest


def test_a_held_out_capture_needs_the_frozen_hash(tmp_path):
    model = ml.train("rf", synthetic_set(1), ["eval-01"])
    path = tmp_path / "rf.pkl"
    digest = ml.save_model(model, path)
    with pytest.raises(ml.ModelNotFrozen, match="not"):
        ml.load_model("rf", path, "eval-03", frozen={"rf": "f" * 64})
    loaded = ml.load_model("rf", path, "eval-03", frozen={"rf": digest})
    test = synthetic_set(2, per_class=2)
    assert np.array_equal(ml.probabilities(loaded, test), ml.probabilities(model, test))


def test_the_hash_is_checked_before_unpickling(tmp_path):
    path = tmp_path / "rf.pkl"
    path.write_bytes(b"not a pickle at all")
    with pytest.raises(ml.ModelNotFrozen):
        ml.load_model("rf", path, "eval-03", frozen={"rf": "f" * 64})


# --- A4: the eval-03 run and its predictions file -------------------------------------------------

def _capture(records):
    from ptyxiaki.eval.compare import Capture

    return Capture("eval-01", Path("data/evaluation/eval-01.labelled.jsonl"), records, [])


def test_rows_give_the_same_alerts_as_predict_alerts():
    from ptyxiaki.eval import ml_eval03

    model = ml.train("xgb", synthetic_set(1), ["eval-01"])
    records = synthetic_set(2, per_class=3)
    rows = ml_eval03.predict_rows(model, records)
    assert len(rows) == len(records) and all(r["ms"] >= 0 and len(r["proba"]) == 7 for r in rows)
    for alert_filter in (None, evaluation_filter):
        expected = ml.predict_alerts(model, records, alert_filter() if alert_filter else None)
        got = ml_eval03.alerts_from_rows(records, rows, "xgb", alert_filter() if alert_filter else None)
        assert got == expected


def test_the_predictions_file_is_written_once_and_its_header_is_checked(tmp_path):
    from ptyxiaki.eval import ml_eval03

    records = synthetic_set(2, per_class=2)
    capture = _capture(records)
    header = {"model": "rf", "model_sha256": "a" * 64, "capture": "eval-01", "labelled_sha256": "b" * 64,
              "windows": len(records)}
    path = tmp_path / "p.jsonl"
    rows = [{"ts": r["ts"], "window_end": r["window_end"], "src_ip": r["src_ip"], "label_pred": BENIGN,
             "confidence": 0.9, "proba": [0.9] + [0.0] * 6, "ms": 1.0} for r in records]
    ml_eval03.write_predictions(path, header, rows)
    with pytest.raises(ml_eval03.PredictionsExist):
        ml_eval03.write_predictions(path, header, rows)
    read_header, read_rows = ml_eval03.read_predictions(path)
    assert read_rows == rows
    ml_eval03.check_header(read_header, "rf", capture, "b" * 64, frozen={"rf": "a" * 64})
    for frozen, sha, name in (({"rf": "c" * 64}, "b" * 64, "rf"), ({"rf": "a" * 64}, "d" * 64, "rf"),
                              ({"xgb": "a" * 64}, "b" * 64, "xgb")):
        with pytest.raises(ml.MlError, match="refused"):
            ml_eval03.check_header(read_header, name, capture, sha, frozen=frozen)


def test_rows_must_cover_every_record():
    from ptyxiaki.eval import ml_eval03

    records = synthetic_set(2, per_class=1)
    model = ml.train("rf", synthetic_set(1), ["eval-01"])
    rows = ml_eval03.predict_rows(model, records)[:-1]
    with pytest.raises(ml.MlError):
        ml_eval03.alerts_from_rows(records, rows, "rf", None)


def test_the_run_refuses_a_model_file_that_is_not_frozen(tmp_path):
    from ptyxiaki.eval import ml_eval03
    from ptyxiaki.eval.compare import Capture

    model = ml.train("rf", synthetic_set(1), ["eval-01"])
    ml.save_model(model, tmp_path / "rf.pkl")
    capture = Capture("eval-03", Path("data/evaluation/eval-03.labelled.jsonl"), synthetic_set(2, per_class=1), [])
    ml.save_model(ml.train("xgb", synthetic_set(1), ["eval-01"]), tmp_path / "xgb.pkl")
    with pytest.raises(ml.ModelNotFrozen):
        ml_eval03.predict_capture(capture, "b" * 64, model_dir=tmp_path)
    assert list(tmp_path.glob("*.predictions.jsonl")) == []


# --- A5: fixes after /code-review (each test failed before its fix) -------------------------------

def test_a_training_capture_name_does_not_skip_the_hash_check(tmp_path):
    path = tmp_path / "rf.pkl"
    ml.save_model(ml.train("rf", synthetic_set(1), ["eval-01"]), path)
    with pytest.raises(ml.ModelNotFrozen):
        ml.load_model("rf", path, "eval-01", frozen={"rf": "f" * 64})


def test_load_model_returns_the_digest_it_checked(tmp_path):
    path = tmp_path / "rf.pkl"
    digest = ml.save_model(ml.train("rf", synthetic_set(1), ["eval-01"]), path)
    assert ml.load_model("rf", path, "eval-03", frozen={"rf": digest}).sha256 == digest


@pytest.mark.parametrize("count", ["x", None, True, [1]])
def test_a_bad_per_port_count_is_refused(count):
    record = golden_record()
    record["features"]["new_conns_per_port"] = {"22": count}
    with pytest.raises(ml.MlError):
        ml.feature_row(record)


def test_severity_is_the_llm_paths_table():
    from ptyxiaki.detect.llm import detector

    assert ml.SEVERITY is detector.SEVERITY


def test_a_header_without_a_hash_is_refused_when_nothing_is_frozen():
    from ptyxiaki.eval import ml_eval03

    records = synthetic_set(2, per_class=1)
    header = {"model": "rf", "capture": "eval-01", "labelled_sha256": "b" * 64, "windows": len(records)}
    with pytest.raises(ml.MlError, match="refused"):
        ml_eval03.check_header(header, "rf", _capture(records), "b" * 64, frozen={})


def test_the_run_checks_every_model_before_predicting_any(tmp_path):
    from ptyxiaki.eval import ml_eval03
    from ptyxiaki.eval.compare import Capture

    digest = ml.save_model(ml.train("rf", synthetic_set(1), ["eval-01"]), tmp_path / "rf.pkl")
    capture = Capture("eval-03", Path("data/evaluation/eval-03.labelled.jsonl"), synthetic_set(2, per_class=1), [])
    # xgb.pkl is missing: nothing may be written, not even the rf predictions.
    with pytest.raises(ml.MlError):
        ml_eval03.predict_capture(capture, "b" * 64, tmp_path, frozen={"rf": digest, "xgb": "a" * 64})
    assert list(tmp_path.glob("*.predictions.jsonl")) == []


def test_the_run_refuses_if_any_predictions_file_exists(tmp_path):
    from ptyxiaki.eval import ml_eval03
    from ptyxiaki.eval.compare import Capture

    frozen = {name: ml.save_model(ml.train(name, synthetic_set(1), ["eval-01"]), tmp_path / f"{name}.pkl")
              for name in ml.MODEL_NAMES}
    capture = Capture("eval-03", Path("data/evaluation/eval-03.labelled.jsonl"), synthetic_set(2, per_class=1), [])
    ml_eval03.predictions_path("eval-03", "xgb", tmp_path).write_text("{}\n", encoding="utf-8")
    with pytest.raises(ml_eval03.PredictionsExist):
        ml_eval03.predict_capture(capture, "b" * 64, tmp_path, frozen=frozen)
    assert not ml_eval03.predictions_path("eval-03", "rf", tmp_path).exists()
    ml_eval03.predictions_path("eval-03", "xgb", tmp_path).unlink()
    paths = ml_eval03.predict_capture(capture, "b" * 64, tmp_path, frozen=frozen)
    assert [p.name for p in paths] == ["eval-03.rf.predictions.jsonl", "eval-03.xgb.predictions.jsonl"]


def test_the_manifest_must_name_the_frozen_models():
    from ptyxiaki.eval import ml_eval03

    manifest = {"models": {"rf": {"sha256": "a" * 64}, "xgb": {"sha256": "b" * 64}}}
    ml_eval03.check_manifest(manifest, frozen={"rf": "a" * 64, "xgb": "b" * 64})
    with pytest.raises(ml.MlError, match="models.json"):
        ml_eval03.check_manifest(manifest, frozen={"rf": "a" * 64, "xgb": "c" * 64})


def test_the_libraries_must_be_those_the_models_were_trained_with():
    from ptyxiaki.eval import ml_eval03

    trained = {"python": "3.14.4", "numpy": "2.5.4", "scikit-learn": "1.9.1", "xgboost": "3.4.1"}
    ml_eval03.check_versions(trained, dict(trained, python="3.14.5"))  # Python patch level is not checked
    with pytest.raises(ml.MlError, match="scikit-learn"):
        ml_eval03.check_versions(trained, dict(trained, **{"scikit-learn": "1.10.0"}))


def test_ml_train_does_not_overwrite_the_models(tmp_path):
    from ptyxiaki.eval import ml_report

    (tmp_path / "rf.pkl").write_bytes(b"frozen")
    with pytest.raises(ml.MlError, match="overwrite"):
        ml_report.train_final(tmp_path, paths=["data/evaluation/eval-01.labelled.jsonl"])
    assert (tmp_path / "rf.pkl").read_bytes() == b"frozen"


def test_per_window_rows_and_batch_rows_agree():
    model = ml.train("xgb", synthetic_set(1), ["eval-01"])
    records = synthetic_set(2, per_class=2)
    batch = ml.prediction_rows(model, records)
    timed = ml.prediction_rows(model, records, timed=True)
    assert [r["label_pred"] for r in batch] == [r["label_pred"] for r in timed]
    assert np.allclose([r["proba"] for r in batch], [r["proba"] for r in timed], rtol=0, atol=1e-6)
    assert all("ms" in r for r in timed) and all("ms" not in r for r in batch)
