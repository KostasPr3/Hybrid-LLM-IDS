"""Phase 5C amendment (eval.cicids2017_amend) and A3 helpers (eval.cicids2017_calibrate)."""

import numpy as np

from ptyxiaki.eval import CLASSES
from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval import cicids2017_amend as am
from ptyxiaki.eval import cicids2017_calibrate as cal
from ptyxiaki.eval.label import Episode, label_for_record

NAT = cic.NAT_ADDRESS
T = 1499270000  # an even second


def _row(second, dst, proto, port, src=NAT):
    return cic.Row(second, src, dst, proto, port, True, 1, 0, 0, 0, 0, 0, 0, second + 0.1, second + 0.2)


def _record(ts, src=NAT):
    return {"src_ip": src, "ts": cic.to_iso_precise(ts), "window_end": cic.to_iso_precise(ts + 2),
            "features": {"window_seconds": 2.0}}


def test_nat_window_explained_only_by_firewall_https_or_time_exceeded():
    clients = {("192.168.10.51", 40000)}
    assert am.nat_window_is_explained([_row(T, "192.168.10.51", 6, 40000)], clients)
    assert am.nat_window_is_explained([_row(T, "192.168.10.14", 1, 11)], clients)
    assert not am.nat_window_is_explained([], clients)  # nothing seen: not explained
    assert not am.nat_window_is_explained([_row(T, "192.168.10.51", 6, 40000), _row(T, cic.WEB_SERVER, 6, 80)], clients)
    assert not am.nat_window_is_explained([_row(T, "192.168.10.15", 1, 3)], clients)  # ICMP unreachable


def test_merge_windows_joins_only_consecutive_windows():
    assert am.merge_windows([(4, 6), (0, 2), (2, 4), (10, 12)]) == [(0, 6), (10, 12)]


def test_nat_lines_turn_unexplained_benign_windows_out_of_scope_and_leave_attacks_alone():
    episodes = [Episode("HTTP_FLOOD", NAT, T + 10, T + 20)]
    records = [_record(T), _record(T + 2), _record(T + 4), _record(T + 10), _record(T + 30)]
    rows = [_row(T, cic.WEB_SERVER, 6, 80), _row(T + 2, cic.WEB_SERVER, 6, 80),
            _row(T + 4, "192.168.10.51", 6, 40000), _row(T + 30, cic.WEB_SERVER, 6, 0)]
    lines, counts = am.nat_lines(records, episodes, rows, {("192.168.10.51", 40000)})
    assert counts == {"out of scope": 3, "benign, explained": 1}
    spans = [(line["t_start"], line["t_end"]) for line in lines]
    assert spans == [(cic.to_iso_precise(T), cic.to_iso_precise(T + 4)),
                     (cic.to_iso_precise(T + 30), cic.to_iso_precise(T + 32))]
    from ptyxiaki.eval.label import Episode as E

    amended = episodes + [E.from_dict(line) for line in lines]
    labels = [label_for_record(r, amended) for r in records]  # the single-attacker guard does not trip
    assert labels == ["OUT_OF_SCOPE", "OUT_OF_SCOPE", "BENIGN", "HTTP_FLOOD", "OUT_OF_SCOPE"]


def test_nat_rule_checks_172_16_0_2_like_172_16_0_1():
    """Spec amendment 2026-11-22, item 4: a .2 window of ICMP time-exceeded only stays BENIGN (review 2026-11-24)."""
    two = "172.16.0.2"
    records = [_record(T, two), _record(T + 2, two), _record(T + 4, two)]
    rows = [_row(T, "192.168.10.14", 1, 11, src=two), _row(T + 2, cic.WEB_SERVER, 6, 80, src=two)]
    lines, counts = am.nat_lines(records, [], rows, set())
    assert counts == {"benign, explained": 1, "out of scope": 2}  # T+4 has no packet: not explained
    assert [(line["src_ip"], line["t_start"], line["t_end"]) for line in lines] == [
        (two, cic.to_iso_precise(T + 2), cic.to_iso_precise(T + 6))]


def test_amended_label_refuses_a_day_whose_extraction_has_not_finished(tmp_path, capsys):
    (tmp_path / "logs").mkdir()
    out = am.amended_labelled(tmp_path, "friday")
    assert am.main(["label", "--day", "friday", "--data-dir", str(tmp_path)]) == 2
    (tmp_path / "logs" / "friday.extract.log").write_text("still running\n", encoding="utf-8")
    assert am.main(["label", "--day", "friday", "--data-dir", str(tmp_path)]) == 2
    assert "has not finished" in capsys.readouterr().err
    assert not out.exists() and not out.parent.exists()


def test_measure_writes_the_frozen_bytes_of_calibration_data_on_every_platform(tmp_path, monkeypatch):
    """The freeze list pins one JSON line ending in CRLF (written on Windows); a re-measure gives the same bytes."""
    import argparse
    import hashlib
    import json

    data = json.loads(cal.DATA_JSON.read_bytes())
    freeze = json.loads((cal.DATA_JSON.parent / "freeze.json").read_bytes())
    target = tmp_path / "calibration-data.json"
    monkeypatch.setattr(cal, "measure", lambda data_dir: data)
    monkeypatch.setattr(cal, "DATA_JSON", target)
    assert cal.cmd_measure(argparse.Namespace(data_dir=str(tmp_path))) == 0
    written = target.read_bytes()
    assert written.endswith(b"}\r\n") and written.count(b"\r\n") == 1
    assert hashlib.sha256(written).hexdigest() == freeze["files"]["calibration_data"]["sha256"]


def test_gap_threshold_midpoint_and_no_gap():
    assert cal.gap_threshold(4, 10, True) == 7  # (4+10)/2 = 7, 7 > 4 and <= 10
    assert cal.gap_threshold(4, 9, True) == 7  # 6.5 -> 7
    assert cal.gap_threshold(70.0, 84.0, False) == 77.0
    assert cal.gap_threshold(10, 10, True) is None
    assert cal.gap_threshold(12, 3, True) is None


def test_padded_model_gives_seven_columns():
    class Stub:
        def predict_proba(self, x):
            return np.tile([0.2, 0.8], (len(x), 1))

    present = [CLASSES.index("BENIGN"), CLASSES.index("PORT_SCAN")]
    model = cal.PaddedModel(Stub(), present, encoded=True)
    proba = model.predict_proba(np.zeros((3, 24)))
    assert proba.shape == (3, len(CLASSES))
    assert np.allclose(proba[:, CLASSES.index("PORT_SCAN")], 0.8)
    assert list(model.classes_) == list(range(len(CLASSES)))
    assert set(model.predict(np.zeros((1, 24)))) == {CLASSES.index("PORT_SCAN")}


def _data(benign, attack):
    """Synthetic `measure` output: every rule gets the same benign histogram and attack values."""
    rules = [m.rule for m in cal.RULES]
    return {"benign": {r: sorted(benign.items()) for r in rules}, "benign_silent": {r: [] for r in rules},
            "benign_top": {r: [] for r in rules},
            "attack": {"ssh_bruteforce": [[v, False, "tuesday", "t"] for v in attack]}}


def test_rule_table_gap_gives_a_threshold_and_no_gap_or_no_attack_stays_open():
    table = {row["rule"]: row for row in cal.rule_table(_data({0: 100, 2: 5}, [10, 12]))}
    assert table["ssh_bruteforce"]["gap"] and table["ssh_bruteforce"]["proposal"] == 6
    assert table["syn_flood"]["attack_windows"] == 0 and "proposal" not in table["syn_flood"]
    assert [o["name"] for o in table["syn_flood"]["options"]] == ["lab value (condition T)", "just over the benign maximum"]
    overlap = {row["rule"]: row for row in cal.rule_table(_data({0: 100, 11: 1}, [10, 12]))}["ssh_bruteforce"]
    assert not overlap["gap"] and overlap["proposal"] is None
    options = {o["name"]: o for o in overlap["options"]}
    assert options["just over the benign maximum"]["threshold"] == 12
    assert options["just over the benign maximum"]["benign_alerts"] == 0
    assert options["just over the benign maximum"]["attack_caught"] == 1


def test_open_rule_takes_the_larger_of_lab_and_just_over_the_benign_maximum():
    """Amendment 2026-11-22 (b): no gap, or no attack of the class -> max(lab, just over the benign maximum)."""
    # benign max 2: ssh (lab 9) has a gap; every other rule has no attack window and keeps a lab value above 2
    table = {row["rule"]: row for row in cal.rule_table(_data({0: 100, 2: 5}, [10, 12]))}
    assert cal.open_rule_threshold(table["syn_flood"]) == (200.0, "lab value (condition T)")
    assert cal.open_rule_threshold(table["http_flood"]) == (78.0, "lab value (condition T)")
    # benign max 500 is over every lab value: the threshold goes just over it (integer metric +1, rate +0.1)
    high = {row["rule"]: row for row in cal.rule_table(_data({0: 100, 500: 1}, [10, 12]))}
    assert cal.open_rule_threshold(high["port_scan"]) == (501.0, "just over the benign maximum")
    assert cal.open_rule_threshold(high["udp_flood"]) == (500.1, "just over the benign maximum")
    assert cal.decided_thresholds(list(high.values()))["ssh_bruteforce"] == 501.0  # no gap now


def test_decided_thresholds_on_the_calibration_data_match_the_users_decision():
    """The numbers the user approved on 2026-11-22 (amendment (b)), from the committed measure output."""
    import json
    from pathlib import Path

    data = json.loads(Path(cal.DATA_JSON).read_text(encoding="utf-8"))
    table = cal.rule_table(data)
    assert cal.decided_thresholds(table) == {"ssh_bruteforce": 6.0, "http_flood": 92.6, "port_scan": 170.0,
                                             "syn_flood": 200.0, "udp_flood": 1193.6, "icmp_flood": 100.0}
    z = cal.zone_table(data, "http_flood", 92.6, False)
    c07 = next(c for c in z["escalate_candidates"] if c["factor"] == 0.7)
    assert (c07["escalate_min"], z["confirm_max"]) == (64.8, 116)
    z = cal.zone_table(data, "ssh_bruteforce", 6.0, True)
    c07 = next(c for c in z["escalate_candidates"] if c["factor"] == 0.7)
    assert (c07["escalate_min"], z["confirm_max"]) == (5, 8)


def test_local_rules_writes_every_rule_with_the_e5b_counts():
    import json
    from pathlib import Path

    table = cal.rule_table(json.loads(Path(cal.DATA_JSON).read_text(encoding="utf-8")))
    text = cal.local_rules_text(table, cal.decided_thresholds(table))
    active = [line for line in text.splitlines() if line.startswith("alert ")]
    assert len(active) == 6 and "<open>" not in text and "OPEN" not in text
    expected = {"1000001": "track by_dst, count 170,", "1000002": "track by_src, count 200,",
                "1000003": "track by_src, count 2388,", "1000004": "track by_src, count 200,",
                "1000005": "track by_src, count 186,", "1000006": "detection_filter: track by_src, count 5, seconds 60"}
    for sid, part in expected.items():
        line = next(a for a in active if f"sid:{sid};" in a)
        assert part in line, line
    # the report's table uses the same translation as the file (count >= 2R, rounded up)
    counts = cal.suricata_counts(cal.decided_thresholds(table))
    assert counts["udp_flood (sid 1000003)"] == "UDP by_src, count 2388, seconds 2"
    assert counts["http_flood (sid 1000005)"] == "HTTP request lines by_src, count 186, seconds 2"


def test_training_windows_leave_out_only_c6_empty_attack_windows():
    def rec(label, **features):
        return {"label": label, "features": features}

    assert cal.is_training_window(rec("BENIGN"))  # benign is never empty, even with no traffic
    assert not cal.is_training_window(rec("PORT_SCAN", unique_ports=1))
    assert cal.is_training_window(rec("PORT_SCAN", unique_ports=2))
    assert not cal.is_training_window(rec("HTTP_FLOOD", http_requests=0))
    assert cal.is_training_window(rec("HTTP_FLOOD", http_requests=3))
    assert not cal.is_training_window(rec("SSH_BRUTEFORCE", completed_conns_per_port={"22": 0}))
    assert cal.is_training_window(rec("SSH_BRUTEFORCE", completed_conns_per_port={"22": 1}))


def test_padded_model_pickles_under_its_own_module():
    """A model trained by `python -m ...cicids2017_calibrate train` must load anywhere (not `__main__.PaddedModel`)."""
    import pickle

    from sklearn.dummy import DummyClassifier

    from ptyxiaki.eval.padded_model import PaddedModel

    assert cal.PaddedModel is PaddedModel and PaddedModel.__module__ == "ptyxiaki.eval.padded_model"
    x, y = np.zeros((4, 24)), np.array([0, 0, 5, 5])
    model = PaddedModel(DummyClassifier().fit(x, y), [0, 5], False)
    data = pickle.dumps(model, protocol=5)
    assert b"__main__" not in data and b"ptyxiaki.eval.padded_model" in data
    assert pickle.loads(data).predict_proba(x).shape == (4, len(CLASSES))
