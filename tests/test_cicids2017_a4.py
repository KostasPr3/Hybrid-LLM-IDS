"""Phase 5C A4 (eval.cicids2017_a4): the freeze guard, the hybrid cap count, the scoring helpers."""

import hashlib
import json

import pytest

from ptyxiaki.detect.hybrid.router import Router
from ptyxiaki.detect.hybrid.zones import load_zones
from ptyxiaki.detect.rules.engine import load_rules
from ptyxiaki.eval import cicids2017_a4 as a4
from ptyxiaki.eval.metrics import predictions_from_alerts
from ptyxiaki.eval.site import REPO_ROOT


def _freeze(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    document = {"files": {name: {"path": f"data:{name}", "sha256": hashlib.sha256(text.encode()).hexdigest()}
                          for name, text in files.items()}}
    path = tmp_path / "freeze.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_freeze_check_passes_on_the_frozen_files_and_refuses_any_change(tmp_path):
    path, digest = _freeze(tmp_path, {"a.txt": "one", "b.txt": "two"})
    assert set(a4.check_freeze(tmp_path, path, digest)["files"]) == {"a.txt", "b.txt"}
    with pytest.raises(a4.FreezeError, match="not the frozen"):
        a4.check_freeze(tmp_path, path, "0" * 64)  # the list itself changed
    (tmp_path / "b.txt").write_text("changed", encoding="utf-8")
    with pytest.raises(a4.FreezeError, match="b.txt"):
        a4.check_freeze(tmp_path, path, digest)
    (tmp_path / "b.txt").unlink()
    with pytest.raises(a4.FreezeError, match="missing"):
        a4.check_freeze(tmp_path, path, digest)


def test_the_committed_freeze_list_is_the_frozen_one():
    data = a4.FREEZE_FILE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == a4.FROZEN_FREEZE_SHA256
    freeze = json.loads(data)
    assert set(freeze["files"]) == set(a4.freeze_entries(a4.DEFAULT_DATA_DIR))
    for name, entry in freeze["files"].items():
        if not entry["path"].startswith(a4.DATA_PREFIX):  # the repo files can be checked anywhere
            assert a4.sha256_file(REPO_ROOT / entry["path"]) == entry["sha256"], name
    assert freeze["files"]["t_rf"]["sha256"] == a4.ml.FROZEN_MODEL_SHA256["rf"]
    assert freeze["files"]["t_xgb"]["sha256"] == a4.ml.FROZEN_MODEL_SHA256["xgb"]
    assert freeze["files"]["r_rf"]["sha256"].startswith("487e396d0f9b")
    assert freeze["files"]["r_xgb"]["sha256"].startswith("f8bb25c1d75b")


def test_r_zones_and_thresholds_are_the_approved_ones_and_agree_with_the_rules():
    zones = load_zones(REPO_ROOT / "config/sites/cicids2017-hybrid-zones.json")
    bounds = {name: (z.escalate_min, z.threshold, z.confirm_max) for name, z in zones.zones.items()}
    assert bounds == {"ssh_bruteforce": (5, 6, 8), "http_flood": (64.8, 92.6, 116)}
    thresholds = a4.r_thresholds(a4.DEFAULT_DATA_DIR)
    assert thresholds == {"ssh_bruteforce": {"min_attempts": 6}, "http_flood": {"min_http_rate": 92.6},
                          "port_scan": {"min_unique_ports": 170}, "syn_flood": {"min_syn": 200},
                          "udp_flood": {"min_udp_rate": 1193.6}, "icmp_flood": {"min_icmp_rate": 100.0}}
    Router(zones, load_rules(thresholds))  # raises if a zone threshold is not its rule's
    with pytest.raises(ValueError):
        Router(zones, load_rules())  # the R zones do not fit the lab rules


def test_prior_llm_calls_counts_every_call_row_retries_included_and_no_uncovered_row():
    rows = [{"llm": {"label_pred": "BENIGN"}}, {"llm": {"label_pred": None}, "transient_error": True},
            {"llm": {"label_pred": "BENIGN"}}, {"llm": None}, {"alerts": []},
            {"llm": None, "uncovered": True}]
    assert a4.prior_llm_calls(rows) == 3


def test_best_predictions_follow_the_metrics_rule():
    record = {"ts": "t", "window_end": "e", "src_ip": "1.2.3.4"}
    alerts = [{**record, "attack_type": "HTTP_FLOOD", "confidence": 0.9},
              {**record, "attack_type": "PORT_SCAN", "confidence": 0.9},
              {**record, "attack_type": "ATTACK_OTHER", "confidence": 1.0}]
    for chosen in (alerts[:2], alerts):
        _, expected, _ = predictions_from_alerts([record], chosen)
        assert a4.best_predictions(chosen)[a4.key_of(record)] == expected[0]


def test_binary_counts_and_intervals():
    w = {("a",): a4.Window("tuesday", "BENIGN", False, "g", 0, 2), ("b",): a4.Window("tuesday", "BENIGN", False, "g", 0, 2),
         ("c",): a4.Window("tuesday", "PORT_SCAN", True, "g", 0, 2), ("d",): a4.Window("tuesday", "PORT_SCAN", False, "g", 0, 2)}
    preds = {("a",): "HTTP_FLOOD", ("d",): "PORT_SCAN"}
    b = a4.binary(w, preds)
    assert (b["tp"], b["fn"], b["fp"], b["tn"]) == (1, 1, 1, 1)
    assert b["precision"] == 0.5 and b["recall"] == 0.5 and b["fpr"] == 0.5 and b["f1"] == 0.5
    c6 = a4.binary(w, preds, lambda x: not x.empty)
    assert (c6["tp"], c6["fn"]) == (1, 0)


def test_outputs_are_never_overwritten(tmp_path):
    path = tmp_path / "x.alerts.jsonl"
    writer = a4.AlertsWriter(path, {"detector": "rules"})
    writer.write("tuesday", [{"ts": "t"}])
    assert not path.exists()  # .partial until closed
    writer.close({"records": 1})
    header, alerts, footer = a4.read_alerts(path)
    assert header["detector"] == "rules" and alerts == [{"day": "tuesday", "ts": "t"}] and footer["records"] == 1
    with pytest.raises(a4.OutputExists):
        a4.AlertsWriter(path, {})


# --- added 2026-11-24: Suricata in batches, a quarantined Suricata day ------------------------------------------

def _eve_day():
    """Two sources, 2 s windows, and eve lines: alerts in and out of the windows, engine events, a flow line."""
    records, lines = [], []
    for src in ("172.16.0.1", "205.174.165.73"):
        for second in range(0, 20, 2):
            records.append({"ts": f"2017-07-04T12:00:{second:02d}+00:00",
                            "window_end": f"2017-07-04T12:00:{second + 2:02d}+00:00", "src_ip": src,
                            "src_macs": ["00:00:00:00:00:01"]})
    signatures = [("ET SCAN Nmap", "Attempted Information Leak"), ("ET WEB_SERVER GoldenEye", "Web Application Attack"),
                  ("SURICATA STREAM ESTABLISHED invalid ack", "Generic Protocol Command Decode"),
                  ("ET POLICY SSH session", "Misc activity")]
    for n in range(97):
        sig, cat = signatures[n % len(signatures)]
        src = ("172.16.0.1", "205.174.165.73", "10.9.9.9")[n % 3]  # the last one has no window: unmatched
        stamp = f"2017-07-04T12:00:{(n * 7) % 24:02d}.{n % 10}00000+0000"
        lines.append(json.dumps({"timestamp": stamp, "event_type": "alert", "src_ip": src, "dest_ip": "192.168.10.50",
                                 "flow_id": n, "payload": "x" * 50,
                                 "alert": {"signature": sig, "category": cat, "signature_id": 2000000 + n % 4}}))
        if n % 10 == 0:
            lines.append(json.dumps({"timestamp": stamp, "event_type": "flow", "src_ip": src}))
            lines.append("")
    return records, lines


def _map(tmp_path, name, records, lines, batch):
    from collections import Counter

    _, alert_filter = a4.site_filter()
    writer = a4.AlertsWriter(tmp_path / name, {"detector": "suricata"})
    totals, windows = Counter(), {}
    a4.map_day(records, lines, alert_filter, writer, "tuesday", totals, windows, batch=batch)
    writer.close({})
    _, alerts, _ = a4.read_alerts(tmp_path / name)
    return alerts, dict(totals), windows


def test_mapping_in_batches_gives_what_mapping_all_at_once_gives(tmp_path):
    from ptyxiaki.eval.suricata import filter_alerts, is_engine_event, map_alerts

    records, lines = _eve_day()
    events = [json.loads(line) for line in lines if line.strip()]
    events = [e for e in events if e["event_type"] == "alert" and not is_engine_event(e["alert"]["signature"])]
    _, alert_filter = a4.site_filter()
    mapped = map_alerts(records, events, exclude_engine_events=True)  # the code before the batches
    expected = json.loads(json.dumps([{"day": "tuesday", **a} for a in filter_alerts(mapped.alerts, alert_filter)]))
    assert expected  # the fixture does produce alerts
    for batch in (1, 3, 10_000):
        alerts, totals, windows = _map(tmp_path, f"b{batch}.jsonl", records, lines, batch)
        assert alerts == expected
        assert totals["mapped"] == len(mapped.alerts) and totals["not_on_a_scored_test_window"] == mapped.unmatched
        assert totals["eve_alerts"] == 97 and totals["engine_events"] == 97 - len(events)
        assert {k: v for k, v in windows.items() if v} == {k: v for k, v in mapped.windows.items() if v}


def test_slim_event_keeps_every_field_the_mapping_reads():
    event = {"timestamp": "t", "src_ip": "1.1.1.1", "dest_ip": "2.2.2.2", "payload": "big",
             "alert": {"signature": "s", "category": "c", "signature_id": 7, "rev": 3}}
    assert a4.slim_event(event) == {"timestamp": "t", "src_ip": "1.1.1.1", "dest_ip": "2.2.2.2",
                                    "alert": {"signature": "s", "category": "c", "signature_id": 7}}


def _suricata_dir(tmp_path, monkeypatch, variant, days):
    import gzip

    records, lines = _eve_day()
    base = tmp_path / "a4" / "suricata" / variant
    base.mkdir(parents=True)
    for day in days:
        with gzip.open(base / f"{day}.eve-alerts.json.gz", "wt", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        (base / f"{day}.run.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(a4, "check_freeze", lambda data_dir: {})
    monkeypatch.setattr(a4, "code_commit", lambda: "test")
    monkeypatch.setattr(a4, "iter_test", lambda data_dir: ((d, r) for d in a4.TEST_DAYS for r in records))
    return base


def test_suricata_refuses_a_missing_day_unless_it_was_quarantined(tmp_path, monkeypatch):
    base = _suricata_dir(tmp_path, monkeypatch, "R", ("tuesday", "wednesday"))
    argv = ["suricata", "--variant", "R", "--data-dir", str(tmp_path)]
    with pytest.raises(SystemExit, match="no eve alerts"):
        a4.main(argv)
    with pytest.raises(SystemExit, match="needs .*friday.incomplete.json"):
        a4.main([*argv, "--incomplete-day", "friday"])
    (base / "tuesday.incomplete.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="has a finished run"):
        a4.main([*argv, "--incomplete-day", "tuesday"])
    (base / "tuesday.incomplete.json").unlink()
    why = {"attempts": 3, "reason": "the Defender stopped answering SSH"}
    (base / "friday.incomplete.json").write_text(json.dumps(why), encoding="utf-8")
    assert a4.main([*argv, "--incomplete-day", "friday"]) == 0
    header, alerts, footer = a4.read_alerts(tmp_path / "a4" / "suricata-R.alerts.jsonl")
    assert header["incomplete_days"] == {"friday": why} and set(header["eve"]) == {"tuesday", "wednesday"}
    assert {a["day"] for a in alerts} == {"tuesday", "wednesday"} and footer["counts"]["eve_alerts"] == 2 * 97


def test_suricata_without_a_quarantined_day_writes_no_incomplete_field(tmp_path, monkeypatch):
    _suricata_dir(tmp_path, monkeypatch, "default", a4.TEST_DAYS)
    assert a4.main(["suricata", "--variant", "default", "--data-dir", str(tmp_path)]) == 0
    header, _, footer = a4.read_alerts(tmp_path / "a4" / "suricata-default.alerts.jsonl")
    assert "incomplete_days" not in header and footer["counts"]["eve_alerts"] == 3 * 97


def test_the_summary_leaves_a_quarantined_day_empty_and_says_why(tmp_path, monkeypatch):
    keys = {}
    windows = {}
    for day in a4.TEST_DAYS:
        for n, label in enumerate(("BENIGN", "BENIGN", "PORT_SCAN", "PORT_SCAN")):
            k = (f"{day}-{n}", "e", "172.16.0.1")
            windows[k] = a4.Window(day, label, False, "external", 0, 2)
            keys[(day, n)] = k
    hit = {keys[(d, 2)]: "PORT_SCAN" for d in a4.TEST_DAYS}
    rules = a4.Detector("rules", "T", dict(hit), {"path": tmp_path / "T.rules.alerts.jsonl", "sha256": "r",
                                                   "header": {}, "footer": {}})
    why = {"attempts": 3, "reason": "the Defender stopped answering SSH"}
    suricata = a4.Detector("Suricata (ET Open + local.rules)", "R", dict(hit),
                           {"path": tmp_path / "suricata-R.alerts.jsonl", "sha256": "s",
                            "header": {"variant": "R", "incomplete_days": {"friday": why}}, "footer": {"counts": {}}})
    monkeypatch.setattr(a4, "load_windows", lambda data_dir: windows)
    monkeypatch.setattr(a4, "load_detectors", lambda data_dir: [rules, suricata])
    monkeypatch.setattr(a4, "episodes_of_test", lambda data_dir: [])
    text = a4.render_summary(tmp_path, {"files": {}, "values": {}})
    t1 = text.split("### T1")[1].split("###")[0]
    assert "| rules | T | 1.000 | 0.500" in t1
    assert "| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – | – | – | – |" in t1
    per_day = text.split("## T1 per day")[1].split("\n## ")[0]
    assert "| tuesday | Suricata (ET Open + local.rules) | R | 1.000 | 0.500" in per_day
    assert ("| friday | Suricata (ET Open + local.rules) ‡ | R | – | – | – | – | – | "
            "– | – | not completed for a technical reason |") in per_day
    assert "| friday | rules | T | 1.000 | 0.500" in per_day
    done = text.split("## Runs not completed")[1].split("\n## ")[0]
    assert ("| Suricata (ET Open + local.rules) | R | friday | not completed for a technical reason | 3 attempt(s); "
            "the Defender stopped answering SSH |") in done
    assert "| hybrid gemma3:4b | T | all | no output |" in done  # every run that has no file yet is listed
    assert "‡ Empty: the run of Suricata (ET Open + local.rules) R on friday" in text


def test_the_summary_has_no_incomplete_marks_when_every_day_ran(tmp_path, monkeypatch):
    windows = {("k", "e", "1.1.1.1"): a4.Window("tuesday", "PORT_SCAN", False, "external", 0, 2)}
    d = a4.Detector("rules", "T", {("k", "e", "1.1.1.1"): "PORT_SCAN"},
                    {"path": tmp_path / "x", "sha256": "r", "header": {}, "footer": {}})
    monkeypatch.setattr(a4, "load_windows", lambda data_dir: windows)
    monkeypatch.setattr(a4, "load_detectors", lambda data_dir: [d])
    monkeypatch.setattr(a4, "episodes_of_test", lambda data_dir: [])
    monkeypatch.setattr(a4, "expected_outputs", lambda data_dir: [])
    text = a4.render_summary(tmp_path, {"files": {}, "values": {}})
    assert "‡" not in text and "## Runs not completed" not in text and "## T1 per day" in text


# --- review of 2026-11-24 ----------------------------------------------------------------------------------------

def test_t4_local_start_uses_the_offset_of_the_ground_truth(tmp_path, monkeypatch):
    from ptyxiaki.eval.label import Episode

    lo = 1499270400.0  # 2017-07-05 16:00:00Z
    k = ("w", "e", "172.16.0.1")
    windows = {k: a4.Window("wednesday", "HTTP_FLOOD", False, "external", lo, lo + 2)}
    d = a4.Detector("rules", "T", {k: "HTTP_FLOOD"}, {"path": tmp_path / "x", "sha256": "r", "header": {},
                                                      "footer": {}})
    monkeypatch.setattr(a4, "load_windows", lambda data_dir: windows)
    monkeypatch.setattr(a4, "load_detectors", lambda data_dir: [d])
    monkeypatch.setattr(a4, "expected_outputs", lambda data_dir: [])
    monkeypatch.setattr(a4, "episodes_of_test", lambda data_dir: [
        ("wednesday", "DoS Hulk", Episode("HTTP_FLOOD", "172.16.0.1", lo, lo + 10), lo, lo + 10)])
    t4_rows = {}
    for hours in (-3, -4):
        truth = tmp_path / f"truth{hours}.json"
        truth.write_text(json.dumps({"offset_hours": hours}), encoding="utf-8")
        monkeypatch.setattr(a4, "GROUND_TRUTH", truth)
        text = a4.render_summary(tmp_path, {"files": {}, "values": {}})
        t4 = text.split("## T4")[1].split("\n## ")[0]
        t4_rows[hours] = next(line for line in t4.splitlines() if line.startswith("| wednesday"))
    assert "| 13:00:00 |" in t4_rows[-3] and "| 12:00:00 |" in t4_rows[-4]


def test_summary_refuses_an_existing_output_before_any_expensive_step(tmp_path, monkeypatch):
    out = tmp_path / "summary.md"
    out.write_text("kept", encoding="utf-8")

    def expensive(*args, **kwargs):
        raise AssertionError("the freeze check or the summary ran before the output check")
    monkeypatch.setattr(a4, "check_freeze", expensive)
    monkeypatch.setattr(a4, "render_summary", expensive)
    with pytest.raises(a4.OutputExists, match="--rescore"):
        a4.main(["summary", "--out", str(out), "--data-dir", str(tmp_path)])
    assert out.read_text(encoding="utf-8") == "kept"


def test_every_repo_file_of_the_freeze_list_is_committed_with_its_frozen_bytes():
    """A clone or a checkout must give the bytes the freeze list pins (calibration-data.json ends in CRLF)."""
    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("needs git and the repository")
    freeze = json.loads(a4.FREEZE_FILE.read_bytes())
    for name, entry in freeze["files"].items():
        if entry["path"].startswith(a4.DATA_PREFIX):
            continue
        # `eol=lf` (or `-text`, `binary`) checks a blob out unchanged, so the index blob is what a clone writes.
        blob = subprocess.run([git, "cat-file", "blob", f":{entry['path']}"], cwd=REPO_ROOT, capture_output=True,
                              check=True).stdout
        assert hashlib.sha256(blob).hexdigest() == entry["sha256"], name
