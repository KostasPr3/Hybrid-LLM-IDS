"""Phase 3B E2/E4/E5: the completeness check, the Suricata mapping and the comparison tables.

All inputs are synthetic: hand-written labelled records (the rules see no
features, so they stay silent), LLM predictions files written here, and eve.json
lines. The real evaluation captures are never read by these tests.
"""

import dataclasses
import gzip
import json
import subprocess
from datetime import date

import pytest

from ptyxiaki.detect.llm.offline import file_sha256
from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH
from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.__main__ import main
from ptyxiaki.eval.compare import (
    POOLED,
    CompareError,
    Scores,
    SuricataRun,
    attacker_benign_windows,
    binary,
    build_report,
    class_recall,
    fp_classes,
    gemini_prices,
    llm_cost,
    macro_f1,
    rate,
    render,
    source_fpr,
)
from ptyxiaki.eval.completeness import check_run
from ptyxiaki.eval.metrics import wilson_interval
from ptyxiaki.eval.rule_baseline import evaluation_filter, run_rules
from ptyxiaki.eval.suricata import (
    ATTACK_OTHER,
    filter_alerts,
    map_alerts,
    read_eve_alerts,
    signature_class,
)
from ptyxiaki.eval.timeutil import parse_iso, to_iso

T0_ISO = "2026-10-17T12:00:00Z"
T0 = parse_iso(T0_ISO)
ATTACKER, VICTIM, CLIENT, DEFENDER = "192.168.56.10", "192.168.56.20", "192.168.56.40", "192.168.56.30"
OLLAMA_OPTIONS = {"url": "http://x", "keep_alive": "30m", "temperature": 0, "seed": 42, "num_ctx": 8192,
                  "num_predict": 96, "max_retries": 2}


def record(offset, src, label=BENIGN):
    return {"ts": to_iso(T0 + offset), "window_end": to_iso(T0 + offset + 2), "src_ip": src, "label": label,
            "features": {"window_seconds": 2.0}}


def capture_records():
    """An SSH episode of the attacker at 0..10 s, then its benign tail; client, Victim, Defender throughout."""
    records = []
    for offset in range(0, 30, 2):
        label = "SSH_BRUTEFORCE" if offset < 10 else BENIGN
        records.append(record(offset, ATTACKER, label))
        records.append(record(offset, CLIENT))
        records.append(record(offset, VICTIM))
        records.append(record(offset, DEFENDER))
    return records


def write_capture(directory, name="eval-01", records=None):
    records = capture_records() if records is None else records
    labelled = directory / f"{name}.labelled.jsonl"
    labelled.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    manifest = directory / f"{name}.manifest.jsonl"
    manifest.write_text(json.dumps({"attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER,
                                    "t_start": to_iso(T0), "t_end": to_iso(T0 + 10)}) + "\n", encoding="utf-8")
    return labelled, records


def prediction(rec, label=BENIGN, backend="ollama", model="gemma3:4b", options=None, **extra):
    skipped = rec["src_ip"] == DEFENDER
    row = {"ts": rec["ts"], "window_end": rec["window_end"], "src_ip": rec["src_ip"],
           "label_pred": BENIGN if skipped else label, "confidence": 0.0 if skipped else 0.9,
           "reason": "", "parse_ok": True, "transient_error": False, "error": None, "skipped_filtered": skipped,
           "latency_ms": None if skipped else 1000.0, "prompt_hash": FROZEN_PROMPT_HASH, "model": model,
           "backend": backend, "options": OLLAMA_OPTIONS if options is None else options,
           "usage": {} if skipped else {"prompt_eval_count": 2600, "eval_count": 40, "done_reason": "stop"}}
    row.update(extra)
    return row


def write_predictions(path, labelled, rows, header=None, runs=1):
    header = {"header": True, "created": "2026-10-20T12:00:00Z", "input": labelled.name,
              "input_sha256": file_sha256(labelled), "prompt_version": "v2", "prompt_hash": FROZEN_PROMPT_HASH,
              "backend": "ollama", "model": "gemma3:4b", "thinking": None, "options": OLLAMA_OPTIONS,
              **(header or {})}
    lines = [header] + [{"run": True, "started": "2026-10-20T12:00:00Z"}] * runs + rows
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return path


def perfect_rows(records, **kwargs):
    return [prediction(r, r["label"], **kwargs) for r in records]


# --- Wilson ------------------------------------------------------------------------------------

def test_wilson_interval_known_values():
    assert wilson_interval(0, 0) is None
    low, high = wilson_interval(5, 10)
    assert low == pytest.approx(0.2366, abs=1e-4) and high == pytest.approx(0.7634, abs=1e-4)
    low, high = wilson_interval(0, 5)
    assert low == 0.0 and high == pytest.approx(0.4345, abs=1e-4)
    low, high = wilson_interval(5, 5)
    assert high == 1.0 and low == pytest.approx(0.5655, abs=1e-4)
    with pytest.raises(ValueError):
        wilson_interval(6, 5)


def test_rate_prints_counts_and_interval():
    assert rate(5, 10) == "0.500 (5/10) [0.237, 0.763]"
    assert rate(0, 0) == "n/a (0/0)"


# --- Binary, macro-F1, per source, pooled ------------------------------------------------------

def test_binary_counts_a_wrong_class_as_a_tp():
    scores = Scores([BENIGN, BENIGN, "SYN_FLOOD", "PORT_SCAN", "PORT_SCAN"],
                    [BENIGN, "UDP_FLOOD", "UDP_FLOOD", BENIGN, "PORT_SCAN"], ["a"] * 5)
    b = binary(scores)
    assert (b.tp, b.fp, b.fn, b.tn) == (2, 1, 1, 1)
    assert b.precision == pytest.approx(2 / 3) and b.recall == pytest.approx(2 / 3) and b.fpr == 0.5
    assert class_recall(scores, "PORT_SCAN") == (1, 2)
    assert class_recall(scores, "SYN_FLOOD") == (0, 1)


def test_macro_f1_counts_a_never_predicted_class_as_zero_and_skips_an_absent_one():
    scores = Scores(["SYN_FLOOD", "SYN_FLOOD", "PORT_SCAN", BENIGN], ["SYN_FLOOD", "SYN_FLOOD", BENIGN, BENIGN],
                    ["a"] * 4)
    value, classes = macro_f1(scores)
    assert classes == 2  # SYN_FLOOD (F1 1.0) and PORT_SCAN (F1 0); the other four are absent
    assert value == pytest.approx(0.5)
    assert macro_f1(Scores([BENIGN], [BENIGN], ["a"])) == (None, 0)


def test_source_fpr_counts_only_benign_windows_of_that_source():
    scores = Scores([BENIGN, BENIGN, "SSH_BRUTEFORCE", BENIGN], ["SSH_BRUTEFORCE", BENIGN, BENIGN, "HTTP_FLOOD"],
                    [ATTACKER, ATTACKER, ATTACKER, CLIENT])
    assert source_fpr(scores, ATTACKER) == (1, 2)  # the attack window is not a benign window
    assert source_fpr(scores, CLIENT) == (1, 1)
    assert source_fpr(scores, None) == (2, 3)


# --- E2 completeness ---------------------------------------------------------------------------

def test_a_complete_run_passes_e2(tmp_path):
    labelled, records = write_capture(tmp_path)
    path = write_predictions(tmp_path / "eval-01.ollama.gemma3-4b.predictions.jsonl", labelled, perfect_rows(records))
    check = check_run(path, labelled, records, require_committed=False)
    assert check.ok, check.problems
    assert check.counts["rows"] == len(records)
    assert check.counts["skipped_filtered"] == 15 and check.counts["decided"] == len(records) - 15


@pytest.mark.parametrize("damage, expected", [
    (lambda rows: rows[:-1], "records have no row"),
    (lambda rows: rows[:-1] + [{**rows[-1], "transient_error": True, "label_pred": None}], "transient_error 1"),
    (lambda rows: rows[:-1] + [{**rows[-1], "parse_ok": False, "error": "http_400"}], "http_400 1"),
    (lambda rows: rows[:-1] + [{**rows[-1], "options": {**OLLAMA_OPTIONS, "num_predict": 64}}],
     "option num_predict"),
    (lambda rows: rows[:-1] + [{**rows[-1], "prompt_hash": "0" * 64}], "another prompt_hash"),
])
def test_an_incomplete_run_fails_e2(tmp_path, damage, expected):
    labelled, records = write_capture(tmp_path)
    path = write_predictions(tmp_path / "eval-01.p.jsonl", labelled, damage(perfect_rows(records)))
    check = check_run(path, labelled, records, require_committed=False)
    assert not check.ok
    assert any(expected in problem for problem in check.problems), check.problems


def test_a_resumed_transient_row_is_superseded(tmp_path):
    labelled, records = write_capture(tmp_path)
    rows = perfect_rows(records)
    rows.insert(0, {**rows[0], "transient_error": True, "label_pred": None, "latency_ms": 500.0})
    path = write_predictions(tmp_path / "eval-01.p.jsonl", labelled, rows, runs=2)
    check = check_run(path, labelled, records, require_committed=False)
    assert check.ok, check.problems
    assert check.counts["runs"] == 2


def test_e2_refuses_another_prompt_or_input(tmp_path):
    labelled, records = write_capture(tmp_path)
    path = write_predictions(tmp_path / "eval-01.p.jsonl", labelled, perfect_rows(records),
                             header={"prompt_hash": "f" * 64, "input_sha256": "0" * 64})
    problems = " | ".join(check_run(path, labelled, records, require_committed=False).problems)
    assert "not the frozen" in problems and "input SHA-256" in problems


def test_e2_needs_the_file_committed(tmp_path):
    labelled, records = write_capture(tmp_path)
    path = write_predictions(tmp_path / "eval-01.p.jsonl", labelled, perfect_rows(records))
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    assert any("not committed" in p for p in check_run(path, labelled, records).problems)
    subprocess.run(git + ["add", path.name], cwd=tmp_path, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "x"], cwd=tmp_path, check=True)
    assert check_run(path, labelled, records).ok
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(perfect_rows(records)[0]) + "\n")
    assert any("not committed" in p for p in check_run(path, labelled, records).problems)


# --- Suricata (E5) -----------------------------------------------------------------------------

@pytest.mark.parametrize("signature, category, expected", [
    ("ET SCAN NMAP -sS window 1024", "Attempted Information Leak", "PORT_SCAN"),
    ("ET SCAN Suspicious inbound to PostgreSQL port 5432", "Potentially Bad Traffic", "PORT_SCAN"),
    ("GPL SCAN SYN FIN Scan", "Attempted Information Leak", ATTACK_OTHER),
    ("Possible TCP SYN flood", "Attempted Denial of Service", "SYN_FLOOD"),
    ("ET DOS Possible UDP Flood", "Attempted Denial of Service", "UDP_FLOOD"),
    ("GPL ICMP PING sweep", "Misc activity", "ICMP_FLOOD"),
    ("ET DOS Inbound HTTP flood", "Attempted Denial of Service", "HTTP_FLOOD"),
    ("ET SCAN Potential SSH Scan", "Attempted Information Leak", "SSH_BRUTEFORCE"),
    ("ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack", "Attempted Admin", "SSH_BRUTEFORCE"),
    ("ET INFO Python-urllib/ Suspicious User Agent", "Attempted Information Leak", ATTACK_OTHER),
])
def test_signature_class(signature, category, expected):
    assert signature_class(signature, category) == expected


def eve(seconds, src, signature, category="Attempted Denial of Service"):
    stamp = f"{to_iso(T0 + seconds)[:-1]}.250000+0000"
    return {"event_type": "alert", "timestamp": stamp, "src_ip": src,
            "alert": {"signature": signature, "category": category, "signature_id": 1}}


def test_suricata_alerts_map_to_the_window_that_contains_them():
    records = capture_records()
    events = [eve(3, ATTACKER, "ET INFO something"), eve(3.5, ATTACKER, "ET SCAN Potential SSH Scan"),
              eve(4, ATTACKER, "ET INFO something"), eve(100, ATTACKER, "ET INFO late"),
              eve(1, "10.0.0.9", "ET INFO stranger")]
    mapped = map_alerts(records, events)
    assert mapped.unmatched == 2  # no window at 100 s, no record of 10.0.0.9
    assert [(a["ts"], a["attack_type"]) for a in mapped.alerts] == [
        (to_iso(T0 + 2), ATTACK_OTHER), (to_iso(T0 + 2), "SSH_BRUTEFORCE"), (to_iso(T0 + 4), ATTACK_OTHER)]
    from ptyxiaki.eval.metrics import predictions_from_alerts
    _, y_pred, multi = predictions_from_alerts(records, mapped.alerts)
    by_ts = {(r["ts"], r["src_ip"]): p for r, p in zip(records, y_pred)}
    assert by_ts[(to_iso(T0 + 2), ATTACKER)] == "SSH_BRUTEFORCE"  # a mapped class beats ATTACK_OTHER
    assert by_ts[(to_iso(T0 + 4), ATTACKER)] == ATTACK_OTHER
    assert multi == 1


def test_suricata_alerts_go_through_the_evaluation_filter():
    records = capture_records()
    mapped = map_alerts(records, [eve(1, DEFENDER, "ET SCAN NMAP port sweep"),
                                  eve(1, VICTIM, "ET SCAN NMAP port sweep"),
                                  eve(1, VICTIM, "Possible TCP SYN flood"),
                                  eve(1, ATTACKER, "ET SCAN NMAP port sweep")])
    kept = filter_alerts(mapped.alerts, evaluation_filter())
    assert [(a["src_ip"], a["attack_type"]) for a in kept] == [(VICTIM, "SYN_FLOOD"), (ATTACKER, "PORT_SCAN")]


def test_engine_events_are_counted_but_not_mapped_when_excluded():
    records = capture_records()
    events = [eve(3, ATTACKER, "SURICATA TCPv4 invalid checksum", "Generic Protocol Command Decode"),
              eve(3.5, ATTACKER, "ET SCAN Potential SSH Scan")]
    every = map_alerts(records, events)
    main_row = map_alerts(records, events, exclude_engine_events=True)
    assert [a["attack_type"] for a in every.alerts] == [ATTACK_OTHER, "SSH_BRUTEFORCE"]
    assert [a["attack_type"] for a in main_row.alerts] == ["SSH_BRUTEFORCE"]
    key = ("SURICATA TCPv4 invalid checksum", "Generic Protocol Command Decode", ATTACK_OTHER)
    assert main_row.signatures[key] == 1 and main_row.excluded[key] == 1 and not main_row.windows[key]
    assert main_row.unmatched == 0 and not every.excluded


def test_the_tuned_port_scan_counts_for_its_destination():
    records = capture_records()
    reply = eve(3, VICTIM, "LOCAL PORT_SCAN - port scan, 20 closed-port RST-ACK replies within 2 s to one destination",
                "")
    reply["alert"]["signature_id"], reply["dest_ip"] = 1000001, ATTACKER
    other = eve(3, VICTIM, "ET SCAN NMAP port sweep")
    other["dest_ip"] = ATTACKER
    mapped = map_alerts(records, [reply, other])
    assert [(a["src_ip"], a["attack_type"]) for a in mapped.alerts] == [(ATTACKER, "PORT_SCAN"), (VICTIM, "PORT_SCAN")]
    kept = filter_alerts(mapped.alerts, evaluation_filter())  # the Victim's own port_scan alert is dropped
    assert [(a["src_ip"], a["attack_type"]) for a in kept] == [(ATTACKER, "PORT_SCAN")]


def write_eve(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = "".join(json.dumps(e) + "\n" for e in [{"event_type": "stats"}, *events])
    if path.suffix == ".gz":
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(lines)
    else:
        path.write_text(lines, encoding="utf-8")
    return path


def test_read_eve_alerts_reads_plain_and_gzipped_files(tmp_path):
    events = [eve(3, ATTACKER, "ET SCAN Potential SSH Scan")]
    for name in ("eve.json", "eve-alerts.json.gz"):
        assert read_eve_alerts(write_eve(tmp_path / name, events)) == events


# --- rules, cost -------------------------------------------------------------------------------

def test_run_rules_times_every_record_and_can_skip_the_filter():
    records = capture_records()
    timings = []
    filtered = run_rules(records, timings_ms=timings)
    assert len(timings) == len(records) and all(t >= 0 for t in timings)
    assert len(run_rules(records, apply_filter=False)) >= len(filtered)


def test_gemini_cost_uses_usage_metadata_at_the_run_date_price(tmp_path):
    labelled, records = write_capture(tmp_path)
    usage = {"promptTokenCount": 1_000_000, "candidatesTokenCount": 100_000, "thoughtsTokenCount": 100_000,
             "cachedContentTokenCount": 200_000}
    rows = [prediction(r, r["label"], backend="gemini", model="gemini-3.8-flash", options={"seed": 42},
                       usage={} if r["src_ip"] == DEFENDER else usage) for r in records[:4]]
    path = write_predictions(tmp_path / "eval-01.g.jsonl", labelled, rows,
                             header={"backend": "gemini", "model": "gemini-3.8-flash", "options": {"seed": 42}})
    check = check_run(path, labelled, records, require_committed=False)
    cost = llm_cost(check)
    per_call = 0.8 * 0.75 + 0.2 * 0.075 + 0.2 * 3.75  # USD: uncached input, cached input, output + thoughts
    assert cost.calls == 3 and cost.cost_usd == pytest.approx(3 * per_call)
    assert cost.thought_tokens == [100_000.0] * 3
    assert gemini_prices(date(2026, 12, 31)) == (0.75, 3.75, 0.075)
    assert gemini_prices(date(2027, 1, 1)) == (1.5, 7.5, 0.15)


# --- the report --------------------------------------------------------------------------------

def two_captures(tmp_path, one_wrong=False):
    paths = []
    for name in ("eval-01", "eval-02"):
        labelled, records = write_capture(tmp_path, name)
        rows = perfect_rows(records)
        if one_wrong and name == "eval-02":
            rows[1] = prediction(records[1], "HTTP_FLOOD")  # the client's first window: a false positive
        write_predictions(tmp_path / f"{name}.ollama.m.predictions.jsonl", labelled, rows)
        paths.append(labelled)
    return paths


def test_build_report_pools_counts_and_renders_every_table(tmp_path):
    captures = two_captures(tmp_path, one_wrong=True)
    llm = [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))]
    report = build_report(captures, llm, [SuricataRun("suricata", str(tmp_path / "{capture}/eve.json"), True)],
                          VICTIM, CLIENT, ATTACKER, require_committed=False)
    model = report.detectors[1]
    assert [d.name for d in report.detectors] == ["rules", "m", "suricata"]
    assert not report.detectors[2].run
    one, two, pooled = (binary(model.filtered[s]) for s in ("eval-01", "eval-02", POOLED))
    assert (pooled.tp, pooled.fp, pooled.fn, pooled.tn) == (
        one.tp + two.tp, one.fp + two.fp, one.fn + two.fn, one.tn + two.tn)
    assert (one.fp, two.fp) == (0, 1)
    assert source_fpr(model.filtered[POOLED], CLIENT) == (1, 30)
    # The episode: every attack window predicted, the first window at 2 s ends 2 s after t_start 0.
    [episode] = model.episodes["eval-01"]
    assert episode.ttd_s == 2.0 and episode.recall == 1.0
    text = render(report)
    for heading in ("## T1", "### T1u", "## T2", "### T2u", "## T3", "### T3u", "## T4", "## T5",
                    "## Suricata", "## Detail", "DRAFT"):
        assert heading in text
    assert "| suricata | eval-01 | not run" in text


def test_suricata_rows_are_scored_in_t1_to_t4(tmp_path):
    captures = two_captures(tmp_path)
    events = [eve(1, ATTACKER, "SURICATA TCPv4 invalid checksum", "Generic Protocol Command Decode"),
              eve(3, ATTACKER, "ET SCAN Potential SSH Scan"), eve(13, ATTACKER, "ET INFO something")]
    for name in ("eval-01", "eval-02"):
        write_eve(tmp_path / name / "eve-alerts.json.gz", events)
    template = str(tmp_path / "{capture}" / "eve-alerts.json.gz")
    runs = [SuricataRun("suricata", template, True), SuricataRun("suricata-all-alerts", template, False)]
    report = build_report(captures, [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))], runs,
                          VICTIM, CLIENT, ATTACKER, require_committed=False, progress_log=None)
    main_row, every = report.detectors[2:]
    assert (main_row.name, main_row.note, every.note) == ("suricata", "engine events excluded", "all alerts")
    # The checksum event at 1 s and the SSH scan at 3 s fall in different attack windows (0-2 s, 2-4 s).
    assert binary(main_row.filtered["eval-01"]).tp == 1 and binary(every.filtered["eval-01"]).tp == 2
    assert class_recall(main_row.filtered[POOLED], "SSH_BRUTEFORCE")[0] == 2
    [episode] = main_row.episodes["eval-01"]
    assert episode.detected == 1 and episode.ttd_s == 4.0 and episode.tail_fp == 1
    text = render(report)
    t2 = text[text.index("## T2"):text.index("### T2u")]
    t4 = text[text.index("## T4"):text.index("## T5")]
    assert "| m | suricata | suricata-all-alerts |" in t2
    assert "| suricata-all-alerts | 5 | 1 |" in t4
    assert "`suricata-all-alerts` without engine events: 4 alerts (eval-01 2, eval-02 2)." in text
    assert "`suricata` without engine events" not in text
    assert "### suricata (engine events excluded)" in text
    assert ("| eval-01 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | "
            "excluded (engine event; ATTACK_OTHER) | 1 | 0 |") in text


def test_compare_cli_takes_suricata_rows_in_order(tmp_path):
    captures = two_captures(tmp_path)
    for name in ("eval-01", "eval-02"):
        write_eve(tmp_path / name / "eve.json", [eve(3, ATTACKER, "ET SCAN Potential SSH Scan")])
    out = tmp_path / "summary.md"
    args = ["compare", "--allow-uncommitted", "--no-sensitivity", "-o", str(out),
            "--progress-log", str(tmp_path / "none.txt"),
            "--llm", "m=" + str(tmp_path / "{capture}.ollama.m.predictions.jsonl"),
            "--suricata-no-engine", "s-main=" + str(tmp_path / "{capture}" / "eve.json"),
            "--suricata", "s-all=" + str(tmp_path / "{capture}" / "eve.json")]
    for path in captures:
        args += ["--capture", str(path)]
    assert main(args) == 0
    text = out.read_text(encoding="utf-8")
    assert text.index("### s-main (engine events excluded)") < text.index("### s-all (all alerts)")


def test_compare_refuses_a_run_that_fails_e2_and_writes_nothing(tmp_path, capsys):
    captures = two_captures(tmp_path)
    broken = tmp_path / "eval-02.ollama.m.predictions.jsonl"
    lines = broken.read_text(encoding="utf-8").splitlines()
    broken.write_text("\n".join(lines[:-3]) + "\n", encoding="utf-8")
    out = tmp_path / "summary.md"
    args = ["compare", "--no-suricata", "--allow-uncommitted", "-o", str(out),
            "--llm", "m=" + str(tmp_path / "{capture}.ollama.m.predictions.jsonl")]
    for path in captures:
        args += ["--capture", str(path)]
    assert main(args) == 2
    assert "3 of 60 records have no row" in capsys.readouterr().err
    assert not out.exists()
    with pytest.raises(CompareError):
        build_report(captures, [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))], (),
                     VICTIM, CLIENT, ATTACKER, require_committed=False)


def test_compare_writes_the_summary(tmp_path):
    captures = two_captures(tmp_path)
    out = tmp_path / "out" / "summary.md"
    args = ["compare", "--no-suricata", "--allow-uncommitted", "-o", str(out),
            "--llm", "m=" + str(tmp_path / "{capture}.ollama.m.predictions.jsonl")]
    for path in captures:
        args += ["--capture", str(path)]
    assert main(args) == 0
    assert out.read_text(encoding="utf-8").startswith("# Phase 3B evaluation summary")


def test_check_run_cli(tmp_path, capsys):
    labelled, records = write_capture(tmp_path)
    path = write_predictions(tmp_path / "eval-01.p.jsonl", labelled, perfect_rows(records)[:-1])
    assert main(["check-run", str(path), "--labelled", str(labelled), "--allow-uncommitted"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["e2"] == "FAIL" and "1 of 60 records have no row" in captured.err


# --- wall-clock from the progress log (T5) -----------------------------------------------------

PROGRESS = """=== gemma3:4b eval-01 START 2026-10-20 14:56:09
  attempt 1 rc=0 {"transient_error": 0} 2026-10-20 16:05:40
=== gemma3:4b eval-01 END 2026-10-20 16:05:40
=== gemma3:4b eval-02 START 2026-10-20 16:05:41
  attempt 1 rc=3 {"transient_error": 4} 2026-10-20 16:10:41
  STOP rc=3 (see log); rerun the same command to resume
=== gemma3:4b eval-02 START 2026-10-20 17:00:00
  attempt 1 rc=0 {"transient_error": 0} 2026-10-20 17:01:00
=== gemma3:4b eval-02 END 2026-10-20 17:01:00
"""


def test_run_wall_clock_spans_resumes_and_adds_a_restarted_run(tmp_path):
    from ptyxiaki.eval.compare import run_wall_clock

    path = tmp_path / "progress.txt"
    path.write_text(PROGRESS, encoding="utf-8")
    clock = run_wall_clock(path)
    assert clock[("gemma3:4b", "eval-01")] == 69 * 60 + 31
    assert clock[("gemma3:4b", "eval-02")] == 300 + 60  # stopped at its last line, then restarted


def test_t5_shows_the_wall_clock_and_the_unfiltered_tables_the_asymmetry(tmp_path):
    captures = two_captures(tmp_path)
    progress = tmp_path / "progress.txt"
    progress.write_text(PROGRESS, encoding="utf-8")
    report = build_report(captures, [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))], (),
                          VICTIM, CLIENT, ATTACKER, require_committed=False, progress_log=progress)
    model = report.detectors[1]
    assert model.cost[POOLED].wall_clock_s == 69 * 60 + 31 + 360
    text = render(report)
    assert "| m | eval-01 |" in text and "1:09:31" in text and "1:15:31" in text
    assert text.count("Not fully symmetric") == 3


# --- parse failures (spec E4 addition of 2026-10-21) --------------------------------------------

def test_parse_failures_show_in_t1_t5_and_split_by_true_label_in_t1p(tmp_path):
    captures = []
    for name in ("eval-01", "eval-02"):
        labelled, records = write_capture(tmp_path, name)
        rows = perfect_rows(records)
        if name == "eval-01":
            truncated = {"error": "truncated", "parse_ok": False, "confidence": 0.0,
                         "usage": {"prompt_eval_count": 2600, "eval_count": 96, "done_reason": "length"}}
            rows[0] = prediction(records[0], BENIGN, **truncated)  # the attacker's first SSH window: lost
            rows[1] = prediction(records[1], BENIGN, **truncated)  # the client's first window: BENIGN anyway
        write_predictions(tmp_path / f"{name}.ollama.m.predictions.jsonl", labelled, rows)
        captures.append(labelled)
    report = build_report(captures, [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))], (),
                          VICTIM, CLIENT, ATTACKER, require_committed=False, progress_log=None)
    model = report.detectors[1]
    assert [(f.source, f.true_label) for f in model.parse_failures[POOLED]] == [
        (ATTACKER, "SSH_BRUTEFORCE"), (CLIENT, BENIGN)]
    assert binary(model.filtered["eval-01"]).fn == 1  # fail-open: the lost attack window is an FN
    text = render(report)
    assert "| m | eval-01 | 45 | 2 (4.4% of 45 decided; truncated/length 2) |" in text  # T5
    assert "| 2 (4.4% of 45 decided; truncated/length 2) |" in text.split("### T1p")[0]  # T1
    assert "| m | eval-02 | 45 | 0 (0.0% of 45 decided) |" in text
    assert "| m | pooled | 1 / 0 | 0 / 0 | 0 / 1 | 1 / 1 | SSH_BRUTEFORCE 1 |" in text  # T1p
    assert "Parse failures count as BENIGN (fail-open, 3A D4)" in text
    assert "| rules | eval-01 | " in text and "| – |" in text


# --- post-hoc sensitivity analysis (spec, "Deviation from E8") ----------------------------------

def sensitivity_inputs(tmp_path, rerun_labels):
    """eval-01 with two parse failures (attacker SSH window, client window), eval-02 with none, and a
    re-run of exactly those rows on a subset input with `rerun_labels`."""
    captures = []
    truncated = {"error": "truncated", "parse_ok": False, "confidence": 0.0,
                 "usage": {"prompt_eval_count": 2600, "eval_count": 96, "done_reason": "length"}}
    for name in ("eval-01", "eval-02"):
        labelled, records = write_capture(tmp_path, name)
        rows = perfect_rows(records)
        failed = [records[0], records[1]] if name == "eval-01" else []
        for i in range(len(failed)):
            rows[i] = prediction(records[i], BENIGN, **truncated)
        write_predictions(tmp_path / f"{name}.ollama.m.predictions.jsonl", labelled, rows)
        subset = tmp_path / f"maxtok2048-{name}.jsonl"
        subset.write_text("".join(json.dumps(r) + "\n" for r in failed), encoding="utf-8")
        write_predictions(tmp_path / f"{name}.m.rerun.predictions.jsonl", subset,
                          [prediction(r, label) for r, label in zip(failed, rerun_labels)])
        captures.append(labelled)
    sensitivity = ("m", str(tmp_path / "{capture}.m.rerun.predictions.jsonl"),
                   str(tmp_path / "maxtok2048-{capture}.jsonl"))
    return captures, sensitivity


def test_sensitivity_replaces_only_the_parse_failures_and_leaves_t1_t5_alone(tmp_path):
    captures, sensitivity = sensitivity_inputs(tmp_path, ["SSH_BRUTEFORCE", "HTTP_FLOOD"])
    llm = [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))]
    report = build_report(captures, llm, (), VICTIM, CLIENT, ATTACKER, require_committed=False,
                          progress_log=None, sensitivity=sensitivity, sensitivity_progress_log=None)
    s = report.sensitivity
    base, after = binary(s.base.filtered["eval-01"]), binary(s.replaced.filtered["eval-01"])
    assert (base.tp, base.fp, base.fn) == (4, 0, 1)
    assert (after.tp, after.fp, after.fn) == (5, 1, 0)  # the lost SSH window found, the client window an FP
    assert s.replaced.filtered["eval-02"].y_pred == s.base.filtered["eval-02"].y_pred
    assert s.replaced.parse_failures[POOLED] == []
    text = render(report)
    assert "**Post-hoc, deviation from E8; not a headline result.**" in text
    assert "Re-run rows answered as an attack: 2 of 2." in text
    assert f"| eval-01 | {T0_ISO} | {ATTACKER} | SSH_BRUTEFORCE | SSH_BRUTEFORCE | SSH_BRUTEFORCE | TP, class right |" in text
    assert f"| eval-01 | {T0_ISO} | {CLIENT} | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |" in text
    # Everything outside the section is the report without it.
    head, rest = text.split("## Post-hoc sensitivity analysis", 1)
    tail = rest[rest.index("## Suricata"):]
    plain = render(dataclasses.replace(report, sensitivity=None))
    def strip(text):
        return [line for line in text.splitlines() if not line.startswith("Generated ")]

    assert strip(head + tail) == strip(plain)


def test_sensitivity_refuses_a_rerun_that_is_not_the_parse_failures(tmp_path):
    captures, sensitivity = sensitivity_inputs(tmp_path, ["SSH_BRUTEFORCE", "HTTP_FLOOD"])
    records = capture_records()
    subset = tmp_path / "maxtok2048-eval-02.jsonl"
    subset.write_text(json.dumps(records[5]) + "\n", encoding="utf-8")  # a row that did parse
    write_predictions(tmp_path / "eval-02.m.rerun.predictions.jsonl", subset, [prediction(records[5])])
    llm = [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))]
    with pytest.raises(CompareError, match="eval-02: the re-run covers 1 rows, the original run has 0"):
        build_report(captures, llm, (), VICTIM, CLIENT, ATTACKER, require_committed=False,
                     progress_log=None, sensitivity=sensitivity, sensitivity_progress_log=None)


# --- T3c / T3t ---------------------------------------------------------------------------------

def test_t3c_splits_fp_by_class_and_t3t_places_the_attackers_benign_windows(tmp_path):
    captures = []
    for name in ("eval-01", "eval-02"):
        labelled, records = write_capture(tmp_path, name)
        rows = perfect_rows(records)
        if name == "eval-01":
            rows[1] = prediction(records[1], "HTTP_FLOOD")  # client at 0 s
            rows[5] = prediction(records[5], "HTTP_FLOOD")  # client at 2 s
            rows[24] = prediction(records[24], "SSH_BRUTEFORCE")  # attacker at 12 s, 2 s after t_end 10 s
        write_predictions(tmp_path / f"{name}.ollama.m.predictions.jsonl", labelled, rows)
        captures.append(labelled)
    report = build_report(captures, [("m", str(tmp_path / "{capture}.ollama.m.predictions.jsonl"))], (),
                          VICTIM, CLIENT, ATTACKER, require_committed=False, progress_log=None)
    model = report.detectors[1]
    assert fp_classes(model.filtered[POOLED], CLIENT) == {"HTTP_FLOOD": 2}
    assert fp_classes(model.filtered[POOLED], None) == {"HTTP_FLOOD": 2, "SSH_BRUTEFORCE": 1}
    windows = attacker_benign_windows(report)
    # The attacker's BENIGN windows start at 10..28 s; the one at 10 s starts at t_end, so not in the tail.
    assert [(w.after_end_s, w.in_tail) for w in windows if w.capture == "eval-01"][:3] == [
        (None, False), (2.0, True), (4.0, True)]
    text = render(report)
    assert "| client 192.168.56.40 | pooled | – | HTTP_FLOOD 2 |" in text
    assert "| all BENIGN windows | eval-01 | – | HTTP_FLOOD 2, SSH_BRUTEFORCE 1 |" in text
    assert (f"| eval-01 | {to_iso(T0 + 12)}–{to_iso(T0 + 14)[11:]} | SSH_BRUTEFORCE ({to_iso(T0 + 10)}) | 2 | yes "
            "| BENIGN | SSH_BRUTEFORCE |") in text
    assert "18 of 20 BENIGN windows of the attacker start within 60 s after the end of one of its episodes" in text
