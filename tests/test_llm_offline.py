"""Phase 3A A1: offline input checks (D9), predictions file (D12), filter parity (D10), CLI.

The backend is always a fake; nothing here touches a network or the real
evaluation captures.
"""

import json

import pytest
from helpers import (
    ATTACKER_IP,
    DEFENDER_IP,
    VICTIM_IP,
    icmp_packet,
    records_for,
    tcp_packet,
)
from llm_fakes import (
    FakeBackend,
    FakePost,
    answer,
    calibration_root,  # noqa: F401 - autouse: the stand-in root until the re-extract exists
    calibration_root_path,  # noqa: F401 - fixture
    features_of,
    gemini_body,
    no_network,  # noqa: F401 - autouse: these tests never open a connection
)

from ptyxiaki.detect.llm import offline
from ptyxiaki.detect.llm.backends import BackendResult, HttpError
from ptyxiaki.detect.llm.backends.gemini import API_KEY_ENV, GeminiBackend
from ptyxiaki.detect.llm.backends.ollama import OllamaBackend
from ptyxiaki.detect.llm.detector import LlmDetector, prediction_alerts
from ptyxiaki.detect.llm.fewshot import CALIBRATION_SETS, EVALUATION_ROOT
from ptyxiaki.detect.llm.offline import (
    InputError,
    PredictionsFile,
    ResumeMismatch,
    default_output,
    file_sha256,
    latest_rows,
    load_input,
    read_predictions,
    run_offline,
)
from ptyxiaki.detect.llm.prompt import PromptBuilder
from ptyxiaki.detect.rules import filters
from ptyxiaki.eval import rule_baseline
from ptyxiaki.eval.jsonlio import write_jsonl
from ptyxiaki.eval.parquet import write_parquet

FAKE_KEY = "AIzaTESTKEY-0123456789abcdefghijklmnop"


@pytest.fixture(scope="module")
def builder(calibration_root_path):
    return PromptBuilder(calibration_root=calibration_root_path)


def labelled_records():
    """Attacker SYN windows plus Victim and Defender windows, labelled like a capture."""
    packets = []
    for i in range(400):
        packets.append(tcp_packet(1000.0 + i * 0.01, dport=80, sport=20000 + i))
        packets.append(tcp_packet(1000.0 + i * 0.01, src=VICTIM_IP, dst=ATTACKER_IP, dport=20000 + i, sport=80,
                                  flags="RA"))
    packets.append(tcp_packet(1001.0, src=DEFENDER_IP, dst=VICTIM_IP, dport=22, flags="A"))
    records = records_for(packets)
    for record in records:
        record["label"] = "SYN_FLOOD" if record["src_ip"] == ATTACKER_IP else "BENIGN"
    return records


def syn_responder(user):
    return answer("SYN_FLOOD" if features_of(user).get("syn_count", 0) > 100 else "BENIGN")


# --- D9: the offline input loader ---------------------------------------------------------------


@pytest.fixture
def capture(tmp_path, monkeypatch):
    records = labelled_records()
    monkeypatch.setitem(offline.EXPECTED_ROWS, "eval-01", len(records))
    write_jsonl(records, tmp_path / "eval-01.labelled.jsonl")
    write_parquet(records, str(tmp_path / "eval-01.parquet"))
    return tmp_path, records


def test_loader_accepts_parquet_and_jsonl(capture):
    directory, records = capture
    assert len(load_input(directory / "eval-01.parquet")) == len(records)
    assert len(load_input(directory / "eval-01.labelled.jsonl")) == len(records)


def test_loader_checks_the_row_count(capture, monkeypatch):
    directory, records = capture
    monkeypatch.setitem(offline.EXPECTED_ROWS, "eval-01", len(records) + 1)
    with pytest.raises(InputError, match="rows, expected"):
        load_input(directory / "eval-01.parquet")


def test_loader_checks_the_key_set(capture):
    directory, records = capture
    changed = [dict(r) for r in records]
    changed[0]["ts"] = "1999-01-01T00:00:00Z"
    write_parquet(changed, str(directory / "eval-01.parquet"))
    with pytest.raises(InputError, match="key set"):
        load_input(directory / "eval-01.parquet")


def test_loader_needs_the_labelled_jsonl(capture):
    directory, _ = capture
    (directory / "eval-01.labelled.jsonl").unlink()
    with pytest.raises(InputError, match="not found"):
        load_input(directory / "eval-01.parquet")


def test_loader_refuses_duplicates_and_other_formats(tmp_path):
    record = labelled_records()[0]
    write_jsonl([record, record], tmp_path / "x.jsonl")
    with pytest.raises(InputError, match="duplicate"):
        load_input(tmp_path / "x.jsonl")
    with pytest.raises(InputError):
        load_input(tmp_path / "x.csv")


def test_known_capture_sizes():
    assert offline.EXPECTED_ROWS == {"eval-01": 1021, "eval-02": 1015, "eval-03": 1125, "eval-04": 10394}


def test_label_column_never_reaches_the_prompt(builder, capture):
    directory, _ = capture
    backend = FakeBackend(syn_responder)
    detector = LlmDetector(backend, builder)
    for record in load_input(directory / "eval-01.parquet"):
        detector.decide(record)
    assert backend.calls
    for system, user in backend.calls:
        assert "SYN_FLOOD" not in user and "BENIGN" not in user and '"label"' not in user


# --- D12: the predictions file ------------------------------------------------------------------


def header(**overrides):
    return {"input": "x", "input_sha256": "a" * 64, "code_commit": "c", "prompt_hash": "h", "backend": "fake",
            "model": "fake-model", **overrides}


def test_predictions_file_and_resume(tmp_path, builder):
    records = labelled_records()
    path = tmp_path / "out" / "eval-01.fake.fake-model.predictions.jsonl"
    detector = LlmDetector(FakeBackend(syn_responder), builder, skip_sources=filters.DEFAULT_WHITELIST)
    hdr = header(prompt_hash=builder.prompt_hash)

    out = PredictionsFile(path, hdr)
    out.start_run(load_ms=1.0)
    first = run_offline(records, detector, out, limit=2)
    out.close()
    assert first["written"] == 2

    out = PredictionsFile(path, hdr)
    assert len(out.done) == 2
    second = run_offline(records, detector, out)
    out.close()
    assert second["already_done"] == 2 and second["written"] == len(records) - 2

    file_header, runs, rows = read_predictions(path)
    assert file_header["header"] is True and file_header["input_sha256"] == "a" * 64
    assert file_header["prompt_hash"] == builder.prompt_hash and "created" in file_header
    assert len(runs) == 1
    assert len(rows) == len(records) == len({(r["ts"], r["window_end"], r["src_ip"]) for r in rows})
    row = next(r for r in rows if r["src_ip"] == ATTACKER_IP)
    for key in ("label_pred", "confidence", "reason", "reason_truncated", "parse_ok", "transient_error",
                "latency_ms", "prompt_hash", "model", "options", "raw_sha256", "skipped_filtered", "error"):
        assert key in row
    skipped = [r for r in rows if r["skipped_filtered"]]
    assert {r["src_ip"] for r in skipped} == {DEFENDER_IP}  # the protected Victim is sent (D10)
    assert all(r["label_pred"] == "BENIGN" for r in skipped)


def test_predictions_file_has_lf_line_ends_on_every_os(tmp_path, builder):
    """The 3B files were written in text mode: CRLF on Windows, so their hashes were of CRLF copies."""
    records = labelled_records()
    path = tmp_path / "p.jsonl"
    detector = LlmDetector(FakeBackend(syn_responder), builder)
    hdr = header(prompt_hash=builder.prompt_hash)
    for limit in (2, 1):  # a new file, then a resume
        out = PredictionsFile(path, hdr)
        out.start_run(load_ms=1.0)
        run_offline(records, detector, out, limit=limit)
        out.close()
    data = path.read_bytes()
    assert b"\r" not in data
    assert data.count(b"\n") == 1 + 2 + 3  # header, two run lines, three rows


def test_transient_errors_are_retried_on_resume(tmp_path, builder):
    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP]
    path = tmp_path / "p.jsonl"
    hdr = header(prompt_hash=builder.prompt_hash)
    down = LlmDetector(FakeBackend(lambda user: BackendResult(None, 5.0, error="transport: timed out",
                                                              transient=True)), builder)
    out = PredictionsFile(path, hdr)
    stats = run_offline(records, down, out)
    out.close()
    assert stats["transient_errors"] == len(records) and stats["decided"] == 0
    _, _, rows = read_predictions(path)
    assert all(r["transient_error"] and r["label_pred"] is None and r["parse_ok"] is None for r in rows)
    assert prediction_alerts(records, rows, rule_baseline.evaluation_filter()) == []

    up = LlmDetector(FakeBackend(syn_responder), builder)
    out = PredictionsFile(path, hdr)
    assert out.done == set()  # nothing counts as decided yet
    stats = run_offline(records, up, out)
    out.close()
    assert stats["written"] == len(records) and stats["transient_errors"] == 0
    _, _, rows = read_predictions(path)
    latest = latest_rows(rows)
    assert len(rows) == 2 * len(records) and len(latest) == len(records)
    assert not any(r["transient_error"] for r in latest)
    assert len(prediction_alerts(records, rows, rule_baseline.evaluation_filter())) == len(records)


def test_a_parse_failure_stays_a_fail_open_benign_row(tmp_path, builder):
    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP][:1]
    out = PredictionsFile(tmp_path / "p.jsonl", header(prompt_hash=builder.prompt_hash))
    run_offline(records, LlmDetector(FakeBackend(lambda user: "not json"), builder), out)
    out.close()
    _, _, [row] = read_predictions(tmp_path / "p.jsonl")
    assert (row["label_pred"], row["parse_ok"], row["transient_error"]) == ("BENIGN", False, False)
    assert PredictionsFile(tmp_path / "p.jsonl", header(prompt_hash=builder.prompt_hash)).done == {
        (row["ts"], row["window_end"], row["src_ip"])}


def test_an_ollama_answer_without_counts_is_a_transient_row_and_retried(tmp_path, builder):
    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP][:2]
    path = tmp_path / "p.jsonl"
    hdr = header(prompt_hash=builder.prompt_hash, backend="ollama", model="m")
    empty = json.dumps({"message": {"role": "assistant", "content": ""}}).encode()
    down = OllamaBackend("m", post=FakePost(empty), sleep=lambda s: None)
    out = PredictionsFile(path, hdr)
    stats = run_offline(records, LlmDetector(down, builder), out)
    out.close()
    assert stats["transient_errors"] == len(records) and stats["decided"] == 0
    _, _, rows = read_predictions(path)
    assert all(r["transient_error"] and r["label_pred"] is None and r["error"] == "incomplete_response"
               for r in rows)
    assert PredictionsFile(path, hdr).done == set()


def test_older_ollama_fail_open_rows_without_counts_are_read_as_transient():
    """Rows written before the Ollama backend marked them transient (final.B gemma3:1b, 2026-10-19)."""
    usage = {"prompt_eval_count": None, "eval_count": None, "done_reason": None, "retries": 0}
    old = {"backend": "ollama", "label_pred": "BENIGN", "parse_ok": False, "transient_error": False,
           "error": "parse: empty answer", "usage": usage}
    assert offline.is_transient(old)
    answered = {**old, "usage": {**usage, "eval_count": 20, "done_reason": "stop"}}
    assert not offline.is_transient(answered)  # the model answered badly: stays a fail-open BENIGN
    assert not offline.is_transient({**old, "parse_ok": True})
    assert not offline.is_transient({**old, "usage": {}})  # never called (invalid record, too long)
    assert not offline.is_transient({**old, "backend": "gemini"})


def test_a_long_reason_is_kept_truncated(tmp_path, builder):
    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP][:1]
    out = PredictionsFile(tmp_path / "p.jsonl", header(prompt_hash=builder.prompt_hash))
    run_offline(records, LlmDetector(FakeBackend(lambda user: answer("SYN_FLOOD", 0.9, "y" * 300)), builder), out)
    out.close()
    _, _, [row] = read_predictions(tmp_path / "p.jsonl")
    assert row["label_pred"] == "SYN_FLOOD" and row["parse_ok"] is True
    assert row["reason_truncated"] is True and len(row["reason"]) == 120


@pytest.mark.parametrize("field", ["input_sha256", "prompt_hash", "backend", "model", "thinking"])
def test_resume_refuses_a_different_run(tmp_path, field):
    path = tmp_path / "p.jsonl"
    PredictionsFile(path, header()).close()
    with pytest.raises(ResumeMismatch, match=field):
        PredictionsFile(path, header(**{field: "other"}))


def test_default_output_is_filename_safe():
    path = default_output("eval-01", "ollama", "gemma3:4b")
    assert path.name == "eval-01.ollama.gemma3-4b.predictions.jsonl"
    assert path.parent.name == "llm" and path.parent.parent.name == "experiments"
    ablation = default_output("eval-01", "gemini", "gemini-3.8-flash", variant="thinking-default")
    assert ablation.name == "eval-01.gemini.gemini-3.8-flash.thinking-default.predictions.jsonl"


# --- D10: filter parity -------------------------------------------------------------------------


def test_both_paths_build_the_filter_from_the_same_constants(monkeypatch):
    built = rule_baseline.evaluation_filter()
    assert built.whitelist == filters.DEFAULT_WHITELIST == {"192.168.56.1", "192.168.56.30"}
    assert built.protected_hosts == filters.DEFAULT_PROTECTED_HOSTS == {"192.168.56.20"}
    assert (built.cooldown_seconds, built.min_confidence) == (0.0, 0.5)

    import ptyxiaki.detect.llm.__main__ as llm_cli
    import ptyxiaki.eval.__main__ as eval_cli

    # Both CLIs use the one factory, not a copy of its arguments.
    assert llm_cli.evaluation_filter is rule_baseline.evaluation_filter
    assert eval_cli.evaluation_filter is rule_baseline.evaluation_filter

    calls = []
    real = rule_baseline.evaluation_filter

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(rule_baseline, "evaluation_filter", spy)
    rule_baseline.run_rules(labelled_records())
    assert len(calls) == 1


def victim_flood_records():
    """The protected Victim sending a SYN flood and an ICMP flood: one shape the filter keeps, one it drops."""
    packets = [tcp_packet(2000.0 + i * 0.004, src=VICTIM_IP, dst=ATTACKER_IP, dport=80, sport=30000 + i)
               for i in range(500)]
    packets += [icmp_packet(2002.0 + i * 0.004, src=VICTIM_IP, dst=ATTACKER_IP) for i in range(500)]
    records = [r for r in records_for(packets) if r["src_ip"] == VICTIM_IP]
    for record in records:
        record["label"] = "BENIGN"
    return records


def rows_like(alerts):
    return [{"ts": a["ts"], "window_end": a["window_end"], "src_ip": a["src_ip"], "label_pred": a["attack_type"],
             "confidence": a["confidence"], "reason": "x"} for a in alerts]


def test_protected_host_llm_predictions_are_filtered_exactly_like_rule_alerts():
    records = victim_flood_records()
    # What the rules raise on the Victim's floods, before the filter.
    unfiltered_rules = rule_baseline.run_rules(records, protected_hosts=(), whitelist=())
    assert {a["attack_type"] for a in unfiltered_rules} == {"SYN_FLOOD", "ICMP_FLOOD"}
    kept_rules = rule_baseline.run_rules(records)
    # The same decisions coming from the LLM, through the same filter.
    kept_llm = prediction_alerts(records, rows_like(unfiltered_rules), rule_baseline.evaluation_filter())

    def keys(alerts):
        return sorted((a["src_ip"], a["ts"], a["attack_type"]) for a in alerts)

    assert keys(kept_llm) == keys(kept_rules)
    assert {a["attack_type"] for a in kept_llm} == {"SYN_FLOOD"}  # passes: not reply-shaped
    assert all(a["src_ip"] == VICTIM_IP for a in kept_llm)
    # ICMP_FLOOD from the protected host is dropped, as the rule alert is.


def test_the_protected_host_is_sent_to_the_model(builder):
    records = victim_flood_records()
    backend = FakeBackend(lambda user: answer("SYN_FLOOD"))
    detector = LlmDetector(backend, builder, skip_sources=rule_baseline.evaluation_filter().whitelist)
    decisions = [detector.decide(r) for r in records]
    assert len(backend.calls) == len(records)
    assert not any(d.skipped_filtered for d in decisions)


def test_llm_alerts_are_filtered_like_rule_alerts():
    records = labelled_records()
    victim = next(r for r in records if r["src_ip"] == VICTIM_IP)
    attacker = next(r for r in records if r["src_ip"] == ATTACKER_IP)
    rows = [
        {"ts": victim["ts"], "window_end": victim["window_end"], "src_ip": VICTIM_IP, "label_pred": "PORT_SCAN",
         "confidence": 0.9, "reason": "x"},
        {"ts": attacker["ts"], "window_end": attacker["window_end"], "src_ip": ATTACKER_IP,
         "label_pred": "SYN_FLOOD", "confidence": 0.4, "reason": "x"},
    ]
    assert prediction_alerts(records, rows, rule_baseline.evaluation_filter()) == []
    rows[1]["confidence"] = 0.6
    kept = prediction_alerts(records, rows, rule_baseline.evaluation_filter())
    assert [(a["src_ip"], a["attack_type"]) for a in kept] == [(ATTACKER_IP, "SYN_FLOOD")]
    assert len(prediction_alerts(records, rows, None)) == 2


# --- CLI: offline and smoke, key never logged (D13) --------------------------------------------


def test_offline_cli_and_report(tmp_path, monkeypatch, capsys, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli
    from ptyxiaki.eval.__main__ import main as eval_main

    directory, records = capture
    monkeypatch.setattr(llm_cli, "build_backend", lambda args: FakeBackend(syn_responder, model=args.model))
    out = tmp_path / "pred.jsonl"
    assert llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "ollama", "--model", "m",
                         "-o", str(out)]) == 0
    err = capsys.readouterr().err
    assert "parse_ok_rate: 1.000" in err

    manifest = directory / "eval-01.manifest.jsonl"
    attacker = [r for r in records if r["src_ip"] == ATTACKER_IP]
    manifest.write_text(json.dumps({"attack_type": "SYN_FLOOD", "src_ip": ATTACKER_IP, "t_start": attacker[0]["ts"],
                                    "t_end": attacker[-1]["window_end"]}) + "\n", encoding="utf-8")
    assert eval_main(["report", str(directory / "eval-01.labelled.jsonl"), "--predictions", str(out)]) == 0
    report = capsys.readouterr().out
    assert "# LLM evaluation" in report and "## Episodes" in report and "Unfiltered" in report
    assert "transient errors (not decided): 0" in report and "Incomplete run" not in report


def test_offline_cli_refuses_an_evaluation_input_with_an_unfrozen_prompt(tmp_path, monkeypatch, capsys, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    directory, _ = capture
    monkeypatch.setattr(llm_cli, "build_backend", lambda args: FakeBackend(syn_responder, model=args.model))
    out = tmp_path / "pred.jsonl"
    assert llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "ollama", "--model", "m",
                         "--prompt-version", "v1", "-o", str(out)]) == 2
    assert "frozen prompt_hash" in capsys.readouterr().err
    assert not out.exists()


def test_report_counts_unresolved_transient_errors(tmp_path, capsys, capture, builder):
    from ptyxiaki.eval.__main__ import main as eval_main

    directory, records = capture
    path = tmp_path / "p.jsonl"
    out = PredictionsFile(path, header(input="eval-01.parquet", input_sha256=file_sha256(directory / "eval-01.parquet"),
                                       prompt_hash=builder.prompt_hash))
    flaky = iter([True, False] * len(records))

    def respond(user):
        if next(flaky):
            return BackendResult(None, 5.0, error="http_503", transient=True)
        return syn_responder(user)

    run_offline(records, LlmDetector(FakeBackend(respond), builder, filters.DEFAULT_WHITELIST), out)
    out.close()
    _, _, rows = read_predictions(path)
    transient = sum(1 for r in rows if r["transient_error"])
    assert transient > 0
    assert eval_main(["report", str(directory / "eval-01.labelled.jsonl"), "--predictions", str(path)]) == 0
    report = capsys.readouterr().out
    assert f"transient errors (not decided): {transient}" in report
    assert "Incomplete run" in report


def test_smoke_uses_calibration_only_and_skips_examples(builder):
    from ptyxiaki.detect.llm.__main__ import smoke_records

    exclude = {(e.source, e.line) for e in builder.examples}
    skip = filters.DEFAULT_WHITELIST
    records, extras = smoke_records(50, 1, skip, exclude)
    assert len(records) == 50
    assert all(r["src_ip"] not in skip for r in records)
    sources = {tuple(e["smoke_source"].rsplit(":", 1)) for e in extras}
    assert not {(s, int(n)) for s, n in sources} & exclude
    assert all(s.split("/", 1)[0] in CALIBRATION_SETS for s, _ in sources)  # never the old 2A.2 files
    assert not any(str(EVALUATION_ROOT) in s for s, _ in sources)
    assert smoke_records(50, 1, skip, exclude)[1] == extras  # seeded


def test_gemini_key_never_reaches_logs_or_files(tmp_path, monkeypatch, capsys, caplog, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    directory, _ = capture
    monkeypatch.setenv(API_KEY_ENV, FAKE_KEY)
    # The first response answers the warm-up probe.
    post = FakePost(gemini_body(answer("BENIGN")), HttpError(400, f"bad request, key={FAKE_KEY}"),
                    HttpError(402, f"no credit for {FAKE_KEY}"))

    def build(args):
        return GeminiBackend(args.model, rpm=6000, post=post, sleep=lambda s: None)

    monkeypatch.setattr(llm_cli, "build_backend", build)
    out = tmp_path / "gemini.jsonl"
    code = llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "gemini", "--model",
                         "gemini-3.8-flash", "-o", str(out), "--verbose"])
    assert code == 3  # 402 stops the run cleanly
    captured = capsys.readouterr()
    assert FAKE_KEY not in captured.err and FAKE_KEY not in captured.out
    assert FAKE_KEY not in caplog.text
    assert FAKE_KEY not in out.read_text(encoding="utf-8")
    assert all(FAKE_KEY not in request["url"] for request in post.requests)
    _, _, rows = read_predictions(out)
    assert rows and rows[0]["error"] == "http_400"


def test_gemini_header_records_the_accepted_thinking_setting(tmp_path, monkeypatch, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli
    from ptyxiaki.detect.llm.backends.gemini import THINKING_CANDIDATES

    directory, _ = capture
    monkeypatch.setenv(API_KEY_ENV, FAKE_KEY)
    post = FakePost(HttpError(400, "thinking_level minimal is not supported"), gemini_body(answer("BENIGN")))
    monkeypatch.setattr(llm_cli, "build_backend",
                        lambda args: GeminiBackend(args.model, rpm=6000, post=post, sleep=lambda s: None))
    out = tmp_path / "gemini.jsonl"
    assert llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "gemini", "--model",
                         "gemini-3.8-flash", "-o", str(out), "--limit", "2"]) == 0
    file_header, _, rows = read_predictions(out)
    # The warm-up probe settled the setting before the header was written.
    assert file_header["options"]["thinking_config"] == THINKING_CANDIDATES[1]
    assert rows and all(row["options"]["thinking_config"] == THINKING_CANDIDATES[1] for row in rows)


def test_gemini_probe_failure_exits_2(tmp_path, monkeypatch, capsys, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    directory, _ = capture
    monkeypatch.setenv(API_KEY_ENV, FAKE_KEY)
    post = FakePost(HttpError(404, "model not found"))
    monkeypatch.setattr(llm_cli, "build_backend",
                        lambda args: GeminiBackend(args.model, rpm=6000, post=post, sleep=lambda s: None))
    out = tmp_path / "gemini.jsonl"
    assert llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "gemini", "--model",
                         "nope", "-o", str(out)]) == 2
    assert "probe" in capsys.readouterr().err and not out.exists()


def test_gemini_without_key_exits_2(monkeypatch, capsys, capture):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    directory, _ = capture
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    assert llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "gemini", "--model", "m"]) == 2
    assert API_KEY_ENV in capsys.readouterr().err


def test_smoke_cli_writes_a_summary(tmp_path, monkeypatch, capsys):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    monkeypatch.setattr(llm_cli, "build_backend", lambda args: FakeBackend(syn_responder, model=args.model))
    out = tmp_path / "smoke.jsonl"
    assert llm_cli.main(["smoke", "--backend", "ollama", "--model", "gemma3:1b", "--n", "20", "-o", str(out)]) == 0
    err = capsys.readouterr().err
    for line in ("load_ms:", "parse_ok_rate: 1.000 (20/20)", "latency_p50_ms:", "latency_p95_ms:"):
        assert line in err
    file_header, runs, rows = read_predictions(out)
    assert file_header["input"].startswith("calibration smoke") and len(rows) == 20 and len(runs) == 1
    assert all("smoke_source" in row for row in rows)


def test_smoke_sample_file_is_sent_as_listed(tmp_path, monkeypatch, builder):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    exclude = {(e.source, e.line) for e in builder.examples}
    skip = filters.DEFAULT_WHITELIST
    _, extras = llm_cli.smoke_records(10, 1, skip, exclude)
    sample = tmp_path / "sample.txt"
    sample.write_text("# a comment\n" + "".join(f"{e['smoke_source']}\n" for e in extras), encoding="utf-8")
    entries = llm_cli.read_sample(sample)
    assert [f"{s}:{n}" for s, n in entries] == [e["smoke_source"] for e in extras]
    records, again = llm_cli.sample_records(entries, skip, exclude)
    assert again == extras and len(records) == 10

    # The same draw, disjoint from the sample.
    _, other = llm_cli.smoke_records(10, 1, skip, exclude | set(entries))
    assert not {e["smoke_source"] for e in other} & {e["smoke_source"] for e in extras}

    example = builder.examples[0]
    with pytest.raises(ValueError, match="few-shot"):
        llm_cli.sample_records([(example.source, example.line)], skip, exclude)
    with pytest.raises(ValueError, match="come from"):
        llm_cli.sample_records([("baseline.jsonl", 1)], skip, exclude)
    bad = tmp_path / "bad.txt"
    bad.write_text("2c1/benign_ssh.jsonl\n", encoding="utf-8")
    with pytest.raises(ValueError, match="source:line"):
        llm_cli.read_sample(bad)


def test_smoke_cli_with_sample_and_exclude_sample(tmp_path, monkeypatch, builder):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    monkeypatch.setattr(llm_cli, "build_backend", lambda args: FakeBackend(syn_responder, model=args.model))
    exclude = {(e.source, e.line) for e in builder.examples}
    _, extras = llm_cli.smoke_records(5, 3, filters.DEFAULT_WHITELIST, exclude)
    sample = tmp_path / "A.txt"
    sample.write_text("".join(f"{e['smoke_source']}\n" for e in extras), encoding="utf-8")
    out_a, out_b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    assert llm_cli.main(["smoke", "--backend", "ollama", "--model", "m", "--sample", str(sample),
                         "-o", str(out_a)]) == 0
    assert llm_cli.main(["smoke", "--backend", "ollama", "--model", "m", "--n", "5", "--seed", "3",
                         "--exclude-sample", str(sample), "-o", str(out_b)]) == 0
    header_a, _, rows_a = read_predictions(out_a)
    header_b, _, rows_b = read_predictions(out_b)
    assert [r["smoke_source"] for r in rows_a] == [e["smoke_source"] for e in extras]
    assert header_a["input"] == "calibration smoke sample A.txt"
    assert header_b["input"].endswith("excluding A.txt") and len(rows_b) == 5
    assert not {r["smoke_source"] for r in rows_a} & {r["smoke_source"] for r in rows_b}


# --- review fixes of 2026-10-19 (code review of 866dfd8..a2bd124) --------------------------------


def test_a_stop_status_writes_no_row(tmp_path, builder):
    """Review #5: a 403 stops the offline run; the record gets no BENIGN row and is retried on resume."""
    from ptyxiaki.detect.llm.backends import BackendStop

    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP][:2]
    path = tmp_path / "p.jsonl"
    out = PredictionsFile(path, header(prompt_hash=builder.prompt_hash, backend="ollama", model="m"))
    backend = OllamaBackend("m", post=FakePost(HttpError(403, "forbidden")), sleep=lambda s: None)
    with pytest.raises(BackendStop):
        run_offline(records, LlmDetector(backend, builder), out)
    out.close()
    assert read_predictions(path)[2] == []


def offline_run(tmp_path, capture, monkeypatch, respond=None):
    import ptyxiaki.detect.llm.__main__ as llm_cli

    directory, _ = capture
    monkeypatch.setattr(llm_cli, "build_backend", lambda args: FakeBackend(respond or syn_responder, model=args.model))
    out = tmp_path / "pred.jsonl"
    code = llm_cli.main(["offline", str(directory / "eval-01.parquet"), "--backend", "ollama", "--model", "m",
                         "-o", str(out)])
    return code, out


def test_report_refuses_predictions_of_another_capture(tmp_path, monkeypatch, capsys, capture):
    """Review #6: the predictions file must belong to the labelled capture (input SHA-256 and keys)."""
    from ptyxiaki.eval.__main__ import main as eval_main

    directory, _ = capture
    labelled = str(directory / "eval-01.labelled.jsonl")
    code, out = offline_run(tmp_path, capture, monkeypatch)
    assert code == 0
    assert eval_main(["report", labelled, "--predictions", str(out)]) == 0
    capsys.readouterr()

    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
    other_input = tmp_path / "other_input.jsonl"
    write_jsonl([{**lines[0], "input_sha256": "b" * 64}, *lines[1:]], other_input)
    assert eval_main(["report", labelled, "--predictions", str(other_input)]) == 2
    assert "input SHA-256" in capsys.readouterr().err

    other_keys = tmp_path / "other_keys.jsonl"
    shifted = [lines[0]] + [{**row, "ts": "2027-01-01T00:00:00Z"} if "src_ip" in row else row for row in lines[1:]]
    write_jsonl(shifted, other_keys)
    assert eval_main(["report", labelled, "--predictions", str(other_keys)]) == 2
    assert "not in" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["num_ctx", "num_predict", "max_output_tokens", "seed", "temperature",
                                 "thinking_config"])
def test_resume_refuses_different_answer_options(tmp_path, key):
    """Review #7: a resume with other answer-shaping options would mix two configurations in one file."""
    path = tmp_path / "p.jsonl"
    PredictionsFile(path, header(options={key: 1, "url": "a", "rpm": 6})).close()
    with pytest.raises(ResumeMismatch, match=key):
        PredictionsFile(path, header(options={key: 2, "url": "a", "rpm": 6}))
    PredictionsFile(path, header(options={key: 1, "url": "b", "rpm": 3})).close()  # not answer-shaping


def test_a_cut_last_line_is_dropped_and_its_record_rerun(tmp_path, builder, caplog):
    """Review #8: a run killed mid-write resumes: the cut line is dropped with a warning and rerun."""
    records = [r for r in labelled_records() if r["src_ip"] == ATTACKER_IP][:2]
    path = tmp_path / "p.jsonl"
    hdr = header(prompt_hash=builder.prompt_hash)
    detector = LlmDetector(FakeBackend(syn_responder), builder)
    out = PredictionsFile(path, hdr)
    run_offline(records, detector, out)
    out.close()
    path.write_bytes(path.read_bytes()[:-40])
    with caplog.at_level("WARNING"):
        out = PredictionsFile(path, hdr)
    assert len(out.done) == 1 and "cut" in caplog.text
    stats = run_offline(records, detector, out)
    out.close()
    assert stats["written"] == 1
    _, _, rows = read_predictions(path)
    assert len(rows) == 2 and len(latest_rows(rows)) == 2


def test_offline_cli_summary_has_counters_when_the_run_stops(tmp_path, monkeypatch, capsys, capture):
    """Review #9: the summary printed on a stop still counts what this run wrote."""
    from ptyxiaki.detect.llm.backends import BackendStop

    calls = iter(range(10_000))

    def respond(user):
        if next(calls) >= 2:
            raise BackendStop("Gemini HTTP 429 after 5 retries")
        return syn_responder(user)

    code, out = offline_run(tmp_path, capture, monkeypatch, respond)
    assert code == 3
    _, _, rows = read_predictions(out)
    assert len(rows) >= 2
    assert f"written: {len(rows)}" in capsys.readouterr().err


# --- fixes of the second code review (2026-10-19, a2bd124..deb2f54) --------------------------------


def test_a_refused_resume_leaves_the_file_untouched(tmp_path):
    """Second review #3: a file of another run is refused before anything in it is changed."""
    path = tmp_path / "p.jsonl"
    PredictionsFile(path, header(model="other-model")).close()
    path.write_bytes(path.read_bytes() + b'{"ts": "2026-10-1')  # another run's last line, mid-write
    before = path.read_bytes()
    with pytest.raises(ResumeMismatch):
        PredictionsFile(path, header())
    assert path.read_bytes() == before


def test_a_file_with_only_a_cut_header_starts_again(tmp_path, caplog):
    """Second review #4: a run killed while writing its header leaves nothing to resume: start anew."""
    path = tmp_path / "p.jsonl"
    path.write_bytes(b'{"header": true, "created": "2026-10-19T2')
    with caplog.at_level("WARNING"):
        PredictionsFile(path, header()).close()
    file_header, runs, rows = read_predictions(path)
    assert file_header["input_sha256"] == "a" * 64 and runs == [] and rows == []
    assert "cut" in caplog.text


def test_report_reads_a_run_whose_last_line_is_cut(tmp_path, monkeypatch, capsys, capture):
    """Second review #5: a killed run can still be reported (as incomplete), not a traceback."""
    from ptyxiaki.eval.__main__ import main as eval_main

    directory, _ = capture
    code, out = offline_run(tmp_path, capture, monkeypatch)
    assert code == 0
    out.write_bytes(out.read_bytes()[:-40])
    assert eval_main(["report", str(directory / "eval-01.labelled.jsonl"), "--predictions", str(out)]) == 0
    captured = capsys.readouterr()
    assert "Incomplete run" in captured.out and "cut" in captured.err
