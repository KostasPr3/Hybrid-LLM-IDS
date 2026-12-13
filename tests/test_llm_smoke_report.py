"""Phase 3A smoke summary (`detect/llm/smoke_report.py`): heuristic labels, first call, filter, cost."""

import json

import pytest

from ptyxiaki.detect.llm import smoke_report
from ptyxiaki.detect.llm.smoke_report import (
    VICTIM_TRUE,
    after_filter,
    report,
    split_first_calls,
    true_label,
)


def row(source, src_ip, label, latency=100.0, parse_ok=True, confidence=0.9, usage=None, **extra):
    return {"ts": f"2026-10-04T10:00:{len(source) % 60:02d}Z", "window_end": "2026-10-04T10:00:02Z",
            "src_ip": src_ip, "label_pred": label, "confidence": confidence, "reason": "r",
            "reason_truncated": False, "parse_ok": parse_ok, "transient_error": False, "error": None,
            "skipped_filtered": False, "latency_ms": latency, "usage": usage or {},
            "smoke_source": source, **extra}


def write(path, header, lines):
    path.write_text("".join(json.dumps(line) + "\n" for line in [header, *lines]), encoding="utf-8")


def test_true_label_heuristic():
    assert true_label(row("2c1/http_flood_50.jsonl:3", "192.168.56.10", "BENIGN")) == "HTTP_FLOOD"
    assert true_label(row("2a2-reextract/syn_flood.jsonl:3", "192.168.56.20", "BENIGN")) == VICTIM_TRUE
    assert true_label(row("2c1/benign_web_busy.jsonl:9", "192.168.56.10", "BENIGN")) == "BENIGN"
    with pytest.raises(ValueError):
        true_label(row("2c1/unknown.jsonl:1", "192.168.56.10", "BENIGN"))


def test_filter_drops_only_reply_shaped_victim_alerts():
    rows = [row("2a2-reextract/syn_flood.jsonl:1", "192.168.56.20", "SYN_FLOOD"),
            row("2a2-reextract/port_scan.jsonl:1", "192.168.56.20", "PORT_SCAN"),
            row("2a2-reextract/icmp_flood.jsonl:1", "192.168.56.20", "ICMP_FLOOD"),
            row("2c1/benign_ssh.jsonl:1", "192.168.56.10", "HTTP_FLOOD", confidence=0.4),
            row("2c1/benign_ssh.jsonl:2", "192.168.56.10", "BENIGN", parse_ok=False)]
    labels, stats = after_filter(rows)
    # The Victim's SYN_FLOOD survives the filter (#10): only PORT_SCAN / ICMP_FLOOD are reply-shaped.
    assert labels == ["SYN_FLOOD", "BENIGN", "BENIGN", "BENIGN", "PARSE_FAIL"]
    assert stats["alerts_protected"] == 2 and stats["alerts_suppressed"] == 1


def test_first_call_after_each_run_is_apart():
    lines = [{"header": True}, {"run": True}, {"latency_ms": 900}, {"latency_ms": 10},
             {"run": True}, {"latency_ms": 800}, {"latency_ms": 20}]
    first, rest = split_first_calls(lines)
    assert [line["latency_ms"] for line in first] == [900, 800]
    assert [line["latency_ms"] for line in rest] == [10, 20]


def test_ollama_report(tmp_path):
    path = tmp_path / "smoke.ollama.m.predictions.jsonl"
    header = {"header": True, "model": "m", "backend": "ollama", "prompt_version": "v2", "prompt_hash": "ab" * 32,
              "code_commit": "c" * 40, "input": "calibration smoke sample smoke-A.txt",
              "options": {"num_ctx": 8192, "num_predict": 96}}
    lines = [{"run": True, "load_ms": 5000.0},
             row("2c1/syn_flood_80.jsonl:4", "192.168.56.10", "SYN_FLOOD", latency=9000.0,
                 usage={"prompt_eval_count": 2400, "eval_count": 40, "load_ms": 3.0}),
             row("2c1/syn_flood_80.jsonl:5", "192.168.56.20", "SYN_FLOOD", latency=200.0,
                 usage={"prompt_eval_count": 2410, "eval_count": 50}),
             row("2c1/benign_web_busy.jsonl:7", "192.168.56.10", "BENIGN", latency=300.0,
                 usage={"prompt_eval_count": 2390, "eval_count": 45})]
    write(path, header, lines)
    text = report(path)
    assert "first call: latency 9000 ms, of which Ollama load_ms 3" in text
    assert "warm latency (n=2): p50 200 ms, p95 300 ms" in text
    assert "parse_ok 3/3" in text
    assert "max 2410/8192 = 29.4%" in text
    assert "1 alerts on BENIGN windows (1 from the Victim .20)" in text
    assert "| BENIGN (.20) | . | 1 |" in text


def test_gemini_cost(tmp_path):
    path = tmp_path / "smoke.gemini.g.predictions.jsonl"
    header = {"header": True, "model": "g", "backend": "gemini", "options": {"thinking_config": {"thinkingLevel": "low"}}}
    usage = {"promptTokenCount": 1_000_000, "candidatesTokenCount": 100_000, "thoughtsTokenCount": 100_000,
             "cachedContentTokenCount": 500_000, "finishReason": "STOP", "modelVersion": "g"}
    write(path, header, [{"run": True, "load_ms": None},
                         row("2c1/benign_ssh.jsonl:1", "192.168.56.10", "BENIGN", usage=usage,
                             options={"thinking_config": {"thinkingLevel": "low"}})])
    text = report(path, scale=10)
    # 0.5M input at 0.75 + 0.5M cached at 0.075 + 0.2M output at 3.75 = 0.375 + 0.0375 + 0.75
    assert "$1.1625 for 1 records" in text
    assert "10 records: $11.62 as measured" in text
    assert "thinking_config: header `{'thinkingLevel': 'low'}`" in text


def test_cli_exit_codes(tmp_path, capsys):
    assert smoke_report.main([str(tmp_path / "missing.jsonl")]) == 2
    assert "error" in capsys.readouterr().err
