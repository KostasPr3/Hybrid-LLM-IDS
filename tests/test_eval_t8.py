"""Phase 4A T8 (`eval.t8`): the live hybrid of A7 from synthetic hybrid, mitigation and manifest logs."""

import json

import pytest

from ptyxiaki.eval import t8
from ptyxiaki.eval.label import Episode
from ptyxiaki.eval.timeutil import parse_iso, to_iso

T0 = parse_iso("2026-11-02T10:00:00Z")
ATTACKER, CLIENT, VICTIM = "192.168.56.10", "192.168.56.40", "192.168.56.20"


def _w(offset: float) -> str:
    return to_iso(T0 + offset)


def _line(src, route, outcome, offset, logged, label=None, wait=None, rejected=False, latency=4000.0):
    return {"ts": _w(offset - 2), "window_end": _w(offset), "src_ip": src, "route": route,
            "route_reason": "x", "route_zones": [], "outcome": outcome, "replaced_by": None,
            "label_pred": label, "confidence": 0.8 if label else None,
            "rejected_inconsistent": rejected if outcome == "decided" else None,
            "parse_ok": True if outcome == "decided" else None, "transient_error": False if outcome == "decided" else None,
            "error": None, "queue_wait_ms": wait, "latency_ms": latency if outcome == "decided" else None,
            "logged_at": T0 + logged}


def _event(kind, ip, attack, window_end, t_alert, t_applied=None, error=None):
    return {"event": kind, "ip": ip, "rule": attack.lower(), "attack_type": attack, "window_start": _w(window_end - 2),
            "window_end": _w(window_end), "t_alert": T0 + t_alert,
            "t_applied": None if t_applied is None else T0 + t_applied, "attempts": 1, "ttl": 120, "error": error,
            "src_macs": ["08:00:27:00:00:01"], "ipmac": None if kind == "block_refused" else "verified"}


HYBRID = [
    _line(CLIENT, "ESCALATE", "decided", 28, 30.0, "HTTP_FLOOD", wait=3000),
    _line(CLIENT, "ESCALATE", "decided", 40, 45.0, "SSH_BRUTEFORCE", wait=2000, rejected=True),
    _line(CLIENT, "ESCALATE", "coalesced", 42, 44.0),
    _line(CLIENT, "ESCALATE", "dropped", 44, 46.0),
    _line(ATTACKER, "ESCALATE", "decided", 62, 66.0, "BENIGN", wait=500),
    _line(ATTACKER, "ESCALATE", "decided", 64, 70.5, "SSH_BRUTEFORCE", wait=1000),
    _line(ATTACKER, "CONFIRM", "decided", 364, 368.0, "HTTP_FLOOD", wait=9000),
    _line(CLIENT, "ESCALATE", "abandoned", 400, 401.0),
]

EVENTS = [
    _event("block_applied", CLIENT, "HTTP_FLOOD", 28, 30.0, 30.3),
    _event("block_refused", VICTIM, "PORT_SCAN", 38, 40.0, error="never_block"),
    _event("block_applied", ATTACKER, "SSH_BRUTEFORCE", 64, 70.5, 70.9),
    _event("block_refreshed", ATTACKER, "SSH_BRUTEFORCE", 66, 74.0, 74.2),
    _event("block_refreshed", CLIENT, "HTTP_FLOOD", 98, 100.0, 100.1),
    _event("block_applied", ATTACKER, "SSH_BRUTEFORCE", 248, 250.0, 250.2),
    _event("block_applied", ATTACKER, "HTTP_FLOOD", 362, 362.0, 362.4),
]

MANIFEST = [
    {"attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER, "t_start": _w(60), "t_end": _w(120)},
    {"attack_type": "HTTP_FLOOD", "src_ip": ATTACKER, "t_start": _w(360), "t_end": _w(390)},
]

SUMMARY = """INFO something
--- detection summary ---
records_seen: 300
llm_decisions: 5
hybrid_coalesced: 1
llm_queue_dropped: 1
llm_abandoned: 1
llm_queue_wait_p50_ms: 1000.0
llm_queue_wait_p95_ms: 9000.0
"""


def _write(path, lines):
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return path


@pytest.fixture
def files(tmp_path):
    return (_write(tmp_path / "hybrid.jsonl", HYBRID), _write(tmp_path / "mitigation.jsonl", EVENTS),
            _write(tmp_path / "manifest.jsonl", MANIFEST))


def _episodes():
    return [Episode(m["attack_type"], m["src_ip"], parse_iso(m["t_start"]), parse_iso(m["t_end"])) for m in MANIFEST]


def test_episode_timings_decision_block_and_who_decided():
    ssh, http = t8.episode_timings(_episodes(), HYBRID, EVENTS)
    assert ssh.decision_s == pytest.approx(10.5) and ssh.decided_by == "LLM"
    assert ssh.block_s == pytest.approx(10.9) and ssh.first_block["event"] == "block_applied"
    assert ssh.llm_decision_s == pytest.approx(10.5)
    # The HTTP alert's window is not an LLM window (the CONFIRM line is a later window): the rules decided.
    assert http.decision_s == pytest.approx(2.0) and http.decided_by == "rules"
    assert http.block_s == pytest.approx(2.4)
    assert http.llm_decision_s == pytest.approx(8.0)


def test_span_is_cut_at_the_next_episode_of_the_same_source():
    episodes = [Episode("SSH_BRUTEFORCE", ATTACKER, T0, T0 + 10), Episode("HTTP_FLOOD", ATTACKER, T0 + 40, T0 + 50),
                Episode("HTTP_FLOOD", "192.168.56.11", T0 + 20, T0 + 30)]
    assert t8.episode_spans(episodes) == [T0 + 40, T0 + 110, T0 + 90]


def test_a_rejected_or_benign_answer_is_never_an_llm_decision():
    lines = [_line(ATTACKER, "ESCALATE", "decided", 64, 70.5, "HTTP_FLOOD", wait=1, rejected=True)]
    (ssh, _) = t8.episode_timings(_episodes(), lines, EVENTS)
    assert ssh.decided_by == "rules" and ssh.first_llm_attack is None


def test_no_alert_and_no_block_in_the_span():
    (ssh, _) = t8.episode_timings(_episodes(), HYBRID, [EVENTS[0]])
    assert ssh.first_alert is None and ssh.decision_s is None and ssh.block_s is None and ssh.decided_by is None


def test_wrong_blocks_and_attacker_blocks_outside_the_spans():
    wrong = t8.wrong_blocks(_episodes(), EVENTS)
    assert list(wrong) == [CLIENT]
    assert (wrong[CLIENT].applied, wrong[CLIENT].refreshed, wrong[CLIENT].first) == (1, 1, T0 + 30.3)
    outside = t8.attacker_blocks_outside(_episodes(), EVENTS)
    assert [e["t_applied"] for e in outside] == [T0 + 250.2]


def test_render_queue_outcomes_and_summary_check(files, tmp_path):
    run_log = tmp_path / "run_log.txt"
    run_log.write_text(SUMMARY, encoding="utf-8")
    text = t8.render(t8.build(*files, run_log))
    # ESCALATE decided waits 3000, 2000, 500, 1000: nearest rank p50 1000, p95 3000; CONFIRM apart.
    assert "| ESCALATE (T8) | 4 | 1000 | 3000 | 3000 |" in text
    assert "| CONFIRM (for comparison, not T8) | 1 | 9000 | 9000 |" in text
    assert f"| ESCALATE | {CLIENT} | 2 | 1 | 1 | 1 | 5 |" in text
    assert "| all | all | 5 | 1 | 1 | 1 | 8 |" in text
    assert "Decided answers that H1b rejected (`rejected_inconsistent`): 1." in text
    assert "| decided | 5 | `llm_decisions` | 5 | yes |" in text
    assert f"| {CLIENT} | 1 | 1 | {_w(30.3)} | HTTP_FLOOD 2 |" in text
    assert f"| {VICTIM} | never_block | 1 |" in text
    assert "Blocks of an attacker outside every episode span: 1." in text
    assert f"| SSH_BRUTEFORCE {ATTACKER} | {_w(60)} | {_w(180)} | 10.5 | LLM |" in text


def test_summary_mismatch_is_shown(files, tmp_path):
    run_log = tmp_path / "run_log.txt"
    run_log.write_text(SUMMARY.replace("hybrid_coalesced: 1", "hybrid_coalesced: 7"), encoding="utf-8")
    text = t8.render(t8.build(*files, run_log))
    assert "| coalesced | 1 | `hybrid_coalesced` | 7 | **no** |" in text


def test_run_log_without_summary_is_refused(tmp_path):
    path = tmp_path / "run_log.txt"
    path.write_text("INFO started\n", encoding="utf-8")
    with pytest.raises(t8.T8Error, match="detection summary"):
        t8.read_run_summary(path)


def test_cli_writes_the_report_and_refuses_a_wrong_log(files, tmp_path, capsys):
    hybrid, mitigation, manifest = files
    out = tmp_path / "t8.md"
    argv = ["--hybrid-log", str(hybrid), "--mitigation-log", str(mitigation), "--manifest", str(manifest)]
    assert t8.main([*argv, "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# T8")
    # The mitigation log given as the hybrid log: it has no `outcome`.
    assert t8.main(["--hybrid-log", str(mitigation), "--mitigation-log", str(mitigation), "--manifest",
                    str(manifest)]) == 2
    assert "unknown outcome" in capsys.readouterr().err


def test_eval_cli_has_t8(files, tmp_path):
    from ptyxiaki.eval.__main__ import main

    hybrid, mitigation, manifest = files
    out = tmp_path / "t8.md"
    assert main(["t8", "--hybrid-log", str(hybrid), "--mitigation-log", str(mitigation), "--manifest", str(manifest),
                 "-o", str(out)]) == 0
    assert "## Wrong blocks" in out.read_text(encoding="utf-8")
