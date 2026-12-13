"""Phase 4A A1/A3: the hybrid by synthesis (spec H7) and its scoring (`eval.hybrid_compare`).

Records come from the real extractor. The LLM-only predictions file is written
here in the 3B format (frozen prompt hash in the header and every row), so the
synthesis runs through the same E2 check as on eval-01/02.
"""

import json

import pytest
from helpers import (
    ATTACKER_IP,
    INNOCENT_IP,
    VICTIM_IP,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
)

from ptyxiaki.detect.hybrid.__main__ import main as hybrid_main
from ptyxiaki.detect.hybrid.router import (
    CLEAR_ATTACK,
    CLEAR_BENIGN,
    CONFIRM,
    ESCALATE,
    Router,
)
from ptyxiaki.detect.hybrid.synthesis import (
    SynthesisError,
    h1_alerts,
    merge_replacements,
    read_predictions,
    synthesize,
)
from ptyxiaki.detect.hybrid.zones import FROZEN_ZONES_SHA256, load_zones
from ptyxiaki.detect.llm.offline import file_sha256, record_key
from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH
from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.engine import RuleEngine
from ptyxiaki.eval.compare import CompareError, load_capture
from ptyxiaki.eval.hybrid_compare import (
    HybridRun,
    _escalate_band,
    crlf_sha256,
    rules_low_thresholds,
    score_hybrid,
)

OPTIONS = {"temperature": 0, "seed": 42, "num_ctx": 8192, "num_predict": 96}


def _ssh_burst(start: float, attempts: int) -> list:
    return ssh_bruteforce_packets(start, attempts, 1.5 / attempts)


@pytest.fixture(scope="module")
def records():
    """Attacker windows at 5 (ESCALATE), 10 (CONFIRM), 13 (CLEAR_ATTACK) completed SSH connections, a quiet
    window of the client, and the Victim's replies. 5 + 5 + 3 sessions accumulate in the 60 s memory."""
    packets = (_ssh_burst(100.05, 5) + _ssh_burst(110.05, 5) + _ssh_burst(120.05, 3)
               + [tcp_packet(130.5, src=INNOCENT_IP, dst=VICTIM_IP, dport=443, sport=50000, flags="S")])
    labelled = []
    for record in records_for(packets):
        label = "SSH_BRUTEFORCE" if record["src_ip"] == ATTACKER_IP and record["ts"] < "1970-01-01T00:02:10" else None
        labelled.append({**record, "label": label})
    return labelled


def _routes(records):
    rules = load_rules()
    engine = RuleEngine(rules, window_seconds=2.0)
    router = Router(load_zones(), rules)
    return [router.route(r, engine.evaluate(r)).route for r in records]


def llm_rows(records, answer=lambda record: "BENIGN", **extra):
    rows = []
    for record in records:
        rows.append({"ts": record["ts"], "window_end": record["window_end"], "src_ip": record["src_ip"],
                     "label_pred": answer(record), "confidence": 0.9, "reason": "r", "parse_ok": True,
                     "transient_error": False, "error": None, "skipped_filtered": False, "latency_ms": 100.0,
                     "prompt_hash": FROZEN_PROMPT_HASH, "model": "gemma3:4b", "backend": "ollama",
                     "options": OPTIONS, "usage": {"prompt_eval_count": 10, "eval_count": 5}, **extra})
    return rows


def _synth(records, rows):
    rules = load_rules()
    return synthesize(records, rows, Router(load_zones(), rules), RuleEngine(rules, window_seconds=2.0))


def test_the_fixture_covers_every_route(records):
    routes = _routes(records)
    assert {CLEAR_BENIGN, ESCALATE, CONFIRM, CLEAR_ATTACK} <= set(routes)


def test_clear_routes_take_the_rules_and_zones_take_the_llm(records):
    rows = _synth(records, llm_rows(records, answer=lambda r: "SSH_BRUTEFORCE"))
    for record, row in zip(records, rows):
        assert record_key(row) == record_key(record)
        if row["route"] in (ESCALATE, CONFIRM):
            assert row["decided_by"] == "llm" and row["llm"]["label_pred"] == "SSH_BRUTEFORCE"
            consistent = "ssh_bruteforce" in row["route_zones"]
            assert row["rejected_inconsistent"] is not consistent
            assert row["label_pred"] == ("SSH_BRUTEFORCE" if consistent else "BENIGN")
            assert [a["evidence"]["detector"] for a in h1_alerts(row)] == ["llm"]
        else:
            assert row["decided_by"] == "rules" and row["llm"] is None
            assert row["label_pred"] == (row["rule_attack_types"][0] if row["rule_attack_types"] else "BENIGN")
            assert row["route_zones"] == [] and row["rejected_inconsistent"] is False
        assert all(a["evidence"]["route"] == row["route"] for a in row["alerts"])


def test_h1b_rejects_an_answer_outside_the_zones_and_keeps_it_for_h1(records):
    rows = _synth(records, llm_rows(records, answer=lambda r: "PORT_SCAN"))
    routed = [row for row in rows if row["route"] in (ESCALATE, CONFIRM)]
    assert routed
    for row in routed:
        assert row["rejected_inconsistent"] is True and row["label_pred"] == "BENIGN" and row["alerts"] == []
        assert [a["attack_type"] for a in h1_alerts(row)] == ["PORT_SCAN"]
        assert row["rejected_alerts"][0]["evidence"]["route_zones"] == row["route_zones"]
    assert all(row["rejected_alerts"] == [] for row in rows if row not in routed)


def test_an_llm_benign_rejects_a_confirm(records):
    rows = _synth(records, llm_rows(records))
    confirm = [row for row in rows if row["route"] == CONFIRM]
    assert confirm and all(row["label_pred"] == "BENIGN" and row["alerts"] == [] for row in confirm)
    assert all(row["rule_attack_types"] == ["SSH_BRUTEFORCE"] for row in confirm)


def test_a_routed_record_needs_a_decided_llm_row(records):
    routed = {record_key(r) for r, route in zip(records, _routes(records)) if route in (ESCALATE, CONFIRM)}
    rows = [row for row in llm_rows(records) if record_key(row) not in routed]
    with pytest.raises(SynthesisError, match="has no LLM row"):
        _synth(records, rows)
    rows = llm_rows(records)
    for row in rows:
        if record_key(row) in routed:
            row.update(transient_error=True, label_pred=None)
    with pytest.raises(SynthesisError, match="not a decision"):
        _synth(records, rows)


def test_rows_outside_the_zones_are_never_read(records):
    routed = {record_key(r) for r, route in zip(records, _routes(records)) if route in (ESCALATE, CONFIRM)}
    rows = [row for row in llm_rows(records, answer=lambda r: "UDP_FLOOD") if record_key(row) in routed]
    synthesized = _synth(records, rows)
    assert all(row["label_pred"] != "UDP_FLOOD" for row in synthesized if row["route"] not in (ESCALATE, CONFIRM))


def test_synthesis_is_deterministic(records):
    rows = llm_rows(records, answer=lambda r: "SSH_BRUTEFORCE")
    assert _synth(records, rows) == _synth(records, rows)


def test_merge_replacements(records):
    main = llm_rows(records)
    replacement = {**main[0], "label_pred": "ICMP_FLOOD"}
    merged = merge_replacements(main, [replacement])
    assert len(merged) == len(main)
    assert next(r for r in merged if record_key(r) == record_key(main[0]))["label_pred"] == "ICMP_FLOOD"
    with pytest.raises(SynthesisError, match="not a key of the main run"):
        merge_replacements(main[1:], [replacement])


def test_rules_low_thresholds_are_the_escalate_bounds():
    assert rules_low_thresholds(load_zones()) == {"http_flood": {"min_http_rate": 45},
                                                  "ssh_bruteforce": {"min_attempts": 3}}


def test_escalate_band_names_the_zones_that_hold_the_value():
    """T6b: SSH only / web only / both, from the frozen zones' ESCALATE bands."""
    zones = load_zones()

    def record(ssh, http):  # http_requests in a 2 s window
        return {"features": {"window_seconds": 2.0, "recent_completed_conns_per_port": {"22": ssh},
                             "http_requests": http}}

    assert _escalate_band(zones, record(3, 0)) == "SSH only"
    assert _escalate_band(zones, record(8, 2 * 44)) == "SSH only"
    assert _escalate_band(zones, record(2, 2 * 45)) == "web only"
    assert _escalate_band(zones, record(5, 2 * 77)) == "both"
    with pytest.raises(ValueError, match="no ESCALATE band"):
        _escalate_band(zones, record(9, 0))  # not an ESCALATE window


def test_crlf_sha256(tmp_path):
    path = tmp_path / "x.jsonl"
    path.write_bytes(b"a\nb\n")
    other = tmp_path / "y.jsonl"
    other.write_bytes(b"a\r\nb\r\n")
    assert crlf_sha256(path) == file_sha256(other) == crlf_sha256(other)


# --- the CLI and the scoring, end to end on a small capture -------------------------------------

def _write_jsonl(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(json.dumps(line) + "\n")


@pytest.fixture
def capture_files(tmp_path, records):
    labelled = tmp_path / "eval-09.labelled.jsonl"
    _write_jsonl(labelled, records)
    _write_jsonl(tmp_path / "eval-09.manifest.jsonl",
                 [{"attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER_IP, "t_start": "1970-01-01T00:01:40Z",
                   "t_end": "1970-01-01T00:02:10Z"}])
    llm = tmp_path / "eval-09.ollama.gemma3-4b.predictions.jsonl"
    header = {"header": True, "created": "2026-10-20T00:00:00Z", "input": str(labelled),
              "input_sha256": file_sha256(labelled), "prompt_hash": FROZEN_PROMPT_HASH, "backend": "ollama",
              "model": "gemma3:4b", "thinking": None, "options": OPTIONS}
    _write_jsonl(llm, [header, {"run": True}, *llm_rows(records, answer=lambda r: (
        "SSH_BRUTEFORCE" if r["src_ip"] == ATTACKER_IP else "BENIGN"))])
    return labelled, llm, tmp_path / "eval-09.hybrid.predictions.jsonl"


def test_synthesize_cli_writes_the_header(capture_files):
    labelled, llm, out = capture_files
    assert hybrid_main(["synthesize", "--input", str(labelled), "--llm", str(llm), "-o", str(out),
                        "--allow-uncommitted"]) == 0
    header, rows = read_predictions(out)
    assert header["zones_sha256"] == FROZEN_ZONES_SHA256
    assert header["zones"] == "config/hybrid-zones.json"
    assert header["input_sha256"] == file_sha256(labelled)
    assert header["llm_predictions_sha256"] == file_sha256(llm)
    assert header["prompt_hash"] == FROZEN_PROMPT_HASH and header["mode"] == "synthesis"
    assert len(rows) == len(read_predictions(labelled)[1])


def test_synthesize_cli_refuses_an_incomplete_llm_run(capture_files, capsys):
    labelled, llm, out = capture_files
    lines = llm.read_text(encoding="utf-8").splitlines()
    llm.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    assert hybrid_main(["synthesize", "--input", str(labelled), "--llm", str(llm), "-o", str(out),
                        "--allow-uncommitted"]) == 2
    assert "not a complete run (E2)" in capsys.readouterr().err
    assert not out.exists()


def test_score_hybrid_and_tamper_checks(capture_files):
    labelled, llm, out = capture_files
    assert hybrid_main(["synthesize", "--input", str(labelled), "--llm", str(llm), "-o", str(out),
                        "--allow-uncommitted"]) == 0
    capture = load_capture(labelled)
    run = HybridRun("hybrid", str(out).replace("eval-09", "{capture}"))
    result = score_hybrid(run, [capture], require_committed=False)
    scores = result.detector.filtered["eval-09"]
    assert scores.y_pred.count("SSH_BRUTEFORCE") >= 2
    assert result.detector.cost["eval-09"].calls == sum(1 for row in result.rows["eval-09"] if row["llm"])
    ablation = score_hybrid(run, [capture], require_committed=False, variant="H1")
    assert ablation.detector.name == "hybrid H1 (ablation)" and result.detector.name == "hybrid"
    # H1 adds back exactly the answers H1b rejected.
    rejected = sum(1 for row in result.rows["eval-09"] if row["rejected_inconsistent"])
    h1_attacks = sum(p != "BENIGN" for p in ablation.detector.unfiltered["eval-09"].y_pred)
    h1b_attacks = sum(p != "BENIGN" for p in result.detector.unfiltered["eval-09"].y_pred)
    assert h1_attacks - h1b_attacks == rejected

    lines = out.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["label_pred"] = "UDP_FLOOD"
    out.write_text("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n", encoding="utf-8")
    with pytest.raises(CompareError, match="fresh synthesis differs"):
        score_hybrid(run, [capture], require_committed=False)

    header = json.loads(lines[0])
    header["zones_sha256"] = "0" * 64
    out.write_text("\n".join([json.dumps(header), *lines[1:]]) + "\n", encoding="utf-8")
    with pytest.raises(CompareError, match="is not the frozen 81cb65316363"):
        score_hybrid(run, [capture], require_committed=False)


def test_the_victim_is_never_routed(records):
    rows = _synth(records, llm_rows(records, answer=lambda r: "SSH_BRUTEFORCE"))
    assert all(row["route"] in (CLEAR_ATTACK, CLEAR_BENIGN) for row in rows if row["src_ip"] == VICTIM_IP)


# --- amendment of 2026-11-02: an undecided CONFIRM keeps the rule's decision ---------------------

def test_a_confirm_whose_answer_failed_to_parse_keeps_the_rule(records):
    # A real Ollama parse failure: counts present, so not an old transient row (offline.is_transient).
    usage = {"prompt_eval_count": 10, "eval_count": 5, "done_reason": "stop"}
    rows = _synth(records, llm_rows(records, answer=lambda r: "BENIGN", parse_ok=False, error="parse: not json",
                                    usage=usage))
    confirm = [row for row in rows if row["route"] == CONFIRM]
    assert confirm
    for row in confirm:
        assert row["confirm_fallback_rule"] is True and row["decided_by"] == "llm"
        assert row["label_pred"] == "SSH_BRUTEFORCE"
        assert [(a["rule"], a["evidence"]["confirm_fallback_rule"]) for a in row["alerts"]] == [
            ("ssh_bruteforce", True)]
        assert row["rejected_alerts"] == []
    # ESCALATE stays fail-open BENIGN, and no other row gets the mark.
    for row in rows:
        if row["route"] != CONFIRM:
            assert "confirm_fallback_rule" not in row
            if row["route"] == ESCALATE:
                assert row["label_pred"] == "BENIGN" and row["alerts"] == []


def test_decided_rows_have_no_fallback_key(records):
    """The committed hybrid files have no such key; a fresh synthesis must still give the same rows."""
    for answer in ("BENIGN", "SSH_BRUTEFORCE"):
        rows = _synth(records, llm_rows(records, answer=lambda r, a=answer: a))
        assert all("confirm_fallback_rule" not in row for row in rows)
