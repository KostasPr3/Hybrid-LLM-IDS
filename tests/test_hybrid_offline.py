"""Phase 4A A1: the offline hybrid run (spec H7), its E2 check and the determinism check.

Records come from the real extractor; the backend is a fake standing in for
Ollama, so the run goes through the real prompt (frozen hash) and the real
predictions file.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from helpers import (
    ATTACKER_IP,
    INNOCENT_IP,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
)
from llm_fakes import (
    FakeBackend,
    answer,
    calibration_root,  # noqa: F401 - autouse: the stand-in root until the re-extract exists
    calibration_root_path,  # noqa: F401 - fixture
    no_network,  # noqa: F401 - autouse: these tests never open a connection
)

from ptyxiaki.detect.hybrid.__main__ import main as hybrid_main
from ptyxiaki.detect.hybrid.offline import (
    agreement,
    check_hybrid_run,
    open_run,
    run_hybrid,
)
from ptyxiaki.detect.hybrid.router import (
    CLEAR_ATTACK,
    CLEAR_BENIGN,
    CONFIRM,
    ESCALATE,
    Router,
)
from ptyxiaki.detect.hybrid.zones import FROZEN_ZONES_SHA256, load_zones
from ptyxiaki.detect.llm import __main__ as llm_main
from ptyxiaki.detect.llm.backends import BackendResult
from ptyxiaki.detect.llm.detector import LlmDetector
from ptyxiaki.detect.llm.offline import ResumeMismatch, file_sha256, read_predictions
from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH, PromptBuilder
from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.engine import RuleEngine

REPO = Path(__file__).resolve().parent.parent


def _ssh_burst(start: float, attempts: int) -> list:
    return ssh_bruteforce_packets(start, attempts, 1.5 / attempts)


@pytest.fixture(scope="module")
def records():
    """Attacker windows at 5 (ESCALATE), 10 (CONFIRM), 13 (CLEAR_ATTACK) SSH connections, a quiet client window."""
    packets = (_ssh_burst(100.05, 5) + _ssh_burst(110.05, 5) + _ssh_burst(120.05, 3)
               + [tcp_packet(130.5, src=INNOCENT_IP, dport=443, sport=50000, flags="S")])
    return [{**r, "label": "SSH_BRUTEFORCE" if r["src_ip"] == ATTACKER_IP else None} for r in records_for(packets)]


@pytest.fixture
def labelled(tmp_path, records):
    path = tmp_path / "eval-09.labelled.jsonl"
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(json.dumps(r) + "\n" for r in records)
    return path


class FakeOllama(FakeBackend):
    """Stands in for OllamaBackend in `build_backend`; `respond` is set per test."""

    respond_with = staticmethod(lambda user: answer("SSH_BRUTEFORCE"))
    instances: list = []

    def __init__(self, model, **kwargs):
        super().__init__(FakeOllama.respond_with, model=model)
        FakeOllama.instances.append(self)


@pytest.fixture
def fake_ollama(monkeypatch):
    monkeypatch.setattr(llm_main, "OllamaBackend", FakeOllama)
    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(lambda user: answer("SSH_BRUTEFORCE")))
    FakeOllama.instances = []


def _llm_routes(records):
    rules = load_rules()
    engine, router = RuleEngine(rules, window_seconds=2.0), Router(load_zones(), rules)
    return [router.route(r, engine.evaluate(r)).route for r in records]


def _run(labelled, out, *extra):
    return hybrid_main(["run", str(labelled), "--backend", "ollama", "--model", "gemma3:4b", "-o", str(out), *extra])


def _check(path, labelled, records):
    rules = load_rules()
    return check_hybrid_run(path, labelled, records, Router(load_zones(), rules), RuleEngine(rules, window_seconds=2.0),
                            require_committed=False)


def test_the_fixture_has_every_route(records):
    assert set(_llm_routes(records)) == {CLEAR_ATTACK, CLEAR_BENIGN, CONFIRM, ESCALATE}


def test_run_writes_one_row_per_record_and_resumes(labelled, records, tmp_path, fake_ollama, capsys):
    out = tmp_path / "eval-09.hybrid.predictions.jsonl"
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    assert to_llm >= 2
    assert _run(labelled, out, "--limit", "1") == 0  # stops at the second LLM call
    first = len(read_predictions(out)[2])
    assert first < len(records)
    assert _run(labelled, out) == 0
    assert sum(len(b.calls) for b in FakeOllama.instances) == to_llm  # nothing asked twice
    header, runs, rows = read_predictions(out)
    assert header["detector"] == "hybrid" and header["mode"] == "run" and len(runs) == 2
    assert header["zones_sha256"] == FROZEN_ZONES_SHA256 and header["prompt_hash"] == FROZEN_PROMPT_HASH
    assert header["input_sha256"] == file_sha256(labelled) and header["zones"] == "config/hybrid-zones.json"
    assert len(rows) == len(records)
    for row, route in zip(rows, _llm_routes(records)):
        assert row["route"] == route and row["prompt_hash"] == FROZEN_PROMPT_HASH
        if route in (CONFIRM, ESCALATE):
            assert row["decided_by"] == "llm" and row["llm"]["label_pred"] == "SSH_BRUTEFORCE"
            assert row["parse_ok"] is True and row["label_pred"] == "SSH_BRUTEFORCE"
        else:
            assert row["decided_by"] == "rules" and row["llm"] is None and row["parse_ok"] is None
    capsys.readouterr()
    assert hybrid_main(["check", str(out), "--input", str(labelled), "--allow-uncommitted"]) == 0
    printed = capsys.readouterr().out
    assert "E2: pass" in printed and f"llm_rows: {to_llm}" in printed


def test_transient_rows_are_retried_and_fail_e2_until_then(labelled, records, tmp_path, fake_ollama, monkeypatch):
    out = tmp_path / "eval-09.hybrid.predictions.jsonl"
    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(
        lambda user: BackendResult(None, 5.0, error="transport: timed out", transient=True)))
    assert _run(labelled, out) == 0
    check = _check(out, labelled, records)
    assert any("transient_error" in p for p in check.problems)
    transient = [r for r in read_predictions(out)[2] if r["transient_error"]]
    assert transient and all(r["label_pred"] is None and r["alerts"] == [] for r in transient)
    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(lambda user: answer("BENIGN")))
    assert _run(labelled, out) == 0
    assert len(FakeOllama.instances[-1].calls) == len(transient)  # only those are asked again
    assert _check(out, labelled, records).ok


def test_an_evaluation_input_needs_the_frozen_zones(labelled, tmp_path, fake_ollama, capsys):
    zones = tmp_path / "zones.json"
    zones.write_text((REPO / "config" / "hybrid-zones.json").read_text(encoding="utf-8")
                     .replace('"escalate_min": 3', '"escalate_min": 4'), encoding="utf-8")
    assert _run(labelled, tmp_path / "x.jsonl", "--zones", str(zones)) == 2
    assert "frozen zone file 81cb65316363" in capsys.readouterr().err
    assert all(not backend.calls for backend in FakeOllama.instances)  # refused before any call
    assert not (tmp_path / "x.jsonl").exists()


def test_a_resume_refuses_other_zones(tmp_path):
    header = {"input": "x", "input_sha256": "a", "prompt_hash": "h", "backend": "b", "model": "m", "thinking": None,
              "detector": "hybrid", "mode": "run", "zones_sha256": FROZEN_ZONES_SHA256, "options": {}}
    open_run(tmp_path / "p.jsonl", header).close()
    with pytest.raises(ResumeMismatch, match="zones_sha256"):
        open_run(tmp_path / "p.jsonl", {**header, "zones_sha256": "0" * 64})


def test_check_catches_a_changed_row(labelled, records, tmp_path, fake_ollama):
    out = tmp_path / "eval-09.hybrid.predictions.jsonl"
    assert _run(labelled, out) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    index = next(i for i, line in enumerate(lines) if json.loads(line).get("route") == CLEAR_ATTACK)
    row = json.loads(lines[index])
    out.write_text("\n".join([*lines[:index], json.dumps({**row, "label_pred": "UDP_FLOOD"}), *lines[index + 1:]])
                   + "\n", encoding="utf-8")
    assert _check(out, labelled, records).problems == ["1 CLEAR rows differ from what the rules give now"]
    out.write_text("\n".join([*lines[:index], json.dumps({**row, "route": CLEAR_BENIGN}), *lines[index + 1:]])
                   + "\n", encoding="utf-8")
    assert _check(out, labelled, records).problems == ["1 rows have another route than the router gives now"]


def test_check_reports_truncated_gemini_answers_without_failing(labelled, records, tmp_path):
    """A5 (amended 2026-10-28): cut answers are fail-open rows, counted with their source, not a failure."""
    class FakeGemini(FakeBackend):
        name = "gemini"

    calls = iter(range(100))
    backend = FakeGemini(lambda user: BackendResult(None, 5.0, error="truncated") if next(calls) == 0
                         else answer("SSH_BRUTEFORCE"))
    builder = PromptBuilder()
    header = {"detector": "hybrid", "mode": "run", "input": str(labelled), "input_sha256": file_sha256(labelled),
              "zones_sha256": FROZEN_ZONES_SHA256, "prompt_hash": builder.prompt_hash, "backend": "gemini",
              "model": backend.model, "thinking": "lowest", "options": backend.options()}
    out = open_run(tmp_path / "eval-09.hybrid.gemini.jsonl", header)
    rules = load_rules()
    run_hybrid(records, Router(load_zones(), rules), RuleEngine(rules, window_seconds=2.0),
               LlmDetector(backend, builder), out)
    out.close()
    check = _check(out.path, labelled, records)
    assert check.ok
    assert check.counts["truncated"] == 1
    assert sum(check.counts["truncated_by_source"].values()) == 1
    cut = [r for r in read_predictions(out.path)[2] if r["error"] == "truncated"]
    assert len(cut) == 1 and cut[0]["label_pred"] == "BENIGN" and cut[0]["parse_ok"] is False  # fail-open


# --- H7: determinism ------------------------------------------------------------------------------

def _llm_only(labelled, path, *extra):
    return llm_main.main(["offline", str(labelled), "--backend", "ollama", "--model", "gemma3:4b", "-o", str(path),
                          *extra])


def test_agreement_is_full_when_the_model_answers_the_same(labelled, records, tmp_path, fake_ollama):
    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0 and _llm_only(labelled, llm) == 0
    rules = load_rules()
    result = agreement(records, read_predictions(run)[2], read_predictions(llm)[2], Router(load_zones(), rules),
                       RuleEngine(rules, window_seconds=2.0))
    assert result.differ == [] and result.total(result.windows) == len(records)
    assert result.total(result.same_label) == result.total(result.same_binary) == len(records)


def test_determinism_script_reports_the_windows_that_differ(labelled, records, tmp_path, fake_ollama, monkeypatch,
                                                             capsys):
    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(lambda user: answer("BENIGN")))
    assert _llm_only(labelled, llm) == 0  # the same model, another answer: every LLM window differs
    spec = importlib.util.spec_from_file_location("determinism", REPO / "scripts" / "hybrid" / "determinism.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    report = tmp_path / "determinism.md"
    assert script.main(["--input", str(labelled), "--run", str(run), "--llm", str(llm), "-o", str(report),
                        "--allow-uncommitted"]) == 0
    text = report.read_text(encoding="utf-8")
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    clear = len(records) - to_llm
    assert f"| hybrid gemma3:4b | CONFIRM + ESCALATE | {to_llm} | 0/{to_llm} (0.0%) | 0/{to_llm} (0.0%) |" in text
    assert f"| hybrid gemma3:4b | all windows | {len(records)} | {clear}/{len(records)}" in text
    assert f"Windows with another label ({to_llm};" in text
    # Another model is refused: the check compares one model with itself.
    other = tmp_path / "eval-09.other.predictions.jsonl"
    assert llm_main.main(["offline", str(labelled), "--backend", "ollama", "--model", "gemma3:1b", "-o",
                          str(other)]) == 0
    assert script.main(["--input", str(labelled), "--run", str(run), "--llm", str(other),
                        "--allow-uncommitted"]) == 2
    assert "differ in model" in capsys.readouterr().err


# --- H13 amendment (2026-10-28): the LLM-only run reuses the hybrid run -------------------------

def _script(name):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / "hybrid" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_llm_only_reuses_the_hybrid_answers_and_calls_only_the_rest(labelled, records, tmp_path, fake_ollama):
    from ptyxiaki.eval.completeness import check_run

    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    assert _llm_only(labelled, llm, "--reuse-hybrid", str(run)) == 0
    assert len(FakeOllama.instances[-1].calls) == len(records) - to_llm  # only the CLEAR windows are asked
    header, _, rows = read_predictions(llm)
    assert header["reused_from"] == {"path": run.as_posix(), "sha256": file_sha256(run)}
    reused = [row for row in rows if row.get("reused_from") == "hybrid"]
    hybrid = {(r["ts"], r["window_end"], r["src_ip"]): r for r in read_predictions(run)[2] if r["decided_by"] == "llm"}
    assert len(reused) == to_llm
    for row in reused:
        mine = hybrid[(row["ts"], row["window_end"], row["src_ip"])]["llm"]
        assert {k: v for k, v in row.items() if k != "reused_from"} == mine  # the very same LLM-only row
    assert check_run(llm, labelled, records, require_committed=False).ok  # E2 holds for the mixed file
    # A resume neither copies nor asks again.
    assert _llm_only(labelled, llm, "--reuse-hybrid", str(run)) == 0
    assert FakeOllama.instances[-1].calls == []
    assert len(read_predictions(llm)[2]) == len(records)


@pytest.mark.parametrize("change", ["model", "input"])
def test_reuse_refuses_another_configuration(labelled, records, tmp_path, fake_ollama, capsys, change):
    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    if change == "model":
        argv = ["offline", str(labelled), "--backend", "ollama", "--model", "gemma3:1b", "-o", str(llm)]
    else:
        other = tmp_path / "other" / "eval-09.labelled.jsonl"
        other.parent.mkdir()
        other.write_text(labelled.read_text(encoding="utf-8") + json.dumps({**records[0], "src_ip": "192.168.56.99"})
                         + "\n", encoding="utf-8")
        argv = ["offline", str(other), "--backend", "ollama", "--model", "gemma3:4b", "-o", str(llm)]
    assert llm_main.main([*argv, "--reuse-hybrid", str(run)]) == 2
    err = capsys.readouterr().err
    assert "cannot reuse" in err and ("model" if change == "model" else "input_sha256") in err
    assert not llm.exists()
    assert all(not b.calls for b in FakeOllama.instances[1:])  # refused before any call


class FakeGemini(FakeBackend):
    name = "gemini"
    USAGE = {"promptTokenCount": 1000, "cachedContentTokenCount": 0, "candidatesTokenCount": 100,
             "thoughtsTokenCount": 100}

    def __init__(self):
        super().__init__(lambda user: BackendResult(answer("SSH_BRUTEFORCE"), 1.0, raw_sha256="0" * 64,
                                                    usage=dict(FakeGemini.USAGE)))


def _gemini_run(labelled, records, path):
    backend, builder = FakeGemini(), PromptBuilder()
    header = {"detector": "hybrid", "mode": "run", "input": str(labelled), "input_sha256": file_sha256(labelled),
              "zones_sha256": FROZEN_ZONES_SHA256, "prompt_hash": builder.prompt_hash, "backend": "gemini",
              "model": backend.model, "thinking": "lowest", "options": backend.options()}
    out = open_run(path, header)
    rules = load_rules()
    run_hybrid(records, Router(load_zones(), rules), RuleEngine(rules, window_seconds=2.0),
               LlmDetector(backend, builder), out)
    out.close()


def test_estimate_counts_only_the_records_left(labelled, records, tmp_path):
    from datetime import date

    from ptyxiaki.detect.hybrid.reuse import estimate, read_hybrid_run

    run = tmp_path / "eval-09.hybrid.gemini.jsonl"
    _gemini_run(labelled, records, run)
    header, rows = read_hybrid_run(run)
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    victim = sum(1 for r in records if r["src_ip"] == "192.168.56.20")
    done = [(r["ts"], r["window_end"], r["src_ip"]) for r in records if r["src_ip"] == INNOCENT_IP]
    result = estimate(records, header, rows, {"192.168.56.20"}, sample_n=50, done=done, day=date(2026, 10, 28))
    assert (result.skipped, result.calls_measured) == (victim, to_llm)
    assert result.reused == to_llm + len(done)
    assert result.remaining == len(records) - victim - to_llm - len(done)
    per_call = (1000 * 0.75 + 200 * 3.75) / 1e6  # the intro prices of 2026
    assert result.usd_per_call == pytest.approx(per_call)
    assert result.llm_only_usd == pytest.approx(result.remaining * per_call)
    assert result.total_usd == pytest.approx((result.remaining + 50) * per_call)


def test_estimate_cli_exits_4_over_the_balance(labelled, records, tmp_path, capsys):
    run = tmp_path / "eval-09.hybrid.gemini.jsonl"
    _gemini_run(labelled, records, run)
    assert hybrid_main(["estimate", str(run), "--input", str(labelled), "--balance", "100"]) == 0
    assert "within" in capsys.readouterr().out
    assert hybrid_main(["estimate", str(run), "--input", str(labelled), "--balance", "0.0001"]) == 4
    printed = capsys.readouterr().out
    assert "OVER" in printed and "remaining LLM-only calls:" in printed


def test_sample_keys_are_seeded_and_in_record_order(records, tmp_path, labelled, fake_ollama):
    from ptyxiaki.detect.hybrid.reuse import read_hybrid_run, sample_keys

    run = tmp_path / "eval-09.hybrid.predictions.jsonl"
    assert _run(labelled, run) == 0
    _, rows = read_hybrid_run(run)
    order = [(r["ts"], r["window_end"], r["src_ip"]) for r in records]
    one = sample_keys(records, rows, n=1, seed=20261030)
    assert one == sample_keys(records, rows, n=1, seed=20261030) and len(one) == 1
    every = sample_keys(records, rows, n=50)
    assert len(every) == sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    assert every == sorted(every, key=order.index)


def test_determinism_sample_script(labelled, records, tmp_path, fake_ollama, monkeypatch, capsys):
    run = tmp_path / "eval-09.hybrid.predictions.jsonl"
    assert _run(labelled, run) == 0
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    script = _script("determinism_sample")
    report = tmp_path / "sample.md"
    base = [str(labelled), "--run", str(run), "--backend", "ollama", "--model", "gemma3:4b"]
    assert script.main([*base, "--report", str(report)]) == 0
    sample = run.with_name("eval-09.hybrid.determinism-sample.predictions.jsonl")
    header, _, rows = read_predictions(sample)
    assert header["sample_seed"] == 20261030 and header["sample_n"] == 50
    assert header["sample_of_sha256"] == file_sha256(run) and len(rows) == to_llm
    assert all("reused_from" not in row for row in rows)  # independent calls
    assert f"| {to_llm} | {to_llm}/{to_llm} (100.0%) |" in report.read_text(encoding="utf-8")

    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(lambda user: answer("BENIGN")))
    other = tmp_path / "other-sample.jsonl"
    assert script.main([*base, "-o", str(other), "--report", str(report)]) == 0
    text = report.read_text(encoding="utf-8")
    assert f"| {to_llm} | 0/{to_llm} (0.0%) | 0/{to_llm} (0.0%) |" in text
    assert f"Windows with another label ({to_llm})" in text

    capsys.readouterr()
    assert script.main([str(labelled), "--run", str(run), "--backend", "ollama", "--model", "gemma3:1b",
                        "-o", str(tmp_path / "x.jsonl")]) == 2
    assert "model" in capsys.readouterr().err


# --- scoring a real run (eval-03) with the same code as a synthesis ------------------------------

def test_a_run_file_scores_like_the_synthesis_from_the_same_answers(records, tmp_path, fake_ollama, monkeypatch):
    """Added 30/10/2026 after the tag prereg-eval-03, before the capture: the scorer of the real hybrid run gives
    the same T1-T7 as the synthesis from an LLM-only run with the same answers, for H1b and for H1."""
    from ptyxiaki.eval.compare import (
        POOLED,
        CompareError,
        Report,
        _t1,
        _t2,
        _t3,
        _t4,
        load_capture,
    )
    from ptyxiaki.eval.hybrid_compare import H1, H1B, HybridRun, score_hybrid
    from ptyxiaki.eval.label import label_records, load_manifest, load_parts
    from ptyxiaki.eval.parts import t7_lines
    from ptyxiaki.eval.timeutil import to_iso

    # HTTP_FLOOD on SSH-zone windows: H1b turns it into BENIGN, H1 keeps it, so the two rows differ.
    monkeypatch.setattr(FakeOllama, "respond_with", staticmethod(lambda user: answer("HTTP_FLOOD")))
    manifest = tmp_path / "eval-09.manifest.jsonl"
    lines = [{"part": name, "t_start": to_iso(a), "t_end": to_iso(b)}
             for name, a, b in (("S", 98.0, 106.0), ("M", 106.0, 128.0), ("K", 128.0, 140.0))]
    lines += [{"attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER_IP, "t_start": to_iso(a), "t_end": to_iso(b)}
              for a, b in ((100.0, 104.0), (108.0, 124.0))]
    manifest.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    labelled = tmp_path / "eval-09.labelled.jsonl"
    with open(labelled, "w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(json.dumps(r) + "\n" for r in label_records(
            records, load_manifest(str(manifest)), load_parts(str(manifest))))

    run, llm = tmp_path / "eval-09.hybrid.run.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    synth = tmp_path / "eval-09.hybrid.synth.jsonl"
    assert _run(labelled, run) == 0 and _llm_only(labelled, llm) == 0
    assert hybrid_main(["synthesize", "--input", str(labelled), "--llm", str(llm), "-o", str(synth),
                        "--allow-uncommitted"]) == 0
    capture = load_capture(labelled)
    from_run = HybridRun("hybrid", str(run).replace("eval-09", "{capture}"), mode="run")
    from_synthesis = HybridRun("hybrid", str(synth).replace("eval-09", "{capture}"))

    def tables(detector):
        report = Report([capture], [detector], "192.168.56.20", INNOCENT_IP, ATTACKER_IP, "x")
        return [_t1(report, unfiltered=False), _t1(report, unfiltered=True), _t2(report, unfiltered=False),
                _t3(report, unfiltered=False), _t4(report), t7_lines([capture], [detector], INNOCENT_IP)]

    scored = {}
    for variant in (H1B, H1):
        a = score_hybrid(from_run, [capture], require_committed=False, variant=variant)
        b = score_hybrid(from_synthesis, [capture], require_committed=False, variant=variant)
        assert a.detector.name == b.detector.name
        for scope in ("eval-09", POOLED):
            assert a.detector.filtered[scope] == b.detector.filtered[scope]
            assert a.detector.unfiltered[scope] == b.detector.unfiltered[scope]
        assert a.detector.episodes == b.detector.episodes
        assert a.detector.cost["eval-09"].calls == b.detector.cost["eval-09"].calls == 2
        fields = ("route", "route_zones", "rejected_inconsistent", "label_pred", "alerts", "rejected_alerts")
        assert [{f: row[f] for f in fields} for row in a.rows["eval-09"]] == \
               [{f: row[f] for f in fields} for row in b.rows["eval-09"]]
        assert [a.answer(row) for row in a.rows["eval-09"] if row["llm"]] ==                [b.answer(row) for row in b.rows["eval-09"] if row["llm"]]
        assert tables(a.detector) == tables(b.detector)
        scored[variant] = a
    assert scored[H1B].detector.filtered["eval-09"].y_pred != scored[H1].detector.filtered["eval-09"].y_pred

    # A run file that fails `detect.hybrid check` is refused.
    lines = run.read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines]
    clear = next(i for i, row in enumerate(rows) if row.get("route") == CLEAR_BENIGN)
    rows[clear]["route"] = ESCALATE
    run.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    with pytest.raises(CompareError, match="another route than the router gives now"):
        score_hybrid(from_run, [capture], require_committed=False)


# --- review 2026-11-02 #3, #4: the reuse is recorded per run, inside the run ---------------------

def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_a_resume_with_reuse_names_the_hybrid_run_in_its_run_line(labelled, records, tmp_path, fake_ollama):
    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    assert _llm_only(labelled, llm, "--limit", "1") == 0           # started without --reuse-hybrid
    assert "reused_from" not in _lines(llm)[0]
    assert _llm_only(labelled, llm, "--reuse-hybrid", str(run)) == 0
    lines = _lines(llm)
    runs = [i for i, line in enumerate(lines) if line.get("run")]
    assert len(runs) == 2
    second = lines[runs[1]]
    assert second["reused_from"]["path"] == run.as_posix()
    assert second["reused_from"]["sha256"] == file_sha256(run)
    reused_at = [i for i, line in enumerate(lines) if line.get("reused_from") == "hybrid"]
    assert reused_at and min(reused_at) > runs[1]                   # the reused rows belong to that run
    assert second["reused_from"]["rows"] == len(reused_at)


def test_a_ctrl_c_during_the_reuse_is_handled_like_one_during_the_run(labelled, records, tmp_path, fake_ollama,
                                                                         monkeypatch):
    from ptyxiaki.detect.hybrid import reuse as reuse_module

    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0

    def interrupted(out, rows, records):
        raise KeyboardInterrupt

    monkeypatch.setattr(reuse_module, "reuse_into", interrupted)
    try:
        code = _llm_only(labelled, llm, "--reuse-hybrid", str(run))
    except KeyboardInterrupt:
        pytest.fail("the Ctrl+C escaped the CLI")
    assert code == 130
    llm.rename(tmp_path / "moved.jsonl")  # the handle is closed (Windows refuses to move an open file)


# --- review 2026-11-02 #7: the estimate averages real calls only ---------------------------------

def test_the_estimate_leaves_transient_rows_out_of_the_mean(labelled, records, tmp_path):
    from datetime import date

    from ptyxiaki.detect.hybrid.reuse import estimate, read_hybrid_run

    run = tmp_path / "eval-09.hybrid.gemini.jsonl"
    _gemini_run(labelled, records, run)
    header, rows = read_hybrid_run(run)
    llm = [i for i, row in enumerate(rows) if row.get("decided_by") == "llm"]
    first = rows[llm[0]]
    rows[llm[0]] = {**first, "transient_error": True, "label_pred": None, "alerts": [],
                    "llm": {**first["llm"], "transient_error": True, "usage": {}}}
    result = estimate(records, header, rows, {"192.168.56.20"}, sample_n=50, day=date(2026, 10, 28))
    assert result.calls_measured == len(llm) - 1
    assert result.usd_per_call == pytest.approx((1000 * 0.75 + 200 * 3.75) / 1e6)


def test_a_run_line_never_claims_more_reused_rows_than_the_file_holds(labelled, records, tmp_path, fake_ollama,
                                                                        monkeypatch):
    """Review of 2026-11-02 #5: a Ctrl+C in the middle of the copy, then a resume."""
    from ptyxiaki.detect.hybrid import reuse as reuse_module

    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    real = reuse_module.reuse_into

    def cut_after_one(out, rows, records):
        rows = list(rows)
        assert len(rows) >= 2  # so one row is a cut in the middle
        out.write(rows[0])
        raise KeyboardInterrupt

    monkeypatch.setattr(reuse_module, "reuse_into", cut_after_one)
    try:
        code = _llm_only(labelled, llm, "--reuse-hybrid", str(run))
    except KeyboardInterrupt:
        pytest.fail("the Ctrl+C escaped the CLI")
    assert code == 130

    def claims_hold(lines):
        current, counted = None, []
        for line in lines:
            if line.get("run"):
                current = line.get("reused_from", {}).get("rows")
                counted.append([current, 0])
            elif line.get("reused_from") == "hybrid":
                counted[-1][1] += 1
        return all(claimed in (None, held) for claimed, held in counted)

    assert claims_hold(_lines(llm))
    monkeypatch.setattr(reuse_module, "reuse_into", real)
    assert _llm_only(labelled, llm, "--reuse-hybrid", str(run)) == 0      # the resume copies the rest
    lines = _lines(llm)
    assert claims_hold(lines)
    to_llm = sum(route in (CONFIRM, ESCALATE) for route in _llm_routes(records))
    assert sum(1 for line in lines if line.get("reused_from") == "hybrid") == to_llm


def _claims_hold(lines):
    """Every run line that names reused rows is followed by exactly that many."""
    counted = []
    for line in lines:
        if line.get("run"):
            counted.append([line.get("reused_from", {}).get("rows"), 0])
        elif line.get("reused_from") == "hybrid":
            counted[-1][1] += 1
    return all(claimed in (None, held) for claimed, held in counted)


def test_a_write_error_in_the_copy_cuts_the_file_back(labelled, records, tmp_path, fake_ollama, monkeypatch, capsys):
    """Review of 2026-11-02 (third round) #2: a full disk while copying, with bytes stuck in the buffer."""
    from ptyxiaki.detect.hybrid import reuse as reuse_module

    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0

    def disk_full(out, rows, records):
        rows = list(rows)
        out.write(rows[0])
        real = out._handle

        class Full:  # like a TextIOWrapper on a full disk: flush fails, close flushes, closes, and fails
            def write(self, text):
                pass

            def flush(self):
                raise OSError(28, "No space left on device")

            def close(self):
                real.close()
                raise OSError(28, "No space left on device")

        out._handle = Full()
        out.write(rows[1])

    monkeypatch.setattr(reuse_module, "reuse_into", disk_full)
    try:
        code = _llm_only(labelled, llm, "--reuse-hybrid", str(run))
    except OSError:
        pytest.fail("the write error escaped the CLI")
    assert code == 2
    assert "No space left on device" in capsys.readouterr().err
    assert _claims_hold(_lines(llm))
    assert not any(line.get("run") for line in _lines(llm))  # cut back to before the run line


def test_a_ctrl_c_right_after_the_run_line_cuts_it(labelled, records, tmp_path, fake_ollama, monkeypatch):
    """Review of 2026-11-02 (third round) #4: the run line and the copy are one step."""
    from ptyxiaki.detect.llm.offline import PredictionsFile

    run, llm = tmp_path / "eval-09.hybrid.predictions.jsonl", tmp_path / "eval-09.llm.predictions.jsonl"
    assert _run(labelled, run) == 0
    real = PredictionsFile.start_run

    def then_ctrl_c(self, **fields):
        real(self, **fields)
        if "reused_from" in fields:
            raise KeyboardInterrupt

    monkeypatch.setattr(PredictionsFile, "start_run", then_ctrl_c)
    try:
        code = _llm_only(labelled, llm, "--reuse-hybrid", str(run))
    except KeyboardInterrupt:
        pytest.fail("the Ctrl+C escaped the CLI")
    assert code == 130
    assert _claims_hold(_lines(llm))
