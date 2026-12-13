"""Phase 4A A1: the live hybrid (spec H6): coalescing per source, observe_record of every record, CLI.

Records come from the real extractor, as in the router tests. The backend is a
fake; nothing here opens a connection.
"""

import json
import threading
import time

import pytest
from helpers import (
    ATTACKER_IP,
    DEFENDER_IP,
    INNOCENT_IP,
    VICTIM_IP,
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

from ptyxiaki.detect.hybrid import zones as zones_module
from ptyxiaki.detect.hybrid.live import ROUTE_COUNTERS, HybridLive
from ptyxiaki.detect.hybrid.router import (
    CLEAR_ATTACK,
    CLEAR_BENIGN,
    CONFIRM,
    ESCALATE,
    Router,
)
from ptyxiaki.detect.hybrid.zones import ZONES_PATH, load_zones
from ptyxiaki.detect.llm.detector import LlmDetector
from ptyxiaki.detect.llm.prompt import PromptBuilder
from ptyxiaki.detect.llm.worker import LlmWorker
from ptyxiaki.detect.rules import load_rules
from ptyxiaki.detect.rules.engine import RuleEngine
from ptyxiaki.detect.rules.filters import DEFAULT_WHITELIST

OTHER_IP = "192.168.56.41"


@pytest.fixture(scope="module")
def builder(calibration_root_path):
    return PromptBuilder(calibration_root=calibration_root_path)


def ssh_record(attempts: int, src: str = ATTACKER_IP) -> dict:
    """A record with `attempts` completed SSH connections (all in one window), moved to `src`."""
    records = [r for r in records_for(ssh_bruteforce_packets(100.05, attempts, 1.5 / attempts))
               if r["src_ip"] == ATTACKER_IP]
    record = max(records, key=zones_module.ZONE_VALUES["ssh_bruteforce"])
    assert zones_module.ZONE_VALUES["ssh_bruteforce"](record) == attempts
    return {**record, "src_ip": src}


def syn_record(src: str = ATTACKER_IP) -> dict:
    packets = [tcp_packet(1000.0 + i * 0.005, src=src, dport=80, sport=20000 + i) for i in range(300)]
    return next(r for r in records_for(packets) if r["src_ip"] == src)


def quiet_record(src: str = OTHER_IP) -> dict:
    record = next(r for r in records_for([tcp_packet(500.0, src=ATTACKER_IP, dport=443)]) if r["src_ip"] == ATTACKER_IP)
    return {**record, "src_ip": src}


class BlockingDetector(LlmDetector):
    """decide() waits until released, so records pile up behind the one being decided."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.release = threading.Event()
        self.started = threading.Event()

    def decide(self, record):
        self.started.set()
        assert self.release.wait(5)
        return super().decide(record)


def hybrid(builder, respond, observe=None, blocking=False, queue_size=64, record_log=None):
    rules = load_rules()
    detector = (BlockingDetector if blocking else LlmDetector)(FakeBackend(respond), builder, DEFAULT_WHITELIST)
    emitted = []
    live = HybridLive(RuleEngine(rules, window_seconds=2.0), Router(load_zones(), rules), detector,
                      emitted.extend, observe, queue_size=queue_size, record_log=record_log, wall=lambda: 1234.5)
    return live, detector, emitted


# --- coalescing in the worker (H6) ---------------------------------------------------------------

def test_the_worker_coalesces_per_source_newest_wins(builder):
    detector = BlockingDetector(FakeBackend(), builder)
    decided, replaced = [], []
    worker = LlmWorker(detector, lambda rec, decision, wait: decided.append(rec["n"]), queue_size=4,
                       coalesce=True, on_coalesce=lambda rec: replaced.append(rec["n"]))
    a, b = syn_record(), syn_record(INNOCENT_IP)
    assert worker.submit({**a, "n": 1})
    assert detector.started.wait(5)  # 1 is being decided: it is never replaced
    for n, record in ((2, a), (3, b), (4, a), (5, a)):
        assert worker.submit({**record, "n": n})
    assert replaced == [2, 4]  # at once, on the submitting thread
    detector.release.set()
    worker.close()
    assert decided == [1, 5, 3]  # 5 took the place of 2 in the queue
    summary = worker.summary()
    assert summary["llm_coalesced"] == 2 and summary["llm_queue_dropped"] == 0 and summary["llm_decisions"] == 3


def test_a_long_attack_in_the_zone_cannot_fill_the_queue(builder):
    detector = BlockingDetector(FakeBackend(), builder)
    worker = LlmWorker(detector, lambda *args: None, queue_size=1, coalesce=True)
    record = syn_record()
    worker.submit(record)
    assert detector.started.wait(5)
    for _ in range(50):
        assert worker.submit(dict(record))
    detector.release.set()
    worker.close()
    summary = worker.summary()
    assert summary["llm_queue_dropped"] == 0 and summary["llm_coalesced"] == 49 and summary["llm_decisions"] == 2


def test_without_coalesce_the_worker_is_unchanged(builder):
    worker = LlmWorker(LlmDetector(FakeBackend(), builder), lambda *args: None)
    worker.submit(syn_record())
    worker.close()
    assert "llm_coalesced" not in worker.summary()


# --- the live hybrid -----------------------------------------------------------------------------

def test_clear_routes_go_out_at_once_and_only_the_zones_reach_the_llm(builder):
    live, detector, emitted = hybrid(builder, lambda user: answer("SSH_BRUTEFORCE"))
    routes = [live.submit(r).route for r in (syn_record(), ssh_record(5), ssh_record(10, INNOCENT_IP),
                                             quiet_record(), syn_record(VICTIM_IP), ssh_record(5, VICTIM_IP))]
    assert routes == [CLEAR_ATTACK, ESCALATE, CONFIRM, CLEAR_BENIGN, CLEAR_ATTACK, CLEAR_BENIGN]
    # The CLEAR_ATTACK alerts are out before the LLM has been asked anything about them.
    assert {(a.src_ip, a.evidence["route"]) for a in emitted} >= {(ATTACKER_IP, CLEAR_ATTACK),
                                                                  (VICTIM_IP, CLEAR_ATTACK)}
    live.close()
    assert len(detector.backend.calls) == 2  # ESCALATE + CONFIRM only; the Victim never (H3)
    by_route = {}
    for alert in emitted:
        by_route.setdefault(alert.evidence["route"], set()).add((alert.src_ip, alert.attack_type))
    assert by_route[ESCALATE] == {(ATTACKER_IP, "SSH_BRUTEFORCE")}
    assert by_route[CONFIRM] == {(INNOCENT_IP, "SSH_BRUTEFORCE")}
    assert all(a.evidence["detector"] == "llm" for a in emitted if a.evidence["route"] in (ESCALATE, CONFIRM))
    summary = live.summary()
    assert list(summary)[:5] == [*ROUTE_COUNTERS, "hybrid_coalesced"]
    assert [summary[c] for c in ROUTE_COUNTERS] == [2, 1, 1, 2]
    assert summary["hybrid_coalesced"] == 0 and summary["llm_decisions"] == 2
    assert summary["llm_queue_wait_p95_ms"] is not None  # of the two windows sent to the LLM only


def test_every_record_is_observed_at_submission_in_order(builder):
    """H6 / 3A review #2: every record, also the coalesced ones, on the capture thread, before any decision."""
    seen = []
    names = {}

    def observe(record, alerted):
        seen.append((names[id(record)], alerted))

    live, detector, _ = hybrid(builder, lambda user: answer("BENIGN"), observe, blocking=True)
    plan = [("quiet", quiet_record()), ("escalate A", ssh_record(5)), ("escalate B old", ssh_record(5, INNOCENT_IP)),
            ("escalate B new", ssh_record(6, INNOCENT_IP)), ("confirm", ssh_record(10, OTHER_IP)),
            ("flood", syn_record(DEFENDER_IP)), ("quiet again", quiet_record())]
    for name, record in plan:
        names[id(record)] = name
    live.submit(plan[0][1])
    live.submit(plan[1][1])
    assert detector.started.wait(5)  # A is with the LLM and stays there
    for _, record in plan[2:]:
        live.submit(record)
    expected = [("quiet", False), ("escalate A", True), ("escalate B old", True), ("escalate B new", True),
                ("confirm", True), ("flood", True), ("quiet again", False)]
    assert seen == expected  # nothing waited for the LLM
    detector.release.set()
    live.close()
    assert seen == expected  # and the decisions (all BENIGN) changed nothing
    assert live.summary()["hybrid_coalesced"] == 1


@pytest.mark.parametrize("reply", [answer("BENIGN"), answer("SSH_BRUTEFORCE"), "not json"])
@pytest.mark.parametrize("attempts, route", [(5, ESCALATE), (10, CONFIRM)])
def test_a_zone_window_is_alerted_whatever_the_llm_says(builder, reply, attempts, route):
    seen = []
    live, _, emitted = hybrid(builder, lambda user: reply, lambda record, alerted: seen.append(alerted))
    assert live.submit(ssh_record(attempts)).route == route
    _wait_for(lambda: live.worker.summary()["llm_decisions"] == 1)  # normal operation, not the shutdown drain
    live.close()
    assert seen == [True]
    # The LLM decides the alert, not the binding. An unparsable answer on a CONFIRM is no decision:
    # the rule's own alert stands (amendment of 2026-11-02); on an ESCALATE it stays fail-open BENIGN.
    assert bool(emitted) == (reply == answer("SSH_BRUTEFORCE") or (reply == "not json" and route == CONFIRM))
    if emitted and reply == "not json":
        assert [(a.rule, a.evidence["confirm_fallback_rule"]) for a in emitted] == [("ssh_bruteforce", True)]


def test_an_escalate_the_llm_calls_benign_teaches_no_binding(builder):
    """The a5587de lesson for the zones: quiet, ESCALATE (LLM: BENIGN), quiet must not bind the MAC."""
    from ptyxiaki.mitigate.ipmac import IpMacBindings

    bindings = IpMacBindings()
    live, _, _ = hybrid(builder, lambda user: answer("BENIGN"), bindings.observe_record)
    mac = {"src_macs": ["08:00:27:00:00:40"]}
    for record in (quiet_record(INNOCENT_IP), ssh_record(5, INNOCENT_IP), quiet_record(INNOCENT_IP)):
        live.submit({**record, **mac})
    live.close()
    assert bindings.lookup(INNOCENT_IP) == (None, False)
    # Two quiet windows in a row do teach it, as for the rules.
    live.submit({**quiet_record(INNOCENT_IP), **mac})
    assert bindings.lookup(INNOCENT_IP) == ("08:00:27:00:00:40", False)


def test_records_abandoned_at_shutdown(builder):
    seen = []
    live, detector, emitted = hybrid(builder, lambda user: answer("SSH_BRUTEFORCE"),
                                     lambda record, alerted: seen.append(alerted), blocking=True)
    live.submit(ssh_record(5))
    assert detector.started.wait(5)
    live.submit(ssh_record(5, INNOCENT_IP))
    live.submit(quiet_record())
    # Close first (as Ctrl+C does), then let the decision in progress finish.
    closer = threading.Thread(target=live.close, kwargs={"drain": False}, daemon=True)
    closer.start()
    for _ in range(500):
        if live.worker._discard.is_set():
            break
        time.sleep(0.01)
    detector.release.set()
    closer.join(5)
    assert not closer.is_alive()
    assert seen == [True, True, False]
    assert live.summary()["llm_abandoned"] == 1
    assert [a.src_ip for a in emitted] == [ATTACKER_IP]  # the abandoned one is never decided


# --- the per-record log (--hybrid-log, 30/10/2026) -----------------------------------------------

def at(record: dict, second: int) -> dict:
    """The record moved to its own window, so the log lines can tell records apart."""
    return {**record, "ts": f"2026-10-30T00:00:{second:02d}Z", "window_end": f"2026-10-30T00:00:{second + 2:02d}Z"}


def test_the_log_has_one_decided_line_per_zone_record_and_none_for_clear(builder):
    lines = []
    live, _, _ = hybrid(builder, lambda user: answer("SSH_BRUTEFORCE", 0.7), record_log=lines.append)
    live.submit(at(syn_record(), 0))         # CLEAR_ATTACK
    live.submit(at(quiet_record(), 2))       # CLEAR_BENIGN
    live.submit(at(ssh_record(5), 4))        # ESCALATE
    live.close()
    assert len(lines) == 1
    line = lines[0]
    assert {k: line[k] for k in ("ts", "window_end", "src_ip", "route", "route_reason", "outcome", "replaced_by",
                                 "label_pred", "confidence", "parse_ok", "transient_error", "logged_at")} == {
        "ts": "2026-10-30T00:00:04Z", "window_end": "2026-10-30T00:00:06Z", "src_ip": ATTACKER_IP,
        "route": ESCALATE, "route_reason": "ssh_bruteforce=5 in [3, 9)", "outcome": "decided", "replaced_by": None,
        "label_pred": "SSH_BRUTEFORCE", "confidence": 0.7, "parse_ok": True, "transient_error": False,
        "logged_at": 1234.5}
    assert line["queue_wait_ms"] >= 0
    json.dumps(line)  # one JSON line


def test_h1b_rejects_an_answer_outside_the_zones_live(builder):
    lines, seen = [], []
    live, _, emitted = hybrid(builder, lambda user: answer("HTTP_FLOOD"), lambda record, alerted: seen.append(alerted),
                              record_log=lines.append)
    live.submit(at(ssh_record(5), 0))        # ESCALATE in the SSH zone only; the LLM says HTTP_FLOOD
    live.close()
    assert emitted == []                     # BENIGN under H1b: no alert, no block
    assert seen == [True]                    # still a suspect window for the IP-to-MAC table
    assert [(x["label_pred"], x["rejected_inconsistent"], x["route_zones"]) for x in lines] == [
        ("HTTP_FLOOD", True, ["ssh_bruteforce"])]
    assert live.summary()["llm_attack_decisions"] == 1  # the LLM's own answer, counted as before


def test_the_log_names_the_newer_record_that_replaced_a_coalesced_one(builder):
    lines = []
    live, detector, _ = hybrid(builder, lambda user: answer("BENIGN"), blocking=True, record_log=lines.append)
    live.submit(at(ssh_record(5), 0))                   # being decided: never replaced
    assert detector.started.wait(5)
    live.submit(at(ssh_record(5, INNOCENT_IP), 2))      # waits
    live.submit(at(ssh_record(6, INNOCENT_IP), 4))      # replaces it
    assert [(x["outcome"], x["ts"], x["replaced_by"]) for x in lines] == [
        ("coalesced", "2026-10-30T00:00:02Z", {"ts": "2026-10-30T00:00:04Z", "window_end": "2026-10-30T00:00:06Z"})]
    assert lines[0]["label_pred"] is None and lines[0]["queue_wait_ms"] is None
    detector.release.set()
    live.close()
    assert [(x["outcome"], x["src_ip"], x["ts"], x["label_pred"]) for x in lines[1:]] == [
        ("decided", ATTACKER_IP, "2026-10-30T00:00:00Z", "BENIGN"),
        ("decided", INNOCENT_IP, "2026-10-30T00:00:04Z", "BENIGN")]


def test_the_log_has_dropped_and_abandoned_records(builder):
    lines = []
    live, detector, _ = hybrid(builder, lambda user: answer("SSH_BRUTEFORCE"), blocking=True, queue_size=1,
                               record_log=lines.append)
    live.submit(at(ssh_record(5), 0))                   # being decided
    assert detector.started.wait(5)
    live.submit(at(ssh_record(5, INNOCENT_IP), 2))      # fills the queue
    live.submit(at(ssh_record(5, OTHER_IP), 4))         # dropped on the full queue
    closer = threading.Thread(target=live.close, kwargs={"drain": False}, daemon=True)
    closer.start()
    for _ in range(500):
        if live.worker._discard.is_set():
            break
        time.sleep(0.01)
    detector.release.set()
    closer.join(5)
    assert not closer.is_alive()
    assert sorted((x["outcome"], x["src_ip"]) for x in lines) == [
        ("abandoned", INNOCENT_IP), ("decided", ATTACKER_IP), ("dropped", OTHER_IP)]


def test_a_skipped_source_must_be_trusted_by_the_router(builder):
    rules = load_rules()
    detector = LlmDetector(FakeBackend(), builder, {"192.168.56.99"})
    with pytest.raises(ValueError, match="192.168.56.99"):
        HybridLive(RuleEngine(rules, window_seconds=2.0), Router(load_zones(), rules), detector, print)


# --- live CLI: --detector hybrid -----------------------------------------------------------------

class FakeOllama(FakeBackend):
    instances: list = []

    def __init__(self, model, url, keep_alive, num_ctx, max_retries):
        assert max_retries == 0  # live never retries
        super().__init__(lambda user: answer("SSH_BRUTEFORCE"), model=model)
        self.url = url
        FakeOllama.instances.append(self)


@pytest.fixture
def fake_ollama(monkeypatch):
    from ptyxiaki.detect.llm.backends import ollama as ollama_module

    monkeypatch.setattr(ollama_module, "OllamaBackend", FakeOllama)
    FakeOllama.instances.clear()


def write_records(path, records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return str(path)


def test_live_cli_with_the_hybrid_detector(tmp_path, fake_ollama, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    records = [syn_record(), ssh_record(5), quiet_record(), syn_record(VICTIM_IP), ssh_record(5, DEFENDER_IP)]
    path = write_records(tmp_path / "records.jsonl", records)
    assert main(["--records", path, "--detector", "hybrid", "--llm-model", "gemma3:4b", "--cooldown", "0"]) == 0
    out, err = capsys.readouterr()
    alerts = [json.loads(line) for line in out.splitlines() if line.strip()]
    assert {(a["src_ip"], a["attack_type"], a["evidence"]["route"]) for a in alerts} == {
        (ATTACKER_IP, "SYN_FLOOD", CLEAR_ATTACK), (ATTACKER_IP, "SSH_BRUTEFORCE", ESCALATE),
        (VICTIM_IP, "SYN_FLOOD", CLEAR_ATTACK)}
    assert len(FakeOllama.instances[-1].calls) == 1  # the ESCALATE only
    for line in ("routed_clear_attack: 2", "routed_confirm: 0", "routed_escalate: 1", "routed_clear_benign: 2",
                 "hybrid_coalesced: 0", "llm_decisions: 1", "llm_queue_wait_p50_ms",
                 "hybrid zones 81cb65316363 (frozen)", "prompt v2"):
        assert line in err


def test_live_cli_hybrid_log(tmp_path, fake_ollama, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    path = write_records(tmp_path / "records.jsonl", [syn_record(), ssh_record(5), quiet_record()])
    log = tmp_path / "hybrid-log.jsonl"
    assert main(["--records", path, "--detector", "hybrid", "--llm-model", "gemma3:4b", "--cooldown", "0",
                 "--hybrid-log", str(log)]) == 0
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [(x["src_ip"], x["route"], x["outcome"], x["label_pred"]) for x in lines] == [
        (ATTACKER_IP, ESCALATE, "decided", "SSH_BRUTEFORCE")]
    capsys.readouterr()


def test_live_cli_hybrid_log_needs_the_hybrid(tmp_path, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    path = write_records(tmp_path / "r.jsonl", [])
    assert main(["--records", path, "--hybrid-log", str(tmp_path / "x.jsonl")]) == 2
    assert "--hybrid-log works only with --detector hybrid" in capsys.readouterr().err


def test_live_cli_hybrid_needs_a_model(tmp_path, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    assert main(["--records", write_records(tmp_path / "r.jsonl", []), "--detector", "hybrid"]) == 2
    assert "--detector hybrid needs --llm-model" in capsys.readouterr().err


def test_live_cli_hybrid_refuses_an_evaluation_input_with_unfrozen_zones(tmp_path, fake_ollama, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    zones = tmp_path / "zones.json"
    zones.write_text(ZONES_PATH.read_text(encoding="utf-8").replace('"escalate_min": 3', '"escalate_min": 4'),
                     encoding="utf-8")
    path = write_records(tmp_path / "eval-03.jsonl", [syn_record()])
    assert main(["--records", path, "--detector", "hybrid", "--llm-model", "m", "--zones", str(zones)]) == 2
    assert "frozen zone file 81cb65316363" in capsys.readouterr().err
    assert FakeOllama.instances == []  # refused before the model loads
    # The same zones on a lab capture are allowed (H2: the freeze binds the evaluation only).
    lab = write_records(tmp_path / "ssh_bruteforce_t4.jsonl", [syn_record()])
    assert main(["--records", lab, "--detector", "hybrid", "--llm-model", "m", "--zones", str(zones)]) == 0


def test_live_cli_hybrid_refuses_zones_that_do_not_match_the_rules(tmp_path, fake_ollama, capsys):
    from ptyxiaki.detect.rules.__main__ import main

    thresholds = tmp_path / "t.json"
    thresholds.write_text(json.dumps({"ssh_bruteforce": {"min_attempts": 10}}), encoding="utf-8")
    path = write_records(tmp_path / "r.jsonl", [syn_record()])
    assert main(["--records", path, "--detector", "hybrid", "--llm-model", "m", "--thresholds", str(thresholds)]) == 2
    assert "not the rule's min_attempts 10" in capsys.readouterr().err


def test_live_cli_hybrid_feeds_the_ipmac_table_in_order(tmp_path, fake_ollama, monkeypatch, capsys):
    from ptyxiaki.detect.rules import __main__ as rules_main
    from ptyxiaki.mitigate.ipmac import IpMacBindings

    seen = []
    real = IpMacBindings.observe_record

    def spy(self, record, alerted):
        seen.append((record["src_ip"], alerted))
        real(self, record, alerted)

    monkeypatch.setattr(IpMacBindings, "observe_record", spy)
    records = [quiet_record(), ssh_record(5), quiet_record(), syn_record()]
    path = write_records(tmp_path / "r.jsonl", records)
    bindings = tmp_path / "mac-bindings.json"
    bindings.write_text(json.dumps({ATTACKER_IP: "08:00:27:00:00:10"}), encoding="utf-8")
    assert rules_main.main(["--records", path, "--detector", "hybrid", "--llm-model", "m", "--mitigate", "dry-run",
                            "--mac-bindings", str(bindings), "--mitigation-log", str(tmp_path / "m.jsonl")]) == 0
    capsys.readouterr()
    assert seen == [(OTHER_IP, False), (ATTACKER_IP, True), (OTHER_IP, False), (ATTACKER_IP, True)]


def test_live_cli_hybrid_mitigation_needs_static_mac_bindings(tmp_path, fake_ollama, capsys):
    """K12: a zone window never teaches a binding, so the hybrid blocks only with static ones."""
    from ptyxiaki.detect.rules.__main__ import main

    path = write_records(tmp_path / "r.jsonl", [syn_record()])
    assert main(["--records", path, "--detector", "hybrid", "--llm-model", "m", "--mitigate", "dry-run"]) == 2
    assert "--detector hybrid with --mitigate needs --mac-bindings" in capsys.readouterr().err
    assert FakeOllama.instances == []
    # The rules and the LLM-only detector are unchanged.
    assert main(["--records", path, "--mitigate", "dry-run"]) == 0


# --- review 2026-11-02: observe_record for dropped and coalesced records -------------------------

def test_observe_runs_for_dropped_and_coalesced_records_before_any_decision(builder):
    seen, names = [], {}
    live, detector, _ = hybrid(builder, lambda user: answer("BENIGN"),
                               lambda record, alerted: seen.append((names[id(record)], alerted)),
                               blocking=True, queue_size=1)
    plan = [("A decided", ssh_record(5)), ("B waits", ssh_record(5, INNOCENT_IP)),
            ("B newer, coalesces", ssh_record(6, INNOCENT_IP)), ("C dropped", ssh_record(5, OTHER_IP))]
    for name, record in plan:
        names[id(record)] = name
    live.submit(plan[0][1])
    assert detector.started.wait(5)  # A is with the LLM; the queue of one place is empty
    for _, record in plan[1:]:
        live.submit(record)
    expected = [(name, True) for name, _ in plan]
    assert seen == expected  # in submission order, at once, coalesced and dropped included
    summary = live.summary()
    assert summary["hybrid_coalesced"] == 1 and summary["llm_queue_dropped"] == 1
    detector.release.set()
    live.close()
    assert seen == expected


def test_a_dropped_zone_window_teaches_no_binding(builder):
    """The a5587de lesson for a full queue: quiet, ESCALATE dropped, quiet must not bind the MAC."""
    from ptyxiaki.mitigate.ipmac import IpMacBindings

    bindings = IpMacBindings()
    live, detector, _ = hybrid(builder, lambda user: answer("BENIGN"), bindings.observe_record, blocking=True,
                               queue_size=1)
    live.submit(ssh_record(5))
    assert detector.started.wait(5)
    live.submit(ssh_record(5, INNOCENT_IP))  # fills the queue
    mac = {"src_macs": ["08:00:27:00:00:41"]}
    for record in (quiet_record(OTHER_IP), ssh_record(5, OTHER_IP), quiet_record(OTHER_IP)):
        live.submit({**record, **mac})
    assert live.summary()["llm_queue_dropped"] == 1
    assert bindings.lookup(OTHER_IP) == (None, False)
    detector.release.set()
    live.close()


# --- amendment of 2026-11-02: an undecided CONFIRM keeps the rule's decision ---------------------

def test_a_dropped_confirm_falls_back_at_once_on_the_capture_thread(builder):
    """Review of 2026-11-02 #1: the rule's alert for a dropped CONFIRM must not wait for the queue backlog."""
    lines = []
    live, detector, emitted = hybrid(builder, lambda user: answer("BENIGN"), blocking=True, queue_size=1,
                                     record_log=lines.append)
    live.submit(at(ssh_record(10), 0))                      # being decided, and stays there
    assert detector.started.wait(5)
    live.submit(at(ssh_record(10, INNOCENT_IP), 2))         # fills the queue
    live.submit(at(ssh_record(10, OTHER_IP), 4))            # dropped
    # Before the worker has moved at all: the alert and the log line are already out.
    assert [(a.src_ip, a.rule, a.evidence["confirm_fallback_rule"]) for a in emitted] == [
        (OTHER_IP, "ssh_bruteforce", True)]
    assert [(x["outcome"], x["src_ip"], x["confirm_fallback_rule"]) for x in lines] == [("dropped", OTHER_IP, True)]
    detector.release.set()
    live.close()
    assert [a.src_ip for a in emitted] == [OTHER_IP]        # once only; the LLM said BENIGN for the other two
    assert live.summary()["hybrid_confirm_fallback"] == 1


def test_dropped_and_abandoned_confirms_keep_the_rule(builder):
    lines = []
    live, detector, emitted = hybrid(builder, lambda user: answer("SSH_BRUTEFORCE"), blocking=True, queue_size=1,
                                     record_log=lines.append)
    live.submit(at(ssh_record(10), 0))                      # CONFIRM, being decided
    assert detector.started.wait(5)
    live.submit(at(ssh_record(10, INNOCENT_IP), 2))         # CONFIRM, fills the queue: abandoned at close
    live.submit(at(ssh_record(10, OTHER_IP), 4))            # CONFIRM, dropped on the full queue
    live.submit(at(ssh_record(5, "192.168.56.42"), 6))      # ESCALATE, dropped: stays BENIGN
    closer = threading.Thread(target=live.close, kwargs={"drain": False}, daemon=True)
    closer.start()
    for _ in range(500):
        if live.worker._discard.is_set():
            break
        time.sleep(0.01)
    detector.release.set()
    closer.join(5)
    assert not closer.is_alive()
    by_src = {a.src_ip: a for a in emitted}
    # Review of 2026-11-02 #2: a CONFIRM abandoned by Ctrl+C gets no fallback (no new block after a stop);
    # it is only counted as llm_abandoned. The dropped one fell back at once.
    assert set(by_src) == {ATTACKER_IP, OTHER_IP}
    assert by_src[ATTACKER_IP].evidence["detector"] == "llm"
    assert "confirm_fallback_rule" not in by_src[ATTACKER_IP].evidence
    assert (by_src[OTHER_IP].rule, by_src[OTHER_IP].evidence["confirm_fallback_rule"]) == ("ssh_bruteforce", True)
    assert sorted((x["outcome"], x["src_ip"], x.get("confirm_fallback_rule", False)) for x in lines) == [
        ("abandoned", INNOCENT_IP, False), ("decided", ATTACKER_IP, False), ("dropped", OTHER_IP, True),
        ("dropped", "192.168.56.42", False)]
    summary = live.summary()
    assert summary["hybrid_confirm_fallback"] == 1 and summary["llm_abandoned"] == 1


def test_a_normal_close_after_a_refusal_gives_no_fallback(builder):
    """#2: the fallback for an abandoned CONFIRM follows a refused backend, never the shutdown itself."""
    from ptyxiaki.detect.llm.backends import BackendRefused

    def respond(user):
        raise BackendRefused("model 'gemma3:4b' not found", 404)

    live, detector, emitted = hybrid(builder, respond, blocking=True)
    live.submit(at(ssh_record(13), 0))                      # CLEAR_ATTACK: the rule's alert at once
    live.submit(at(ssh_record(10, INNOCENT_IP), 2))         # CONFIRM, held by the blocking detector
    assert detector.started.wait(5)
    live.submit(at(ssh_record(10, OTHER_IP), 4))            # CONFIRM, queued behind it
    closer = threading.Thread(target=live.close, daemon=True)  # the normal close (drain)
    closer.start()
    for _ in range(500):
        if live._closing:
            break
        time.sleep(0.01)
    detector.release.set()                                  # INNOCENT is refused now, OTHER is abandoned in the drain
    closer.join(5)
    assert not closer.is_alive()
    assert live.refused.is_set()
    # Rule (b), 2026-11-02: from the start of the shutdown nothing falls back, for any reason. INNOCENT's
    # fail-open (refused) answer came in the drain, OTHER was abandoned in it: only the CLEAR alert is out.
    assert sorted((a.src_ip, a.evidence.get("confirm_fallback_rule", False)) for a in emitted) == [
        (ATTACKER_IP, False)]
    assert live.summary()["llm_abandoned"] == 1


def test_a_fail_open_answer_in_the_shutdown_drain_does_not_fall_back(builder):
    """Rule (b): an unparsable answer that arrives after the close began starts no block."""
    live, detector, emitted = hybrid(builder, lambda user: "not json", blocking=True)
    live.submit(at(ssh_record(10), 0))                      # CONFIRM, held by the blocking detector
    assert detector.started.wait(5)
    closer = threading.Thread(target=live.close, daemon=True)  # the normal close (drain)
    closer.start()
    for _ in range(500):
        if live._closing:
            break
        time.sleep(0.01)
    detector.release.set()
    closer.join(5)
    assert not closer.is_alive()
    assert emitted == []
    assert live.summary()["hybrid_confirm_fallback"] == 0


def _refusing(user):
    from ptyxiaki.detect.llm.backends import BackendRefused

    raise BackendRefused("model 'gemma3:4b' not found", 404)


def _wait_for(condition):
    for _ in range(500):
        if condition():
            return
        time.sleep(0.01)
    raise AssertionError("timed out")


def test_after_a_refusal_confirm_falls_back_at_once_and_nothing_is_queued(builder):
    """Rule (a), 2026-11-02: after a refused backend the capture thread decides the zones itself."""
    lines = []
    live, detector, emitted = hybrid(builder, _refusing, record_log=lines.append)
    live.submit(at(ssh_record(10), 0))                      # CONFIRM: this call is refused
    _wait_for(lambda: any(x["outcome"] == "decided" for x in lines))
    live.submit(at(ssh_record(10, INNOCENT_IP), 2))         # CONFIRM after the refusal
    assert (INNOCENT_IP, True) in [(a.src_ip, a.evidence.get("confirm_fallback_rule")) for a in emitted]  # at once
    live.submit(at(ssh_record(5, OTHER_IP), 4))             # ESCALATE after the refusal: BENIGN
    live.close()                                            # at once: no timing decides the outcome
    assert live.worker.stats["llm_abandoned"] == 0          # the worker never saw the two
    assert len(detector.backend.calls) == 1
    summary = live.summary()
    assert summary["llm_abandoned"] == 2 and summary["hybrid_confirm_fallback"] == 2
    assert sorted((x["outcome"], x["src_ip"], x.get("confirm_fallback_rule", False)) for x in lines) == [
        ("abandoned", INNOCENT_IP, True), ("abandoned", OTHER_IP, False), ("decided", ATTACKER_IP, True)]


def test_a_refused_backend_leaves_the_rules_and_the_fallback_running(builder):
    lines = []
    live, _, emitted = hybrid(builder, _refusing, record_log=lines.append)
    live.submit(at(ssh_record(10), 0))                      # CONFIRM: this call is refused
    _wait_for(lambda: any(x["outcome"] == "decided" for x in lines))
    live.submit(at(ssh_record(10, INNOCENT_IP), 2))         # CONFIRM after the refusal
    live.submit(at(ssh_record(5, OTHER_IP), 4))             # ESCALATE after the refusal: BENIGN
    live.submit(at(syn_record("192.168.56.42"), 6))         # CLEAR_ATTACK: the rules go on
    live.close()
    assert sorted((a.src_ip, a.attack_type, a.evidence.get("confirm_fallback_rule", False)) for a in emitted) == [
        (ATTACKER_IP, "SSH_BRUTEFORCE", True), (INNOCENT_IP, "SSH_BRUTEFORCE", True),
        ("192.168.56.42", "SYN_FLOOD", False)]
    summary = live.summary()
    assert summary["llm_backend_refused"] == 1 and summary["hybrid_confirm_fallback"] == 2
    assert sorted((x["outcome"], x["src_ip"]) for x in lines) == [
        ("abandoned", INNOCENT_IP), ("abandoned", OTHER_IP), ("decided", ATTACKER_IP)]


def test_live_cli_hybrid_keeps_the_rules_after_a_refused_backend(tmp_path, monkeypatch, capsys):
    from ptyxiaki.detect.llm.backends import BackendRefused
    from ptyxiaki.detect.llm.backends import ollama as ollama_module
    from ptyxiaki.detect.rules import __main__ as rules_main

    refused = threading.Event()

    class RefusingOllama(FakeOllama):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)

            def respond(user):
                refused.set()
                raise BackendRefused("model 'gemma3:4b' not found", 404)

            self.respond = respond

    def records(args, stats, learn_arp):
        yield ssh_record(10)          # CONFIRM: the call is refused
        assert refused.wait(5)
        time.sleep(0.2)               # the worker marks the refusal
        yield quiet_record()
        yield syn_record(OTHER_IP)    # CLEAR_ATTACK after the refusal

    monkeypatch.setattr(ollama_module, "OllamaBackend", RefusingOllama)
    monkeypatch.setattr(rules_main, "open_records", records)
    path = write_records(tmp_path / "records.jsonl", [])
    assert rules_main.main(["--records", path, "--detector", "hybrid", "--llm-model", "gemma3:4b",
                            "--cooldown", "0"]) == 3
    out, err = capsys.readouterr()
    alerts = [json.loads(line) for line in out.splitlines() if line.strip()]
    assert {(a["src_ip"], a["attack_type"], a["evidence"]["route"], a["evidence"].get("confirm_fallback_rule", False))
            for a in alerts} == {(ATTACKER_IP, "SSH_BRUTEFORCE", CONFIRM, True), (OTHER_IP, "SYN_FLOOD", CLEAR_ATTACK, False)}
    assert "llm_backend_refused: 1" in err and "hybrid_confirm_fallback: 1" in err
    assert "WARNING: the LLM backend REFUSED" in err


def test_the_docstrings_state_the_fallback_rule():
    """Review of 2026-11-02 (third round) #5: the docstrings must say what the code does, not the old rule."""
    from ptyxiaki.detect.hybrid import live as live_module
    from ptyxiaki.detect.hybrid import router as router_module
    from ptyxiaki.detect.llm import worker as worker_module

    rule = "No fallback from the start of the shutdown"
    for module in (router_module, live_module):
        doc = " ".join(module.__doc__.split())
        assert rule in doc, module.__name__
        assert "abandoned at shutdown" not in doc, module.__name__
    assert "fall back to the rules" not in " ".join(worker_module.__doc__.split())
