"""Phase 4B Part II (spec D8-D12, T7-T10, B1): pending blocks, the console channel, the password.

The channel logic runs on every OS through `PlainConsoleDir`; the T9 checks
of the real `ConsoleDir` (symlink, owner, mode, dir_fd) need POSIX and are
skipped on Windows.
"""

import json
import os
import threading
import time

import pytest
from helpers import ATTACKER_IP, VICTIM_IP
from llm_fakes import (
    calibration_root,  # noqa: F401 - autouse
    calibration_root_path,  # noqa: F401 - fixture
    no_network,  # noqa: F401 - autouse
)
from test_hybrid_live import fake_ollama, ssh_record, syn_record, write_records  # noqa: F401 - fixture

from ptyxiaki.dashboard import auth
from ptyxiaki.dashboard.console import ConsoleClient
from ptyxiaki.detect.rules import __main__ as rules_main
from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.mitigate.approval import (
    ApprovalMitigationWorker,
    ApprovalQueue,
    ConsoleDir,
    ConsoleDirError,
    ConsoleServer,
    PlainConsoleDir,
    RateLimit,
    Refused,
    RequestError,
    parse_request,
    request_bytes,
)
from ptyxiaki.mitigate.firewall import Firewall
from ptyxiaki.mitigate.runner import DryRunRunner

CLIENT_IP = "192.168.56.40"


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def alert(ip: str = CLIENT_IP, route: str = "ESCALATE", kind: str = "HTTP_FLOOD") -> Alert:
    return Alert(ts="2026-11-02T14:24:34Z", window_end="2026-11-02T14:24:36Z", src_ip=ip, rule="http_flood",
                 attack_type=kind, severity="high", confidence=0.8,
                 evidence={"detector": "llm", "route": route, "route_reason": "http_flood=48.5 in [45, 78)",
                           "reason": "<script>alert(1)</script> **bold**"},
                 description="test", src_macs=("08:00:27:00:00:40",))


# --- ApprovalQueue -------------------------------------------------------------------------------

def test_one_pending_per_ip_a_new_decision_refreshes_it():
    clock, events = Clock(), []
    queue = ApprovalQueue(120, 600, on_event=events.append, clock=clock)
    assert queue.add(alert()) == "pending"
    clock.now += 30
    assert queue.add(alert()) == "refreshed"
    pending, _ = queue.snapshot()
    assert [(p["id"], p["ip"], p["expires"]) for p in pending] == [(1, CLIENT_IP, 1150.0)]
    assert [(e["event"], e["refreshed"]) for e in events] == [("block_pending", False), ("block_pending", True)]


def test_approve_unknown_expired_or_decided_id_is_refused():
    clock = Clock()
    queue = ApprovalQueue(120, 600, clock=clock)
    queue.add(alert())
    with pytest.raises(Refused, match="unknown_id"):
        queue.approve(99, "kostas")
    assert queue.approve(1, "kostas").src_ip == CLIENT_IP
    with pytest.raises(Refused, match="already_decided"):
        queue.approve(1, "kostas")
    with pytest.raises(Refused, match="already_decided"):
        queue.reject(1, "kostas")
    queue.add(alert(ATTACKER_IP))
    clock.now += 121
    with pytest.raises(Refused, match="expired"):
        queue.approve(2, "kostas")


def test_a_pending_expires_with_an_event_and_is_never_blocked():
    clock, events = Clock(), []
    queue = ApprovalQueue(120, 600, on_event=events.append, clock=clock)
    queue.add(alert())
    clock.now += 120
    assert [p.id for p in queue.expire()] == [1]
    assert events[-1]["event"] == "pending_expired"
    assert queue.snapshot()[0] == []
    with pytest.raises(Refused, match="expired"):  # B3 attempt 1: a late "Ναι" is refused as expired
        queue.approve(1, "kostas")
    with pytest.raises(Refused, match="expired"):
        queue.reject(1, "kostas")


def test_reject_silences_new_pendings_of_that_ip_only_for_the_silence():
    clock, events = Clock(), []
    queue = ApprovalQueue(120, 600, on_event=events.append, clock=clock)
    queue.add(alert())
    queue.reject(1, "kostas")
    assert queue.add(alert()) == "silenced"
    assert queue.add(alert(ATTACKER_IP)) == "pending"  # another IP is not silenced
    clock.now += 601
    queue.expire()
    assert queue.add(alert()) == "pending"
    assert queue.stats["pending_silenced"] == 1 and queue.stats["pending_rejected"] == 1


# --- requests ------------------------------------------------------------------------------------

def test_the_page_writes_exactly_what_the_detector_accepts():
    assert parse_request(request_bytes("approve", "kostas", pending_id=3)).id == 3
    assert parse_request(request_bytes("unblock", "kostas", ip="192.168.56.10")).ip == "192.168.56.10"


@pytest.mark.parametrize("body, reason", [
    ({"v": 1, "action": "approve", "user": "kostas", "nonce": "a" * 16, "id": 1, "ip": "192.168.56.40"}, "bad_fields"),
    ({"v": 1, "action": "approve", "user": "kostas", "nonce": "a" * 16, "ip": "192.168.56.40"}, "bad_fields"),
    ({"v": 1, "action": "block", "user": "kostas", "nonce": "a" * 16, "ip": "192.168.56.40"}, "bad_action"),
    ({"v": 1, "action": "unblock", "user": "kostas", "nonce": "a" * 16, "ip": "8.8.8.8; rm -rf"}, "bad_ip"),
    ({"v": 1, "action": "approve", "user": "kostas", "nonce": "a" * 16, "id": True}, "bad_id"),
    ({"v": 1, "action": "approve", "user": "Robert'); DROP", "nonce": "a" * 16, "id": 1}, "bad_user"),
    ({"v": 2, "action": "approve", "user": "kostas", "nonce": "a" * 16, "id": 1}, "bad_version"),
])
def test_the_channel_accepts_no_free_ip_and_nothing_but_the_three_shapes(body, reason):
    with pytest.raises(RequestError, match=reason):
        parse_request(json.dumps(body).encode())


def test_a_request_over_1_kib_or_not_json_is_refused():
    with pytest.raises(RequestError, match="too_large"):
        parse_request(b"{" + b" " * 1100 + b"}")
    with pytest.raises(RequestError, match="not_json"):
        parse_request(b"\xff\xfe")


def test_the_rate_limit_is_ten_actions_a_minute():
    clock = Clock(0.0)
    limit = RateLimit(clock=clock)
    assert all(limit.allow() for _ in range(10))
    assert not limit.allow()
    clock.now += 60
    assert limit.allow()


# --- the server over a folder, with the real Firewall on a dry-run runner -------------------------

@pytest.fixture
def console(tmp_path):
    events = []
    folder = PlainConsoleDir(str(tmp_path / "console"))
    firewall = Firewall(DryRunRunner(), on_event=events.append, sleep=lambda s: None)
    worker = ApprovalMitigationWorker(firewall)
    queue = ApprovalQueue(120, 600, on_event=events.append)
    server = ConsoleServer(folder, queue, worker, firewall)
    client = ConsoleClient(str(tmp_path))
    yield server, queue, worker, firewall, client, events, tmp_path / "console"
    worker.close()


def _drain(worker):
    done = threading.Event()
    worker.submit_unblock("192.168.56.250", lambda *_: done.set())
    assert done.wait(5)


def _audit(folder):
    return [json.loads(x) for x in (folder / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def test_approve_blocks_through_the_firewall_and_reject_does_not(console):
    server, queue, worker, firewall, client, events, folder = console
    queue.add(alert())
    queue.add(alert(ATTACKER_IP))
    client.send("approve", "kostas", pending_id=2)
    client.send("reject", "kostas", pending_id=1)
    server.poll()
    _drain(worker)
    # The block lands on the worker thread after this poll wrote pending.json; the next poll (every
    # 0.5 s live) shows it. Without this second poll the test raced the worker (failed 5/5 on Linux).
    server.poll()
    applied = [e for e in events if e["event"] == "block_applied"]
    assert [e["ip"] for e in applied] == [ATTACKER_IP]
    assert {e["event"] for e in events} >= {"block_pending", "pending_approved", "pending_rejected"}
    assert [(a["action"], a["result"]) for a in _audit(folder)][:2] == [("approve", "approved"), ("reject", "rejected")]
    state = json.loads((folder / "pending.json").read_text(encoding="utf-8"))
    assert state["pending"] == [] and [b["ip"] for b in state["blocks"]] == [ATTACKER_IP]
    assert list((folder / "requests").iterdir()) == []  # every request is deleted once read


class GatedRunner(DryRunRunner):
    """A dry run whose block waits for `gate`: the block lands after the poll, on every OS."""

    def __init__(self) -> None:
        super().__init__()
        self.gate = threading.Event()

    def run(self, command: list[str]) -> str:
        if command[0] == "block":
            assert self.gate.wait(5)
        return super().run(command)


def _gated_console(tmp_path, poll_seconds=0.5):
    events = []
    runner = GatedRunner()
    firewall = Firewall(runner, on_event=events.append, sleep=lambda s: None)
    worker = ApprovalMitigationWorker(firewall)
    queue = ApprovalQueue(120, 600, on_event=events.append)
    server = ConsoleServer(PlainConsoleDir(str(tmp_path / "console")), queue, worker, firewall,
                           poll_seconds=poll_seconds)
    return server, queue, worker, runner, ConsoleClient(str(tmp_path)), events, tmp_path / "console"


def _blocks(folder):
    return [b["ip"] for b in json.loads((folder / "pending.json").read_text(encoding="utf-8"))["blocks"]]


def test_pending_json_shows_a_block_only_from_the_poll_after_block_applied(tmp_path):
    server, queue, worker, runner, client, events, folder = _gated_console(tmp_path)
    try:
        queue.add(alert(ATTACKER_IP))
        client.send("approve", "kostas", pending_id=1)
        server.poll()  # writes pending.json while the block still waits on the worker thread
        assert _blocks(folder) == []
        runner.gate.set()
        _drain(worker)
        assert [e["ip"] for e in events if e["event"] == "block_applied"] == [ATTACKER_IP]
        assert _blocks(folder) == []  # block_applied itself does not rewrite pending.json
        server.poll()
        assert _blocks(folder) == [ATTACKER_IP]
    finally:
        runner.gate.set()
        worker.close()


def _wait_for(predicate, seconds=5.0):
    """Polls `predicate`; an OSError (Windows: pending.json read during the console's os.replace) is a retry."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if predicate():
                return True
        except OSError:
            pass
        time.sleep(0.01)
    return predicate()


def test_the_live_console_loop_rewrites_pending_json_after_block_applied_and_unblocked(tmp_path):
    server, queue, worker, runner, client, events, folder = _gated_console(tmp_path, poll_seconds=0.05)
    server.start()
    try:
        queue.add(alert(ATTACKER_IP))
        client.send("approve", "kostas", pending_id=1)
        assert _wait_for(lambda: (folder / "audit.jsonl").exists()
                         and any(a["result"] == "approved" for a in _audit(folder)))
        assert _wait_for(lambda: _blocks(folder) == [])  # the block still waits on the worker thread
        runner.gate.set()
        assert _wait_for(lambda: any(e["event"] == "block_applied" for e in events))
        assert _wait_for(lambda: _blocks(folder) == [ATTACKER_IP])  # no manual poll: the console thread
        client.send("unblock", "kostas", ip=ATTACKER_IP)
        assert _wait_for(lambda: any(e["event"] == "unblocked" for e in events))
        assert _wait_for(lambda: _blocks(folder) == [])
    finally:
        runner.gate.set()
        server.stop()
        worker.close()


def test_approve_for_the_victim_is_refused_by_never_block(console):
    server, queue, worker, firewall, client, events, folder = console
    queue.add(alert(VICTIM_IP))  # the router never sends .20 to the LLM; forced here to test the floor
    client.send("approve", "kostas", pending_id=1)
    server.poll()
    _drain(worker)
    assert [e["event"] for e in events if e["ip"] == VICTIM_IP][-1] == "block_refused"
    assert firewall.stats["blocks_applied"] == 0


def test_unblock_of_an_ip_that_is_not_blocked_is_refused_and_of_a_blocked_one_applies(console):
    server, queue, worker, firewall, client, events, folder = console
    client.send("unblock", "kostas", ip=CLIENT_IP)
    server.poll()
    _drain(worker)
    worker.submit(alert(ATTACKER_IP))
    _drain(worker)
    client.send("unblock", "kostas", ip=ATTACKER_IP)
    server.poll()
    _drain(worker)
    results = [(a["action"], a.get("ip"), a["result"], a["reason"]) for a in _audit(folder)
               if a.get("ip") != "192.168.56.250"]
    assert results == [("unblock", CLIENT_IP, "refused", "not_blocked"), ("unblock", ATTACKER_IP, "unblocked", None)]
    assert "unblock_refused" in [e["event"] for e in events] and "unblocked" in [e["event"] for e in events]
    assert not firewall.is_blocked(ATTACKER_IP)


def test_a_malformed_request_is_refused_deleted_and_audited(console):
    server, queue, worker, firewall, client, events, folder = console
    (folder / "requests" / "evil.json").write_text(json.dumps({"v": 1, "action": "unblock", "ip": "1.2.3.4",
                                                                "user": "kostas", "nonce": "a" * 16, "x": 1}))
    server.poll()
    assert _audit(folder)[-1]["result"] == "refused" and "malformed" in _audit(folder)[-1]["reason"]
    assert list((folder / "requests").iterdir()) == []


def test_requests_over_the_rate_limit_are_refused(console):
    server, queue, worker, firewall, client, events, folder = console
    for _ in range(11):
        client.send("approve", "kostas", pending_id=77)
    server.poll()
    reasons = [a["reason"] for a in _audit(folder)]
    assert reasons.count("unknown_id") == 10 and reasons.count("rate_limited") == 1


# --- the detector CLI ------------------------------------------------------------------------------

def _cli(tmp_path, *extra):
    path = write_records(tmp_path / "records.jsonl", [syn_record(), ssh_record(5)])
    bindings = tmp_path / "bindings.json"
    bindings.write_text(json.dumps({ATTACKER_IP: "08:00:27:00:00:10"}), encoding="utf-8")
    log = tmp_path / "mitigation.jsonl"
    code = rules_main.main(["--records", path, "--detector", "hybrid", "--llm-model", "gemma3:4b", "--cooldown", "0",
                            "--mitigate", "dry-run", "--mac-bindings", str(bindings), "--mitigation-log", str(log),
                            *extra])
    return code, ([json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] if log.exists() else [])


def test_approve_escalate_waits_clear_attack_blocks_at_once(tmp_path, fake_ollama, monkeypatch, capsys):
    monkeypatch.setattr(rules_main, "make_console_dir", lambda path, user: PlainConsoleDir(path))
    code, events = _cli(tmp_path, "--llm-block", "approve", "--console-dir", str(tmp_path / "console"),
                        "--console-user", "kostas")
    assert code == 0
    # The pending is written on the emit thread, the block on the worker thread: compare without order.
    assert sorted((e["event"], e["attack_type"]) for e in events if e["event"] in ("block_applied", "block_pending")) == [
        ("block_applied", "SYN_FLOOD"), ("block_pending", "SSH_BRUTEFORCE")]
    assert not any(e["event"] in ("block_applied", "block_refreshed") and e["attack_type"] == "SSH_BRUTEFORCE"
                   for e in events)
    err = capsys.readouterr().err
    assert "pending_created: 1" in err and "console_requests: 0" in err
    state = json.loads((tmp_path / "console" / "pending.json").read_text(encoding="utf-8"))
    assert [p["attack_type"] for p in state["pending"]] == ["SSH_BRUTEFORCE"]


def test_auto_blocks_every_alert_and_prints_no_approval_counters(tmp_path, fake_ollama, capsys):
    code, events = _cli(tmp_path)
    assert code == 0
    assert [(e["event"], e["attack_type"]) for e in events] == [("block_applied", "SYN_FLOOD"),
                                                                ("block_refreshed", "SSH_BRUTEFORCE")]
    err = capsys.readouterr().err
    assert "pending_" not in err and "console_" not in err


@pytest.mark.parametrize("extra", [
    ["--llm-block", "approve"],
    ["--llm-block", "approve", "--console-dir", "x"],
    ["--console-dir", "x", "--console-user", "kostas"],
])
def test_approve_needs_its_options_and_the_console_needs_approve(tmp_path, fake_ollama, capsys, extra):
    code, _ = _cli(tmp_path, *extra)
    assert code == 2


def test_stats_file_and_records_log(tmp_path, fake_ollama, capsys):
    stats, records = tmp_path / "stats.json", tmp_path / "records-log.jsonl"
    code, _ = _cli(tmp_path, "--stats-file", str(stats), "--records-log", str(records))
    assert code == 0
    body = json.loads(stats.read_text(encoding="utf-8"))
    assert body["stopped"] is True and body["llm_model"] == "gemma3:4b" and body["llm_loaded"] is True
    assert body["counters"]["blocks_applied"] == 1 and body["llm_queue_depth"] == 0
    assert len(records.read_text(encoding="utf-8").splitlines()) == 2


# --- the T9 checks (POSIX) ----------------------------------------------------------------------------

posix = pytest.mark.skipif(os.name != "posix", reason="dir_fd / O_NOFOLLOW / owners: POSIX only")


@posix
def test_console_dir_refuses_a_symlink_a_wrong_mode_or_owner(tmp_path):
    good = tmp_path / "console"
    (good / "requests").mkdir(parents=True)
    os.chmod(good, 0o700)
    os.chmod(good / "requests", 0o700)
    ConsoleDir(str(good), os.getuid()).close()
    link = tmp_path / "link"
    link.symlink_to(good)
    with pytest.raises(ConsoleDirError, match="symlink"):
        ConsoleDir(str(link), os.getuid())
    os.chmod(good, 0o755)
    with pytest.raises(ConsoleDirError, match="mode"):
        ConsoleDir(str(good), os.getuid())
    os.chmod(good, 0o700)
    with pytest.raises(ConsoleDirError, match="owned"):
        ConsoleDir(str(good), os.getuid() + 1)


@posix
def test_console_dir_never_follows_a_request_symlink(tmp_path):
    good = tmp_path / "console"
    (good / "requests").mkdir(parents=True)
    os.chmod(good, 0o700)
    os.chmod(good / "requests", 0o700)
    secret = tmp_path / "secret.json"
    secret.write_text("{}")
    (good / "requests" / "a.json").symlink_to(secret)
    folder = ConsoleDir(str(good), os.getuid())
    with pytest.raises(RequestError):
        folder.take_request("a.json")
    assert secret.exists() and not (good / "requests" / "a.json").exists()
    folder.close()


# --- the password (spec T6) ------------------------------------------------------------------------

def test_password_hash_check_and_mode(tmp_path):
    record = auth.make_record("correct horse battery")
    path = tmp_path / "console.scrypt"
    auth.write_record(record, path)
    loaded = auth.load_record(path)
    assert "correct horse" not in path.read_text() and auth.check("correct horse battery", loaded)
    assert not auth.check("wrong password!", loaded)
    if os.name == "posix":
        assert (path.stat().st_mode & 0o777) == 0o600
    with pytest.raises(auth.AuthError):
        auth.make_record("short")


def test_five_wrong_passwords_lock_the_whole_process_for_five_minutes():
    clock = Clock(0.0)
    record = auth.make_record("correct horse battery")
    lock = auth.Lockout(clock=clock)
    assert [lock.attempt("nope-nope-nope", record) for _ in range(5)] == ["wrong"] * 4 + ["locked"]
    assert lock.attempt("correct horse battery", record) == "locked"  # even the right one, while locked
    clock.now += 301
    assert lock.attempt("correct horse battery", record) == "ok"


def test_idle_logout_after_ten_minutes():
    assert not auth.idle_expired(0.0, 600.0)
    assert auth.idle_expired(0.0, 601.0) and auth.idle_expired(None, 1.0)


# --- review of 03/11/2026: each test failed before its fix ------------------------------------------------

@pytest.mark.parametrize("output", ["--records-log", "--stats-file"])
def test_a_dashboard_output_that_cannot_open_stops_before_anything_starts(tmp_path, fake_ollama, monkeypatch, capsys,
                                                                         output):
    # Review finding 2: the error path returned 2 with the console thread, the workers and the ssh master running.
    monkeypatch.setattr(rules_main, "make_console_dir", lambda path, user: PlainConsoleDir(path))
    before = set(threading.enumerate())
    code, _ = _cli(tmp_path, "--llm-block", "approve", "--console-dir", str(tmp_path / "console"),
                   "--console-user", "kostas", output, str(tmp_path / "missing" / "out.json"))
    assert code == 2 and "dashboard output could not open" in capsys.readouterr().err
    left = [t.name for t in threading.enumerate() if t not in before and t.is_alive()]
    assert left == []
    assert not (tmp_path / "console" / "pending.json").exists()  # the console never started


def test_parallel_wrong_passwords_never_check_more_than_five(monkeypatch):
    # Review finding 3: the lock was checked, released, then the slow scrypt ran, so N sessions got N guesses.
    import time

    calls = []

    def slow_wrong(password, record):
        calls.append(password)
        time.sleep(0.05)
        return False

    monkeypatch.setattr(auth, "check", slow_wrong)
    lock = auth.Lockout()
    start = threading.Barrier(12)
    results = []

    def guess(i):
        start.wait()
        results.append(lock.attempt(f"guess-{i}", {}))

    threads = [threading.Thread(target=guess, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(calls) == 5 and results.count("locked") == 8 and lock.locked_for() > 0


def test_pending_json_carries_the_reject_silence(console):
    # Review finding 4: the page told the operator "10′" whatever --reject-silence was.
    server, queue, worker, firewall, client, events, folder = console
    server.write_pending()
    state = json.loads((folder / "pending.json").read_text(encoding="utf-8"))
    assert state["silence"] == 600 and state["pending_ttl"] == 120


# --- T9 for the dashboard outputs and the review hardening (POSIX; run on the Defender, runbook B3 §0) ----------

@posix
def test_audit_append_refuses_a_hard_link(tmp_path):
    # Review finding 6: a hard link to another file passed the "regular file of ours" check.
    good = tmp_path / "console"
    (good / "requests").mkdir(parents=True)
    os.chmod(good, 0o700)
    os.chmod(good / "requests", 0o700)
    other = tmp_path / "other.txt"
    other.write_text("keep\n")
    os.link(other, good / "audit.jsonl")
    folder = ConsoleDir(str(good), os.getuid())
    try:
        with pytest.raises(ConsoleDirError, match="one link"):
            folder.append("audit.jsonl", b"x\n")
    finally:
        folder.close()
    assert other.read_text() == "keep\n"


@posix
def test_stats_file_replaces_a_planted_symlink_and_never_writes_through_it(tmp_path):
    from ptyxiaki.detect.rules.live_outputs import StatsFile

    run = tmp_path / "run"
    run.mkdir()
    target = tmp_path / "target.txt"
    target.write_text("keep\n")
    (run / "stats.json").symlink_to(target)
    stats = StatsFile(str(run / "stats.json"), lambda: {"counters": {}})
    stats.write()
    stats.stop()
    assert target.read_text() == "keep\n"
    assert not (run / "stats.json").is_symlink() and json.loads((run / "stats.json").read_text())["v"] == 1
    assert [p.name for p in run.iterdir()] == ["stats.json"]  # no temp file left behind


@posix
def test_records_log_refuses_a_symlink_or_a_hard_link(tmp_path):
    from ptyxiaki.detect.rules.live_outputs import RecordsLog
    from ptyxiaki.mitigate.safedir import SafeDirError

    run = tmp_path / "run"
    run.mkdir()
    target = tmp_path / "target.txt"
    target.write_text("keep\n")
    (run / "records.jsonl").symlink_to(target)
    with pytest.raises(OSError):  # ELOOP from O_NOFOLLOW
        RecordsLog(str(run / "records.jsonl"))
    (run / "records.jsonl").unlink()
    os.link(target, run / "records.jsonl")
    with pytest.raises(SafeDirError, match="one link"):
        RecordsLog(str(run / "records.jsonl"))
    assert target.read_text() == "keep\n"


@posix
def test_an_output_folder_that_is_a_symlink_is_refused(tmp_path):
    from ptyxiaki.mitigate.safedir import SafeDirError, output_dir

    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(SafeDirError, match="symlink"):
        output_dir(str(tmp_path / "link" / "stats.json"))


# --- the replay clock (amendment of 03/11/2026): offset only in run_log and the stats file, only with --pcap-realtime ----

def test_paced_reports_the_offset_once_from_the_first_record():
    from ptyxiaki.detect.rules.__main__ import paced

    first = "2026-11-02T14:00:00Z"
    records = [{"ts": first, "window_end": "2026-11-02T14:00:02Z"}, {"ts": "2026-11-02T14:00:02Z",
                                                                    "window_end": "2026-11-02T14:00:04Z"}]
    seen = []
    base = 1793628000.0  # 2026-11-02T14:00:00Z
    out = list(paced(iter(records), clock=lambda: 0.0, sleep=lambda s: None, on_offset=seen.append,
                     wall=lambda: base + 86400.5))
    assert out == records and seen == [86400.5]


@pytest.mark.parametrize("realtime", [True, False])
def test_the_offset_is_written_only_with_pcap_realtime(tmp_path, monkeypatch, capsys, realtime):
    import functools

    pcap = os.path.join(os.path.dirname(__file__), "fixtures", "portscan_lab.pcap")
    monkeypatch.setattr(rules_main, "paced", functools.partial(rules_main.paced, sleep=lambda s: None))
    stats = tmp_path / "stats.json"
    code = rules_main.main(["--pcap", pcap, *(["--pcap-realtime"] if realtime else []), "--stats-file", str(stats)])
    assert code == 0
    err = capsys.readouterr().err
    body = json.loads(stats.read_text(encoding="utf-8"))
    if realtime:
        assert "pcap-realtime: wall time = traffic time +" in err and isinstance(body["traffic_offset"], float)
    else:  # D12: no new line, no new field
        assert "traffic time" not in err and "traffic_offset" not in body
