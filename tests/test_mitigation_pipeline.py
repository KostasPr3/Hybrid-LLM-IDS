"""Mitigation wired end to end: worker, detector CLI and the operator CLI.

The detector runs on the real SYN flood lab capture with `--mitigate dry-run`,
so the whole path - rules, AlertFilter, worker, Firewall, nft scripts - runs,
and nothing is executed.
"""

import json
import threading
from pathlib import Path

from test_firewall import FlakyRunner, make_alert

from ptyxiaki.detect.rules.__main__ import main as detect_main
from ptyxiaki.mitigate.__main__ import main as mitigate_main
from ptyxiaki.mitigate.firewall import Firewall
from ptyxiaki.mitigate.runner import DryRunRunner, MitigationError
from ptyxiaki.mitigate.worker import MitigationWorker

FIXTURES = Path(__file__).parent / "fixtures"
SYN_FLOOD = str(FIXTURES / "syn_flood_lab.jsonl")


def _events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_worker_close_drains_every_queued_alert():
    gate = threading.Event()

    class SlowRunner(DryRunRunner):
        def run(self, command):
            gate.wait(5)
            return super().run(command)

    firewall = Firewall(SlowRunner(), sleep=lambda s: None)
    worker = MitigationWorker(firewall)
    for last_octet in range(10, 15):
        worker.submit(make_alert(f"192.168.56.{last_octet}"))
    gate.set()
    worker.close()

    assert firewall.stats["blocks_applied"] == 5


def test_worker_stamps_t_alert_on_submit():
    events = []
    firewall = Firewall(DryRunRunner(), on_event=events.append, sleep=lambda s: None)
    worker = MitigationWorker(firewall, clock=lambda: 42.0)
    worker.submit(make_alert())
    worker.close()

    assert events[0]["t_alert"] == 42.0


def test_detector_blocks_the_attacker_and_refuses_the_victim_even_with_filtering_off(tmp_path, capsys):
    log = tmp_path / "mitigation.jsonl"

    code = detect_main(
        ["--records", SYN_FLOOD, "--mitigate", "dry-run", "--mitigation-log", str(log),
         "--protected-hosts", "", "--whitelist", ""]
    )

    assert code == 0
    events = _events(log)
    applied = [e for e in events if e["event"] == "block_applied"]
    refused = [e for e in events if e["event"] == "block_refused"]
    assert [e["ip"] for e in applied] == ["192.168.56.10"]
    assert [e["ip"] for e in refused] == ["192.168.56.20"]
    err = capsys.readouterr().err
    assert "blocks_applied: 1" in err and "blocks_refused: 1" in err and "blocks_failed: 0" in err


def test_detector_without_mitigate_prints_no_mitigation_counters(capsys):
    assert detect_main(["--records", SYN_FLOOD]) == 0

    assert "blocks_requested" not in capsys.readouterr().err


def test_detector_exits_2_when_mitigation_setup_fails(monkeypatch, capsys):
    monkeypatch.setattr(
        "ptyxiaki.detect.rules.__main__.runner_from_target", lambda *args: FlakyRunner(failures=10**6)
    )
    monkeypatch.setattr("ptyxiaki.mitigate.firewall.time.sleep", lambda s: None)

    assert detect_main(["--records", SYN_FLOOD, "--mitigate", "ssh://kostas@192.168.56.20"]) == 2
    assert "mitigation could not start" in capsys.readouterr().err


def test_detector_summary_flags_failed_blocks(monkeypatch, capsys):
    runner = FlakyRunner(failures=0)
    real_run = runner.run

    def fail_after_setup(command):
        if command[0] == "block":
            raise MitigationError("boom")
        return real_run(command)

    runner.run = fail_after_setup
    monkeypatch.setattr("ptyxiaki.detect.rules.__main__.runner_from_target", lambda *args: runner)
    monkeypatch.setattr("ptyxiaki.mitigate.firewall.time.sleep", lambda s: None)

    assert detect_main(["--records", SYN_FLOOD, "--mitigate", "dry-run"]) == 0
    err = capsys.readouterr().err
    assert "blocks_failed: 1" in err
    assert "WARNING: 1 blocks FAILED" in err


def test_detector_rejects_a_bad_block_ttl(capsys):
    assert detect_main(["--records", SYN_FLOOD, "--mitigate", "dry-run", "--block-ttl", "0"]) == 2


def test_detector_rejects_a_block_ttl_the_agent_would_refuse(capsys):
    assert detect_main(["--records", SYN_FLOOD, "--mitigate", "dry-run", "--block-ttl", "86401"]) == 2


def test_detector_rejects_an_empty_mitigate_target(capsys):
    assert detect_main(["--records", SYN_FLOOD, "--mitigate", ""]) == 2
    assert "mitigation could not start" in capsys.readouterr().err


def test_operator_cli_setup_status_unblock_flush_dry_run(capsys):
    for argv in (["setup"], ["status"], ["unblock", "192.168.56.10"], ["flush"]):
        assert mitigate_main([*argv, "--target", "dry-run"]) == 0


def test_operator_cli_unblock_needs_an_ip(capsys):
    assert mitigate_main(["unblock", "--target", "dry-run"]) == 2


def test_close_abandons_and_reports_what_is_still_queued_after_the_deadline():
    gate = threading.Event()
    events = []

    class StuckRunner(DryRunRunner):
        def run(self, command):
            gate.wait(5)
            return super().run(command)

    # close() reads the clock first (deadline = 0 + 1); every later read is 10.
    readings = iter([0.0])
    firewall = Firewall(StuckRunner(), on_event=events.append, sleep=lambda s: None)
    worker = MitigationWorker(firewall, monotonic=lambda: next(readings, 10.0))
    for last_octet in range(10, 14):
        worker.submit(make_alert(f"192.168.56.{last_octet}"))

    # The first block is in progress; the deadline passes before the rest start.
    closer = threading.Thread(target=worker.close, kwargs={"drain_seconds": 1.0})
    closer.start()
    while worker._drain_deadline is None:
        pass
    gate.set()
    closer.join(5)

    assert firewall.stats["blocks_applied"] == 1
    assert firewall.stats["blocks_abandoned"] == 3
    assert [e["event"] for e in events].count("block_abandoned") == 3


def test_detector_summary_reports_ssh_master_restarts(monkeypatch, capsys):
    """Phase 2C.1 R5: a master that died mid-run is re-opened and the summary counts it."""
    import subprocess

    from ptyxiaki.mitigate import runner as runner_module

    checks = iter([255])

    def fake_ssh(argv, **kwargs):
        code = next(checks, 0) if "check" in argv else 0
        return subprocess.CompletedProcess(argv, code, "", "")

    monkeypatch.setattr(runner_module.subprocess, "run", fake_ssh)

    assert detect_main(["--records", SYN_FLOOD, "--mitigate", "ssh://kostas@192.168.56.20:2222"]) == 0
    err = capsys.readouterr().err
    assert "ssh_master_restarts: 1" in err
    assert "blocks_applied: 1" in err
