"""Phase 2D orchestrator tests (spec R10).

Scenario loading/validation, the per-script argument check (A5), the
type->script map and injected --target/--duration, the lab guard refusing an
off-segment target or a reachable internet (NAT up), the dry-run manifest built
from the schedule, and the live runner driven with stub I/O (no packets).
"""

import json
import subprocess

import pytest

from ptyxiaki.eval.scenario import (
    REMOTE_AGENT,
    ScenarioError,
    ScenarioRunner,
    benign_command,
    dry_run,
    episode_command,
    lab_guard,
    load_scenario,
    main,
    parse_scenario,
)
from ptyxiaki.eval.timeutil import parse_iso

VALID = {
    "seed": 20261014,
    "benign": {"duration_s": 900, "web_users": 10, "think": [0.5, 2.0], "ssh_every_s": 120},
    "episodes": [
        {"at_s": 120, "type": "PORT_SCAN", "src": "192.168.56.10", "repeat": 3},
        {"at_s": 600, "type": "HTTP_FLOOD", "src": "192.168.56.10", "duration_s": 30,
         "args": {"rate": 200, "keepalive": "on"}},
    ],
}


def test_parse_sorts_and_keeps_fields():
    scenario = parse_scenario(VALID)
    assert scenario.seed == 20261014
    assert [e.attack_type for e in scenario.episodes] == ["PORT_SCAN", "HTTP_FLOOD"]
    assert scenario.episodes[0].repeat == 3
    assert scenario.victim == "192.168.56.20"


def test_episode_command_injects_target_and_duration():
    scenario = parse_scenario(VALID)
    http = scenario.episodes[1]
    argv = episode_command(scenario, http)
    assert argv[0] == REMOTE_AGENT
    assert argv[1] == "http_flood.sh"
    assert "--target" in argv and "192.168.56.20" in argv
    assert argv[argv.index("--duration") + 1] == "30"
    assert argv[argv.index("--rate") + 1] == "200"
    assert argv[argv.index("--keepalive") + 1] == "on"


def test_benign_command():
    scenario = parse_scenario(VALID)
    argv = benign_command(scenario)
    assert argv[1] == "background.sh"
    assert argv[argv.index("--seed") + 1] == "20261014"
    assert argv[argv.index("--web-users") + 1] == "10"


def test_unknown_type_rejected():
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "SLOWLORIS", "src": "192.168.56.10"}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_unknown_arg_rejected():
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "SYN_FLOOD", "src": "192.168.56.10", "args": {"bogus": 1}}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_target_and_duration_not_allowed_in_args():
    for forbidden in ({"target": "192.168.56.99"}, {"duration": 5}):
        bad = {**VALID, "episodes": [{"at_s": 1, "type": "SYN_FLOOD", "src": "192.168.56.10", "args": forbidden}]}
        with pytest.raises(ScenarioError):
            parse_scenario(bad)


def test_out_of_range_arg_rejected():
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "SYN_FLOOD", "src": "192.168.56.10", "args": {"port": 70000}}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_off_segment_src_rejected():
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "SYN_FLOOD", "src": "10.0.0.1"}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_ports_arg_for_port_scan():
    ok = {**VALID, "episodes": [{"at_s": 1, "type": "PORT_SCAN", "src": "192.168.56.10", "args": {"ports": "1-1000"}}]}
    scenario = parse_scenario(ok)
    argv = episode_command(scenario, scenario.episodes[0])
    assert argv[argv.index("--ports") + 1] == "1-1000"
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "PORT_SCAN", "src": "192.168.56.10", "args": {"ports": "0-70000"}}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_path_arg_rejects_traversal():
    bad = {**VALID, "episodes": [{"at_s": 1, "type": "HTTP_FLOOD", "src": "192.168.56.10", "args": {"path": "/../etc"}}]}
    with pytest.raises(ScenarioError):
        parse_scenario(bad)


def test_load_scenario_from_file(tmp_path):
    path = tmp_path / "eval.json"
    path.write_text(json.dumps(VALID), encoding="utf-8")
    scenario = load_scenario(str(path))
    assert len(scenario.episodes) == 2


@pytest.mark.parametrize(
    "victim",
    ["192.168.56.1", "192.168.56.30", "192.168.56.40", "192.168.56.10", "192.168.56.200", "8.8.8.8"],
)
def test_victim_other_than_20_rejected(victim):
    # Same rule as the traffic agent's --target, so the error shows at load.
    with pytest.raises(ScenarioError, match="only target is the Victim 192.168.56.20"):
        parse_scenario({**VALID, "victim": victim})


def test_victim_20_explicit_accepted():
    assert parse_scenario({**VALID, "victim": "192.168.56.20"}).victim == "192.168.56.20"


def test_dry_run_cli_refuses_bad_victim(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({**VALID, "victim": "192.168.56.30"}), encoding="utf-8")
    manifest = tmp_path / "bad.manifest.jsonl"
    with pytest.raises(ScenarioError):
        main([str(path), "bad", "--dry-run", "--manifest", str(manifest)])
    assert not manifest.exists()


def test_lab_guard_refuses_off_segment():
    with pytest.raises(ScenarioError):
        lab_guard(["8.8.8.8"], probe_internet=lambda: False)


def test_lab_guard_refuses_nat_up():
    with pytest.raises(ScenarioError):
        lab_guard(["192.168.56.20"], probe_internet=lambda: True)


def test_lab_guard_passes_isolated():
    lab_guard(["192.168.56.20", "192.168.56.10"], probe_internet=lambda: False)  # no raise


def test_dry_run_manifest_from_schedule():
    scenario = parse_scenario(VALID)
    entries = dry_run(scenario, t0=1000.0)
    assert len(entries) == 2
    port_scan = entries[0]
    assert port_scan.attack_type == "PORT_SCAN"
    assert port_scan.t_start == 1120.0  # t0 + at_s
    assert port_scan.t_end == 1120.0 + 5 * 3  # default 5 s * repeat 3
    http = entries[1]
    assert http.t_start == 1600.0
    assert http.t_end == 1630.0  # duration_s 30 * repeat 1
    # The manifest line is parseable back to the same epochs.
    line = json.loads(port_scan.to_json())
    assert parse_iso(line["t_start"]) == 1120.0


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class _FakeProc:
    """A stub for the spawned benign ssh process.

    `poll()` returns None while the process is "running" and its code once it has
    finished; `wait()` marks it finished and returns the code; `terminate()` also
    marks it finished. Start it `dead=True` to simulate a benign generator that
    exited before the episodes. Start it `ignore_terminate=True` to simulate one
    that does not die on SIGTERM: `terminate()` is a no-op and `wait()` times out,
    so only `kill()` stops it (the terminate->kill path).
    """

    def __init__(self, returncode=0, dead=False, ignore_terminate=False):
        self._rc = returncode
        self.finished = dead
        self.terminated = False
        self.killed = False
        self._ignore_terminate = ignore_terminate

    def poll(self):
        return self._rc if self.finished else None

    def wait(self, timeout=None):
        if not self.finished and self._ignore_terminate:
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=timeout)
        self.finished = True
        return self._rc

    def terminate(self):
        self.terminated = True
        if not self._ignore_terminate:
            self.finished = True

    def kill(self):
        self.killed = True
        self.finished = True

    @property
    def returncode(self):
        return self._rc if self.finished else None


def _runner(scenario, *, clock=None, remote_exec=None, remote_spawn=None, proc=None,
            manifest_path=None, emit=None):
    """Build a ScenarioRunner wired to stub I/O (no packets, no real ssh)."""
    clock = clock or _Clock()
    proc = proc if proc is not None else _FakeProc()
    return ScenarioRunner(
        scenario=scenario,
        name="eval-test",
        attacker_host="kostas@192.168.56.10",
        client_host="kostas@192.168.56.40",
        manifest_path=manifest_path,
        remote_exec=remote_exec or (lambda host, argv, key: 0),
        remote_spawn=remote_spawn or (lambda host, argv, key: proc),
        sleep=clock.sleep,
        now=clock.now,
        confirm=lambda prompt: "",
        emit=emit or (lambda msg: None),
        probe_internet=lambda: False,
    ), clock, proc


def test_live_runner_with_stub_io():
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [{"at_s": 10, "type": "SYN_FLOOD", "src": "192.168.56.10", "duration_s": 5}],
    })
    spawned = []
    attacks = []
    runner, _clock, _proc = _runner(
        scenario,
        remote_spawn=lambda host, argv, key: spawned.append((host, list(argv))) or _FakeProc(),
        remote_exec=lambda host, argv, key: attacks.append((host, list(argv))) or 0,
    )
    # The spawn stub above returns its own proc; capture it for the wait path.
    entries = runner.run()

    # Benign generator spawned (not waited) on the client; attack on the attacker.
    assert spawned[0][0] == "kostas@192.168.56.40"
    assert spawned[0][1][1] == "background.sh"
    assert attacks[0][0] == "kostas@192.168.56.10"
    assert attacks[0][1][1] == "syn_flood.sh"
    assert len(entries) == 1
    # The episode fired at t0 (1000) + at_s (10); measured start recorded.
    assert entries[0].t_start == 1010.0


def test_benign_runs_in_parallel_with_episodes():
    # Regression for the blocking-benign bug: the episode must fire while the
    # benign process is still running, not after it finishes.
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [{"at_s": 10, "type": "SYN_FLOOD", "src": "192.168.56.10", "duration_s": 5}],
    })
    proc = _FakeProc()
    alive_at_episode = []

    def exec_(host, argv, key):
        # The benign generator must still be running when the attack launches.
        alive_at_episode.append(proc.poll() is None)
        return 0

    runner, _clock, _proc = _runner(scenario, proc=proc, remote_exec=exec_)
    runner.run()

    assert alive_at_episode == [True]      # episode fired before benign finished
    assert proc.finished                   # only waited on at the end
    assert not proc.terminated             # clean finish, not a kill


def test_live_runner_refuses_when_nat_up():
    scenario = parse_scenario({"seed": 1, "benign": {"duration_s": 10}, "episodes": []})
    runner = ScenarioRunner(
        scenario=scenario, name="x", attacker_host="a", client_host="b",
        remote_exec=lambda *a: 0, remote_spawn=lambda *a: _FakeProc(),
        sleep=lambda s: None, now=lambda: 0.0,
        confirm=lambda p: "", emit=lambda m: None, probe_internet=lambda: True,
    )
    with pytest.raises(ScenarioError):
        runner.run()


def test_benign_early_death_reported():
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [{"at_s": 10, "type": "SYN_FLOOD", "src": "192.168.56.10", "duration_s": 5}],
    })
    messages = []
    proc = _FakeProc(returncode=3, dead=True)  # benign already dead before the episode
    runner, _clock, _proc = _runner(scenario, proc=proc, emit=messages.append)
    runner.run()

    assert any("exited early with code 3" in m for m in messages)


def test_benign_killed_when_it_ignores_terminate():
    # If the benign generator does not die on SIGTERM, the runner escalates to
    # SIGKILL (terminate -> kill) rather than leaving the local ssh running.
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [{"at_s": 10, "type": "SYN_FLOOD", "src": "192.168.56.10", "duration_s": 5}],
    })
    proc = _FakeProc(ignore_terminate=True)
    runner, _clock, _proc = _runner(scenario, proc=proc)
    runner.run()

    assert proc.terminated     # SIGTERM tried first
    assert proc.killed         # then SIGKILL, because terminate was ignored


def test_manifest_written_incrementally_and_interrupt_records_partial(tmp_path):
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [
            {"at_s": 10, "type": "PORT_SCAN", "src": "192.168.56.10"},
            {"at_s": 20, "type": "SYN_FLOOD", "src": "192.168.56.10", "duration_s": 5},
        ],
    })
    manifest = tmp_path / "eval-test.manifest.jsonl"
    clock = _Clock()
    messages = []
    proc = _FakeProc()
    seen = {"episodes": 0}

    def exec_(host, argv, key):
        script = argv[1]
        if script == "syn_flood.sh":          # the second episode: interrupt mid-run
            clock.t += 3                       # some of its traffic has already gone out
            raise KeyboardInterrupt
        seen["episodes"] += 1
        return 0

    runner, _clock, _proc = _runner(
        scenario, clock=clock, proc=proc, remote_exec=exec_,
        manifest_path=str(manifest), emit=messages.append,
    )
    with pytest.raises(KeyboardInterrupt):
        runner.run()

    lines = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    # First episode completed and was flushed before the interrupt.
    assert lines[0]["attack_type"] == "PORT_SCAN"
    assert "partial" not in lines[0]
    # Second episode was in progress: recorded as a partial, not dropped.
    assert lines[1]["attack_type"] == "SYN_FLOOD"
    assert lines[1]["partial"] is True
    assert parse_iso(lines[1]["t_end"]) - parse_iso(lines[1]["t_start"]) == 3.0
    # An interruption sentinel closes the manifest (the labeller skips it).
    assert lines[2]["interrupted"] is True
    # The benign process was stopped and the operator was warned to check it.
    assert proc.terminated
    assert any("pgrep -af background.sh" in m for m in messages)


def test_interrupt_before_any_episode_writes_only_sentinel(tmp_path):
    scenario = parse_scenario({
        "seed": 1,
        "benign": {"duration_s": 300},
        "episodes": [{"at_s": 10, "type": "PORT_SCAN", "src": "192.168.56.10"}],
    })
    manifest = tmp_path / "m.jsonl"

    def sleep_raise(seconds):
        raise KeyboardInterrupt  # interrupted while waiting for the first episode

    runner, _clock, proc = _runner(scenario, manifest_path=str(manifest))
    runner.sleep = sleep_raise
    with pytest.raises(KeyboardInterrupt):
        runner.run()

    lines = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1 and lines[0]["interrupted"] is True  # no partial episode
    assert proc.terminated
