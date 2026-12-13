"""Runners: the commands they build and how they turn failures into MitigationError.

subprocess.run is replaced throughout: nothing here runs ssh or the agent.
"""

import shlex
import subprocess

import pytest

from ptyxiaki.mitigate import runner as runner_module
from ptyxiaki.mitigate.runner import (
    DryRunRunner,
    LocalRunner,
    MitigationError,
    MitigationRefused,
    SshRunner,
    parse_ssh_target,
    runner_from_target,
)


class FakeRun:
    def __init__(self, returncode=0, stdout="", stderr="", raises=None):
        self.returncode, self.stdout, self.stderr, self.raises = returncode, stdout, stderr, raises
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


@pytest.fixture
def fake_run(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(runner_module.subprocess, "run", fake)
    return fake


def test_ssh_runner_sends_only_the_agent_command_words(fake_run):
    ssh = SshRunner(
        "kostas", "192.168.56.20", key="/home/kostas/.ssh/id_ed25519", known_hosts="/home/kostas/.ssh/known_hosts"
    )

    ssh.run(["block", "192.168.56.10", "300"])

    argv, kwargs = fake_run.calls[-1]
    assert argv[0] == "ssh"
    assert argv[-5:] == ["kostas@192.168.56.20", "--", "block", "192.168.56.10", "300"]
    assert "nft" not in argv and "sudo" not in argv
    joined = " ".join(argv)
    for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ControlMaster=no",
                   "UserKnownHostsFile=/home/kostas/.ssh/known_hosts", "IdentitiesOnly=yes"):
        assert option in joined
    assert argv[argv.index("-i") + 1] == "/home/kostas/.ssh/id_ed25519"
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["timeout"] > 0


def test_known_hosts_defaults_to_the_keys_directory_not_roots():
    argv = SshRunner("kostas", "192.168.56.20", key="/home/kostas/.ssh/ptyxiaki_fw").argv(["status"])

    known = next(a for a in argv if a.startswith("UserKnownHostsFile="))
    assert known.replace("\\", "/") == "UserKnownHostsFile=/home/kostas/.ssh/known_hosts"


def test_ssh_quotes_each_word_so_the_agent_splits_it_back_the_same():
    words = SshRunner("kostas", "192.168.56.20").argv(["block", "a b;c", "300"])[-3:]

    assert shlex.split(" ".join(words)) == ["block", "a b;c", "300"]


def test_ssh_runner_opens_one_master_and_reuses_its_socket(fake_run):
    ssh = SshRunner("kostas", "192.168.56.20")
    ssh.open()
    ssh.run(["status"])

    master_argv, master_kwargs = fake_run.calls[0]
    assert "ControlMaster=yes" in master_argv and "-N" in master_argv and "-f" in master_argv
    assert master_kwargs["stdout"] is subprocess.DEVNULL
    control = next(a for a in master_argv if a.startswith("ControlPath="))
    assert control in fake_run.calls[1][0]

    ssh.close()
    assert "-O" in fake_run.calls[-1][0]


def test_a_failed_master_is_not_fatal(fake_run, caplog):
    fake_run.returncode = 255
    ssh = SshRunner("kostas", "192.168.56.20")
    ssh.open()

    assert "full ssh handshake" in caplog.text
    ssh.close()


@pytest.mark.parametrize(
    "fake, message",
    [
        (FakeRun(returncode=1, stderr="nft exited 1: Error: No such file or directory"), "No such file"),
        (FakeRun(returncode=255, stderr="Permission denied (publickey)."), "Permission denied"),
        (FakeRun(raises=subprocess.TimeoutExpired("ssh", 10)), "timed out"),
        (FakeRun(raises=FileNotFoundError("ssh")), "not found"),
    ],
)
def test_failures_become_mitigation_errors(monkeypatch, fake, message):
    monkeypatch.setattr(runner_module.subprocess, "run", fake)

    with pytest.raises(MitigationError, match=message):
        LocalRunner().run(["status"])


def test_an_agent_refusal_is_a_mitigation_refused(monkeypatch):
    monkeypatch.setattr(runner_module.subprocess, "run", FakeRun(returncode=2, stderr="refused: protected host"))

    with pytest.raises(MitigationRefused):
        LocalRunner().run(["block", "192.168.56.20", "300"])


def test_local_runner_runs_the_same_agent(fake_run):
    LocalRunner().run(["unblock", "192.168.56.10"])

    assert fake_run.calls[-1][0] == ["/usr/local/bin/ptyxiaki-fw-agent", "unblock", "192.168.56.10"]


def test_dry_run_executes_nothing(fake_run):
    dry = DryRunRunner()
    dry.run(["setup"])

    assert dry.commands == [["setup"]]
    assert fake_run.calls == []


def test_parse_ssh_target():
    assert parse_ssh_target("ssh://kostas@192.168.56.20") == ("kostas", "192.168.56.20", None)
    assert parse_ssh_target("ssh://kostas@victim:2222") == ("kostas", "victim", 2222)


@pytest.mark.parametrize(
    "target",
    ["ssh://192.168.56.20", "ssh://@host", "ssh://kostas@", "ssh://-oProxyCommand=x@host",
     "ssh://kostas@-oProxyCommand=x", "ssh://kostas@host:0", "ssh://kostas@host:abc", "ssh://kostas@host:２２"],
)
def test_parse_ssh_target_rejects_malformed_and_option_like_values(target):
    with pytest.raises(ValueError):
        parse_ssh_target(target)


def test_runner_from_target_picks_the_implementation(fake_run):
    assert isinstance(runner_from_target("local"), LocalRunner)
    assert isinstance(runner_from_target("dry-run"), DryRunRunner)
    ssh = runner_from_target("ssh://kostas@192.168.56.20")
    assert isinstance(ssh, SshRunner)
    ssh.close()
    with pytest.raises(ValueError):
        runner_from_target("telnet://x")


class ScriptedSsh:
    """Answers ssh by kind of call: the master (-N -f), a check (-O check) or a command."""

    def __init__(self, master=(0,), check=(0,)):
        self.master, self.check = list(master), list(check)
        self.calls = []

    def __call__(self, argv, **kwargs):
        if "-N" in argv:
            kind, code = "master", self.master.pop(0) if self.master else 0
        elif "check" in argv:
            kind, code = "check", self.check.pop(0) if self.check else 0
        elif "exit" in argv:
            kind, code = "exit", 0
        else:
            kind, code = "command", 0
        self.calls.append(kind)
        return subprocess.CompletedProcess(argv, code, "", "")


def test_a_live_master_is_checked_and_reused(monkeypatch):
    fake = ScriptedSsh()
    monkeypatch.setattr(runner_module.subprocess, "run", fake)
    ssh = SshRunner("kostas", "192.168.56.20", port=2222)
    ssh.open()
    ssh.run(["status"])

    assert fake.calls == ["master", "check", "command"]
    assert ssh.stats == {"ssh_master_restarts": 0}
    ssh.close()


def test_a_dead_master_is_reopened_once_and_counted(monkeypatch, caplog):
    fake = ScriptedSsh(check=[255, 0])
    monkeypatch.setattr(runner_module.subprocess, "run", fake)
    ssh = SshRunner("kostas", "192.168.56.20", port=2222)
    ssh.open()
    ssh.run(["block", "192.168.56.10", "300"])
    ssh.run(["status"])

    assert fake.calls == ["master", "check", "master", "command", "check", "command"]
    assert ssh.stats["ssh_master_restarts"] == 1
    assert "is gone: re-opening it" in caplog.text
    ssh.close()


def test_a_master_that_cannot_be_reopened_falls_back_to_direct_calls(monkeypatch, caplog):
    fake = ScriptedSsh(master=[0, 255], check=[255])
    monkeypatch.setattr(runner_module.subprocess, "run", fake)
    ssh = SshRunner("kostas", "192.168.56.20")
    ssh.open()
    ssh.run(["status"])
    ssh.run(["status"])

    # One restart attempt, then no more checks: every call connects on its own.
    assert fake.calls == ["master", "check", "master", "command", "command"]
    assert ssh.stats["ssh_master_restarts"] == 1
    assert "could not re-open" in caplog.text
    ssh.close()


def test_no_master_means_no_check(monkeypatch):
    fake = ScriptedSsh(master=[255])
    monkeypatch.setattr(runner_module.subprocess, "run", fake)
    ssh = SshRunner("kostas", "192.168.56.20")
    ssh.open()
    ssh.run(["status"])

    assert fake.calls == ["master", "command"]
    assert ssh.stats["ssh_master_restarts"] == 0
    ssh.close()
