"""The traffic-agent wrapper aims every script at the Victim only (spec A1).

`scripts/eval/ptyxiaki-traffic-agent` is the forced command the Defender's
per-destination keys are bound to. Its `--target` accepts exactly
192.168.56.20: the Windows host .1, the Defender .30, the client .40, the
Attacker .10 and anything off the lab are refused, for every allow-listed
script.

The wrapper runs from a copy in a temporary tree whose `attacks/` and
`benign/` hold stub scripts that only print their arguments, so a test never
starts real traffic and never reaches sudo (a refused target dies before the
exec). Needs a real bash; skipped when only the WSL launcher is on PATH.
"""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
WRAPPER = REPO / "scripts" / "eval" / "ptyxiaki-traffic-agent"

ATTACK_SCRIPTS = (
    "port_scan.sh",
    "syn_flood.sh",
    "udp_flood.sh",
    "icmp_flood.sh",
    "http_flood.sh",
    "ssh_bruteforce.sh",
    "benign_web.sh",
    "benign_ssh.sh",
)
BENIGN_SCRIPTS = ("background.sh",)
ALL_SCRIPTS = ATTACK_SCRIPTS + BENIGN_SCRIPTS
# Scripts the wrapper runs through sudo; an accepted call would exec sudo, so
# the acceptance tests use the unprivileged ones only.
ROOT_SCRIPTS = {"port_scan.sh", "syn_flood.sh", "udp_flood.sh", "icmp_flood.sh"}

REFUSED_TARGETS = (
    "192.168.56.1",  # the Windows host
    "192.168.56.30",  # the Defender
    "192.168.56.40",  # the benign client
    "192.168.56.10",  # the Attacker
    "192.168.56.200",  # a prefix match of .20 must not pass
    "192.168.56.2",
    "8.8.8.8",  # off the lab
    "10.0.0.20",
)


def _find_bash() -> str | None:
    """A bash that can run the wrapper, never the System32 WSL launcher."""
    candidates = [shutil.which("bash"), r"C:\Program Files\Git\usr\bin\bash.exe", r"C:\Program Files\Git\bin\bash.exe"]
    for candidate in candidates:
        if not candidate or not os.path.exists(candidate):
            continue
        if "system32" in candidate.lower():
            continue
        return candidate
    return None


BASH = _find_bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="needs a real bash (Git Bash on Windows)")


@pytest.fixture
def tree(tmp_path):
    """A copy of the wrapper next to stub attacks/ and benign/ directories."""
    (tmp_path / "eval").mkdir()
    (tmp_path / "attacks").mkdir()
    (tmp_path / "benign").mkdir()
    wrapper = tmp_path / "eval" / "ptyxiaki-traffic-agent"
    wrapper.write_bytes(WRAPPER.read_bytes())
    stub = '#!/usr/bin/env bash\necho "RAN $(basename "$0") $*"\n'
    for name in ATTACK_SCRIPTS:
        (tmp_path / "attacks" / name).write_text(stub, encoding="utf-8", newline="\n")
    for name in BENIGN_SCRIPTS:
        (tmp_path / "benign" / name).write_text(stub, encoding="utf-8", newline="\n")
    for path in [wrapper, *(tmp_path / "attacks").iterdir(), *(tmp_path / "benign").iterdir()]:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


def run_agent(wrapper: Path, request: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "SSH_ORIGINAL_COMMAND": request}
    return subprocess.run(
        [BASH, wrapper.as_posix()],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@pytest.mark.parametrize("script", ALL_SCRIPTS)
@pytest.mark.parametrize("target", REFUSED_TARGETS)
def test_any_target_but_the_victim_is_refused(tree, script, target):
    result = run_agent(tree, f"{script} --target {target}")
    assert result.returncode == 2, result.stderr
    assert "refusing" in result.stderr
    assert "is not the Victim 192.168.56.20" in result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("script", [s for s in ALL_SCRIPTS if s not in ROOT_SCRIPTS])
def test_the_victim_is_accepted(tree, script):
    result = run_agent(tree, f"{script} --target 192.168.56.20")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"RAN {script} --target 192.168.56.20"


def test_refused_target_later_in_the_arguments(tree):
    # The check is per flag, not only on the first one.
    result = run_agent(tree, "http_flood.sh --rate 50 --target 192.168.56.30")
    assert result.returncode == 2
    assert "RAN" not in result.stdout


def test_leading_program_name_is_dropped(tree):
    # The orchestrator sends "ptyxiaki-traffic-agent <script> ..." as the command.
    ok = run_agent(tree, "ptyxiaki-traffic-agent background.sh --target 192.168.56.20 --seed 7")
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() == "RAN background.sh --target 192.168.56.20 --seed 7"

    refused = run_agent(tree, "ptyxiaki-traffic-agent background.sh --target 192.168.56.40")
    assert refused.returncode == 2


# --- Phase 4A, eval-03 part K: the new flags, each only for its own script ------------------------

HEAVY = "--heavy-from 745 --heavy-burst-users 6 --heavy-burst-len 20 --heavy-burst-every 40 " \
        "--heavy-ssh-every 75 --heavy-ssh-wrong 5"


def test_the_heavy_flags_pass_for_background(tree):
    request = f"background.sh --target 192.168.56.20 --duration 900 {HEAVY}"
    result = run_agent(tree, request)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"RAN {request}"


def test_wrong_passes_for_benign_ssh(tree):
    result = run_agent(tree, "benign_ssh.sh --target 192.168.56.20 --wrong 5")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "RAN benign_ssh.sh --target 192.168.56.20 --wrong 5"


@pytest.mark.parametrize("request_", [
    "http_flood.sh --target 192.168.56.20 --heavy-from 10",
    "ssh_bruteforce.sh --target 192.168.56.20 --wrong 2",
    "background.sh --target 192.168.56.20 --wrong 2",
    "benign_ssh.sh --target 192.168.56.20 --heavy-ssh-wrong 2",
])
def test_a_new_flag_on_another_script_is_refused(tree, request_):
    result = run_agent(tree, request_)
    assert result.returncode == 2 and "is not allowed" in result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("request_", [
    "benign_ssh.sh --target 192.168.56.20 --wrong 6",
    "background.sh --target 192.168.56.20 --heavy-ssh-wrong 9",
    "background.sh --target 192.168.56.20 --heavy-from 0",
    "background.sh --target 192.168.56.20 --heavy-burst-users 101",
    "background.sh --target 192.168.56.20 --heavy-burst-len 4000",
    "background.sh --target 192.168.56.20 --heavy-ssh-every x",
])
def test_a_new_flag_out_of_range_is_refused(tree, request_):
    result = run_agent(tree, request_)
    assert result.returncode == 2 and "refusing" in result.stderr
    assert "RAN" not in result.stdout
