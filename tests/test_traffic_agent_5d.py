"""Phase 5D: the traffic agent and realistic.sh (spec N1, code layout).

The wrapper accepts realistic.sh with its own flags only, a source address flag only from the benign pool
192.168.56.41-.51, and --target only the Victim. It runs from a copy next to stub scripts that print their
arguments, as in tests/test_traffic_agent.py (which is unchanged). Needs a real bash.
"""

import os
import stat
import subprocess
from pathlib import Path

import pytest
from test_traffic_agent import BASH

REPO = Path(__file__).resolve().parents[1]
WRAPPER = REPO / "scripts" / "eval" / "ptyxiaki-traffic-agent"
V = "--target 192.168.56.20"

pytestmark = pytest.mark.skipif(BASH is None, reason="needs a real bash (Git Bash on Windows)")


@pytest.fixture
def tree(tmp_path):
    for name in ("eval", "attacks", "benign"):
        (tmp_path / name).mkdir()
    wrapper = tmp_path / "eval" / "ptyxiaki-traffic-agent"
    wrapper.write_bytes(WRAPPER.read_bytes())
    stub = '#!/usr/bin/env bash\necho "RAN $(basename "$0") $*"\n'
    for path in (tmp_path / "benign" / "realistic.sh", tmp_path / "benign" / "background.sh",
                 tmp_path / "attacks" / "http_flood.sh", tmp_path / "attacks" / "benign_ssh.sh"):
        path.write_text(stub, encoding="utf-8", newline="\n")
    for path in [wrapper, *(tmp_path / "attacks").iterdir(), *(tmp_path / "benign").iterdir()]:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


def run_agent(wrapper: Path, request: str) -> subprocess.CompletedProcess:
    return subprocess.run([BASH, wrapper.as_posix()], env={**os.environ, "SSH_ORIGINAL_COMMAND": request},
                          capture_output=True, text=True, timeout=30, check=False)


EVERY_FLAG = (f"{V} --duration 1800 --seed 20261124 --only browse,monitor,udp,f1,f2,b1,b2 "
              "--f1-at 300 --f1-len 120 --f1-users 6 --f2-at 480 --f2-len 60 --f2-users 20 "
              "--crowd-think-min 0.2 --crowd-think-max 1.0 --b1-at 660 --b1-files 6 --b2-at 840 --b2-files 12 "
              "--monitor-ssh-every 10 --monitor-http-every 2 --dns-rate-min 0.2 --dns-rate-max 2 "
              "--dns-burst-min 20 --dns-burst-max 50 --ntp-min 16 --ntp-max 64 "
              "--proxy-src 192.168.56.49 --backup-src 192.168.56.50 --monitor-src 192.168.56.51")


def test_realistic_with_every_flag_runs(tree):
    result = run_agent(tree, f"ptyxiaki-traffic-agent realistic.sh {EVERY_FLAG}")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"RAN realistic.sh {EVERY_FLAG}"


@pytest.mark.parametrize("address", [f"192.168.56.{n}" for n in range(41, 52)])
def test_every_pool_address_is_accepted_as_a_source(tree, address):
    result = run_agent(tree, f"realistic.sh {V} --monitor-src {address}")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("flag", ["--proxy-src", "--backup-src", "--monitor-src"])
@pytest.mark.parametrize("address", [
    "192.168.56.40",  # the client's own address sends nothing in eval-04
    "192.168.56.10",  # the Attacker
    "192.168.56.20",  # the Victim
    "192.168.56.30",  # the Defender
    "192.168.56.1",  # the Windows host
    "192.168.56.52",  # just past the pool
    "192.168.56.4",  # a prefix of .41
    "192.168.56.410",  # .41 with a digit more
    "192.168.56.041",
    "10.0.0.41",
    "192.168.56.41,192.168.56.42",
])
def test_a_source_outside_the_pool_is_refused(tree, flag, address):
    result = run_agent(tree, f"realistic.sh {V} {flag} {address}")
    assert result.returncode == 2 and "is not in the benign pool" in result.stderr, result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("target", ["192.168.56.40", "192.168.56.41", "192.168.56.200", "8.8.8.8"])
def test_realistic_target_is_the_victim_only(tree, target):
    result = run_agent(tree, f"realistic.sh --target {target}")
    assert result.returncode == 2 and "is not the Victim 192.168.56.20" in result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("request_", [
    f"realistic.sh {V} --rate 100",  # a flag of another script
    f"realistic.sh {V} --web-users 5",
    f"realistic.sh {V} --wordlist /etc/passwd",
    f"realistic.sh {V} --print-plan 1",  # local only
    f"realistic.sh {V} --src 192.168.56.41",
    f"realistic.sh {V} --heavy-from 10",
])
def test_realistic_refuses_any_other_flag(tree, request_):
    result = run_agent(tree, request_)
    assert result.returncode == 2 and "refusing" in result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("request_", [
    f"realistic.sh {V} --b2-files 13",
    f"realistic.sh {V} --f2-users 101",
    f"realistic.sh {V} --f1-len 0",
    f"realistic.sh {V} --dns-burst-max 501",
    f"realistic.sh {V} --ntp-min 0",
    f"realistic.sh {V} --crowd-think-min -1",
    f"realistic.sh {V} --dns-rate-max 1e3",
    f"realistic.sh {V} --only browse,ssh",
    f"realistic.sh {V} --only browse;id",
    f"realistic.sh {V} --only ,browse",
    f"realistic.sh {V} --duration 0",
    f"realistic.sh {V} --seed x",
])
def test_realistic_values_out_of_range_are_refused(tree, request_):
    result = run_agent(tree, request_)
    assert result.returncode == 2 and "refusing" in result.stderr
    assert "RAN" not in result.stdout


@pytest.mark.parametrize("request_", [
    f"background.sh {V} --proxy-src 192.168.56.49",
    f"http_flood.sh {V} --monitor-src 192.168.56.51",
    f"benign_ssh.sh {V} --b1-files 3",
    f"background.sh {V} --only browse",
])
def test_the_new_flags_are_refused_for_other_scripts(tree, request_):
    result = run_agent(tree, request_)
    assert result.returncode == 2 and "is not allowed" in result.stderr
    assert "RAN" not in result.stdout


def test_the_other_scripts_are_unchanged(tree):
    for request_ in (f"background.sh {V} --seed 7 --web-users 10", f"http_flood.sh {V} --rate 50"):
        result = run_agent(tree, request_)
        assert result.returncode == 0 and result.stdout.strip() == f"RAN {request_}", result.stderr
