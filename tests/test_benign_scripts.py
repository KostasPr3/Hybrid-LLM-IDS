"""Phase 4A, eval-03 part K: the heavier benign part of background.sh, benign_ssh.sh --wrong, hydra -I.

The real scripts run in a temporary copy of the tree, with `lab_guard` and
`require_cmd` switched off and stub commands first on PATH: `sleep` and
`timeout` record and return at once, `sshpass` and `hydra` record their
arguments, `ping` does nothing, and `lib_web.sh`'s `web_run` only records its
users and duration. So no packet is sent, nothing waits, and the log shows what
each stream would have done. Needs a real bash (Git Bash on Windows).
"""

import json
import re
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from test_traffic_agent import BASH

REPO = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(BASH is None, reason="needs a real bash (Git Bash on Windows)")

STUBS = {
    "sleep": 'echo "SLEEP $1" >> "$LOG"\n',
    "timeout": 'shift\nexec "$@"\n',
    "ping": "exit 0\n",
    "sshpass": 'echo "SSHPASS $2" >> "$LOG"\nexit 1\n',
    "hydra": 'echo "HYDRA $*" >> "$LOG"\n',
}


def _executable(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def tree(tmp_path):
    attacks, benign, bin_ = tmp_path / "attacks", tmp_path / "benign", tmp_path / "bin"
    for directory in (attacks, benign, bin_):
        directory.mkdir()
    shutil.copytree(REPO / "scripts" / "attacks" / "wordlists", attacks / "wordlists")
    common = (REPO / "scripts" / "attacks" / "common.sh").read_text(encoding="utf-8")
    (attacks / "common.sh").write_text(common + "\nlab_guard() { :; }\nrequire_cmd() { :; }\n",
                                       encoding="utf-8", newline="\n")
    for name in ("benign_ssh.sh", "ssh_bruteforce.sh"):
        _executable(attacks / name, (REPO / "scripts" / "attacks" / name).read_text(encoding="utf-8")
                    .split("\n", 1)[1])
    _executable(benign / "background.sh", (REPO / "scripts" / "benign" / "background.sh").read_text(encoding="utf-8")
                .split("\n", 1)[1])
    (benign / "lib_web.sh").write_text('web_run() { echo "WEB users=$4 duration=$5" >> "$LOG"; }\n',
                                       encoding="utf-8", newline="\n")
    for name, body in STUBS.items():
        _executable(bin_ / name, body)
    return tmp_path


def _run(tree: Path, script: str, *args: str) -> tuple[subprocess.CompletedProcess, list[str]]:
    log = tree / "log.txt"
    log.write_text("", encoding="utf-8")
    env = {**os.environ, "LOG": log.as_posix(), "PATH": f"{(tree / 'bin').as_posix()}:{os.environ.get('PATH', '')}"}
    command = f'export PATH="{(tree / "bin").as_posix()}:$PATH"; "{(tree / script).as_posix()}" "$@"'
    result = subprocess.run([BASH, "-c", command, "x", *args], env=env, capture_output=True, text=True, timeout=60,
                            check=False)
    return result, log.read_text(encoding="utf-8").splitlines()


def _with_stub_ssh(tree: Path) -> None:
    """background.sh calls benign_ssh.sh: replace it by a stub that records its arguments."""
    _executable(tree / "attacks" / "benign_ssh.sh", 'echo "SSH $*" >> "$LOG"\n')


def test_background_without_heavy_is_unchanged(tree):
    _with_stub_ssh(tree)
    result, log = _run(tree, "benign/background.sh", "--duration", "2")
    assert result.returncode == 0, result.stderr
    ssh = [line for line in log if line.startswith("SSH")]
    assert ssh and all("--wrong" not in line for line in ssh)
    assert {line for line in log if line.startswith("SLEEP")} == {"SLEEP 120"}  # the SSH stream's own period
    assert [line for line in log if line.startswith("WEB")] == ["WEB users=10 duration=2"]


def test_background_heavy_part(tree):
    _with_stub_ssh(tree)
    result, log = _run(tree, "benign/background.sh", "--duration", "3", "--heavy-from", "1",
                       "--heavy-burst-users", "6", "--heavy-burst-len", "1", "--heavy-burst-every", "2",
                       "--heavy-ssh-every", "75", "--heavy-ssh-wrong", "5")
    assert result.returncode == 0, result.stderr
    ssh = [line for line in log if line.startswith("SSH")]
    assert "--wrong" not in ssh[0]  # before the heavier part: the eval-01/02 pattern
    assert any(line.endswith("--wrong 5") for line in ssh)  # in it: 5 wrong passwords
    first_heavy = next(i for i, line in enumerate(ssh) if "--wrong" in line)
    assert all(line.endswith("--wrong 5") for line in ssh[first_heavy:])
    sleeps = {line for line in log if line.startswith("SLEEP")}
    # Before the part: the wait to its start, never under 65 s; in it: 75 s.
    assert "SLEEP 65" in sleeps and "SLEEP 75" in sleeps and "SLEEP 120" not in sleeps
    web = [line for line in log if line.startswith("WEB")]
    assert sorted(web) == ["WEB users=10 duration=3", "WEB users=6 duration=1"]  # one burst fits in [1, 3]
    assert "heavier part from 1s" in result.stderr


@pytest.mark.parametrize("args, message", [
    (("--heavy-burst-len", "40", "--heavy-burst-every", "40"), "must be <"),
    (("--heavy-ssh-wrong", "6"), "--heavy-ssh-wrong"),
    (("--heavy-burst-users", "101"), "--heavy-burst-users"),
])
def test_background_refuses_bad_heavy_flags(tree, args, message):
    _with_stub_ssh(tree)
    result, log = _run(tree, "benign/background.sh", "--duration", "900", "--heavy-from", "745", *args)
    assert result.returncode != 0 and message in result.stderr
    assert log == []  # refused before any stream started


def test_background_heavy_from_must_be_inside_the_duration(tree):
    _with_stub_ssh(tree)
    result, _ = _run(tree, "benign/background.sh", "--duration", "900", "--heavy-from", "900")
    assert result.returncode != 0 and "--heavy-from" in result.stderr


@pytest.mark.parametrize("wrong, expected", [(None, 3), ("5", 5), ("0", 0)])
def test_benign_ssh_wrong_passwords(tree, wrong, expected):
    args = ("--wrong", wrong) if wrong is not None else ()
    result, log = _run(tree, "attacks/benign_ssh.sh", *args)
    assert result.returncode == 0, result.stderr
    passwords = [line.split(" ", 1)[1] for line in log if line.startswith("SSHPASS")]
    real = (REPO / "scripts" / "attacks" / "wordlists" / "ssh_small.txt").read_text(encoding="utf-8").splitlines()[199]
    # N wrong, the right one, then the scp with the right one: N + 2 connections to port 22.
    assert passwords == [f"benign-wrong-{i}" for i in range(1, expected + 1)] + [real, real]


def test_benign_ssh_refuses_more_than_five_wrong(tree):
    result, log = _run(tree, "attacks/benign_ssh.sh", "--wrong", "6")
    assert result.returncode != 0 and "--wrong" in result.stderr and log == []


def test_ssh_bruteforce_ignores_an_old_restore_file(tree):
    result, log = _run(tree, "attacks/ssh_bruteforce.sh", "--tasks", "1", "--duration", "5")
    assert result.returncode == 0, result.stderr
    hydra = [line.split() for line in log if line.startswith("HYDRA")]
    assert len(hydra) == 1
    argv = hydra[0][1:]
    assert argv[:3] == ["-I", "-l", "ptyxtest"] and argv[4].endswith("/attacks/wordlists/ssh_small.txt")
    assert argv[5:] == ["-t", "1", "-s", "22", "192.168.56.20", "ssh"]


def test_web_run_reports_a_failed_curl_with_its_time(tmp_path):
    """lib_web.sh: a curl failure goes to stderr with its UTC time (technical check of eval-03, H10)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "log.txt"
    log.write_text("", encoding="utf-8")
    _executable(bin_ / "curl", 'echo CURL >> "$LOG"\nexit 28\n')
    _executable(bin_ / "sleep", "exit 0\n")
    # The stub dir goes on PATH through the environment, as in `_run`: on Windows an `export PATH="C:/...:$PATH"`
    # inside bash splits at the drive letter's colon, so the real curl ran (and reached the Victim when it was up).
    env = {**os.environ, "LOG": log.as_posix(), "PATH": f"{bin_.as_posix()}:{os.environ.get('PATH', '')}"}
    command = (f'source "{(REPO / "scripts/attacks/common.sh").as_posix()}"; '
               f'source "{(REPO / "scripts/benign/lib_web.sh").as_posix()}"; web_run 192.168.56.20 80 /lab/ 1 1 0 0')
    result = subprocess.run([BASH, "-c", command], env=env, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr
    assert "CURL" in log.read_text(encoding="utf-8").splitlines()  # the stub ran, not the real curl
    assert re.search(r"curl failed \(exit 28\) at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d: http://192\.168\.56\.20:80/lab/",
                     result.stderr)


# --- the technical check of part K (offline, on the eval-03 JSONL and its manifest) ------------------

def _feasibility():
    import importlib.util

    spec = importlib.util.spec_from_file_location("feasibility_k", REPO / "scripts" / "hybrid" / "feasibility_k.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _window(src, http_requests, ssh, start=800):
    """A window [start, start + 2) seconds after 2026-10-30T00:00:00Z (part K is [745, 900) below)."""
    return {"src_ip": src, "ts": f"2026-10-30T00:{start // 60:02d}:{start % 60:02d}Z",
            "window_end": f"2026-10-30T00:{(start + 2) // 60:02d}:{(start + 2) % 60:02d}Z",
            "features": {"window_seconds": 2.0, "http_requests": http_requests,
                         "recent_completed_conns_per_port": {"22": ssh}}}


def _feasibility_inputs(tmp_path, records, parts=(("S", 0, 290), ("M", 290, 745), ("K", 745, 900))):
    def iso(s):
        return f"2026-10-30T00:{s // 60:02d}:{s % 60:02d}Z"

    jsonl, manifest = tmp_path / "eval-03.jsonl", tmp_path / "eval-03.manifest.jsonl"
    jsonl.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    manifest.write_text("".join(json.dumps({"part": name, "t_start": iso(a), "t_end": iso(b)}) + "\n"
                                for name, a, b in parts), encoding="utf-8")
    return [str(jsonl), str(manifest)]


@pytest.mark.parametrize("peak_requests, peak_ssh, passed", [
    (130, 7, True),    # 65 req/s, 7 connections
    (150, 7, False),   # 75 req/s: over the busy profile
    (100, 5, False),   # 50 req/s: the client does not get near it
    (130, 9, False),   # SSH reaches the threshold
])
def test_feasibility_verdict(tmp_path, peak_requests, peak_ssh, passed):
    records = [_window("192.168.56.40", 80, 0), _window("192.168.56.40", peak_requests, peak_ssh, 850),
               _window("192.168.56.10", 400, 20),        # another source is ignored
               _window("192.168.56.40", 400, 20, 600)]   # the client outside part K is ignored
    assert _feasibility().main(_feasibility_inputs(tmp_path, records)) == (0 if passed else 1)


def test_feasibility_needs_the_part_in_the_manifest(tmp_path, capsys):
    args = _feasibility_inputs(tmp_path, [_window("192.168.56.40", 130, 7)], parts=(("S", 0, 900),))
    assert _feasibility().main(args) == 2
    assert "no part 'K'" in capsys.readouterr().err


def test_feasibility_without_client_windows_in_the_part_fails(tmp_path, capsys):
    args = _feasibility_inputs(tmp_path, [_window("192.168.56.40", 130, 7, 600)])
    assert _feasibility().main(args) == 1
    assert "no window of 192.168.56.40 in part K" in capsys.readouterr().out
