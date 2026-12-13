"""Phase 5D: scripts/benign/realistic.sh, its helper, and the Victim files (spec N1, N3, N4, N8).

realistic.sh runs from a copy of the tree with `lab_guard` switched off and stub commands first on PATH:
`curl`, `scp`, `ip` and the Python helper record what they would do, so no packet is sent. The helper's
pure parts (plan, DNS and NTP packets, the address checks) and its TCP check run here directly, the TCP
check against a listening socket on 127.0.0.1. Needs a real bash for the script tests.
"""

import importlib.util
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from test_traffic_agent import BASH

from ptyxiaki.eval import scenario as sc

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "benign" / "realistic.sh"
POOL = [f"192.168.56.{n}" for n in range(41, 52)]
needs_bash = pytest.mark.skipif(BASH is None, reason="needs a real bash (Git Bash on Windows)")


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = _load(REPO / "scripts" / "benign" / "realistic_helper.py", "realistic_helper")


def _executable(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def tree(tmp_path):
    attacks, benign, bin_, home = (tmp_path / n for n in ("attacks", "benign", "bin", "home"))
    for directory in (attacks, benign, bin_, home / ".ssh"):
        directory.mkdir(parents=True)
    (home / ".ssh" / "ptyxiaki-backup").write_text("stub key\n", encoding="utf-8")
    common = (REPO / "scripts" / "attacks" / "common.sh").read_text(encoding="utf-8")
    (attacks / "common.sh").write_text(common + "\nlab_guard() { echo \"GUARD $1\" >> \"$LOG\"; }\n",
                                       encoding="utf-8", newline="\n")
    shutil.copy(REPO / "scripts" / "benign" / "lib_web.sh", benign / "lib_web.sh")
    shutil.copy(REPO / "scripts" / "benign" / "lib_deadline.sh", benign / "lib_deadline.sh")
    shutil.copy(REPO / "scripts" / "benign" / "realistic_helper.py", benign / "realistic_helper.py")
    _executable(benign / "realistic.sh", SCRIPT.read_text(encoding="utf-8").split("\n", 1)[1])
    python = Path(sys.executable).as_posix()
    # The helper's `plan` runs for real; every stream only records its arguments.
    _executable(bin_ / "pyhelper", f'if [[ "$2" == plan ]]; then exec "{python}" "$@"; fi\n'
                                   'echo "PY ${*:2}" >> "$LOG"\n')
    _executable(bin_ / "curl", 'echo "CURL $*" >> "$LOG"\n')
    _executable(bin_ / "scp", 'echo "SCP $*" >> "$LOG"\n')
    _executable(bin_ / "ip", "".join(f'echo "3: enp0s8    inet {a}/24 scope global enp0s8"\n' for a in
                                     ["192.168.56.40", *POOL]))
    return tmp_path


def _bash_path(path: Path) -> str:
    """A path a PATH entry can hold: Git Bash reads `C:/x:...` as the two entries `C` and `/x`."""
    text = path.as_posix()
    return f"/{text[0].lower()}{text[2:]}" if len(text) > 1 and text[1] == ":" else text


def run(tree: Path, *args: str, timeout: int = 60) -> tuple[subprocess.CompletedProcess, list[str]]:
    log = tree / "log.txt"
    log.write_text("", encoding="utf-8")
    env = {**os.environ, "LOG": log.as_posix(), "HOME": (tree / "home").as_posix(),
           "PYTHON": (tree / "bin" / "pyhelper").as_posix()}
    command = f'export PATH="{_bash_path(tree / "bin")}:$PATH"; "{(tree / "benign" / "realistic.sh").as_posix()}" "$@"'
    # Files, not pipes: on Windows a background child that outlives a timeout would keep a pipe open and hang
    # the test run.
    out, err = tree / "stdout.txt", tree / "stderr.txt"
    with open(out, "w", encoding="utf-8") as stdout, open(err, "w", encoding="utf-8") as stderr:
        code = subprocess.run([BASH, "-c", command, "x", *args], env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                              stderr=stderr, timeout=timeout, check=False).returncode
    result = subprocess.CompletedProcess(args, code, out.read_text(encoding="utf-8"), err.read_text(encoding="utf-8"))
    return result, log.read_text(encoding="utf-8").splitlines()


# --- the helper ---------------------------------------------------------------------------------------------

def test_plan_gives_the_n3_profiles_reproducibly():
    browse = POOL[:8]
    first = helper.plan(20261124, browse)
    assert first == helper.plan(20261124, browse) and [a for a, _ in first] == browse
    assert sorted(p for _, p in first) == sorted(["light"] * 3 + ["busy"] * 3 + ["api", "crawler"])
    assert any(helper.plan(seed, browse) != first for seed in range(1, 6))  # the seed matters


@pytest.mark.parametrize("address", ["192.168.56.40", "192.168.56.10", "192.168.56.52", "127.0.0.1"])
def test_helper_refuses_a_source_outside_the_pool(address):
    with pytest.raises(helper.HelperError, match="benign pool"):
        helper.check_source(address)
    with pytest.raises(helper.HelperError):
        helper.plan(1, [address, *POOL[1:8]])
    assert helper.main(["tcpcheck", "--src", address, "--target", "192.168.56.20", "--duration", "1",
                        "--every", "1"]) == 2


def test_helper_refuses_a_target_other_than_the_victim():
    assert helper.main(["udp", "--src", POOL[0], "--target", "192.168.56.30", "--duration", "1",
                        "--seed", "1"]) == 2
    with pytest.raises(helper.HelperError, match="Victim"):
        helper.check_target("192.168.56.200")


def test_dns_query_is_a_standard_a_query():
    packet = helper.dns_query(0x1234, "n007.lab.internal")
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    assert (ident, flags, qd, an, ns, ar) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert packet[12:] == b"\x04n007\x03lab\x08internal\x00" + b"\x00\x01\x00\x01"


def test_ntp_request_is_a_v4_client_packet():
    packet = helper.ntp_request(1_700_000_000.5)
    assert len(packet) == 48 and packet[0] == 0x23  # LI 0, version 4, mode 3 (client)
    seconds, fraction = struct.unpack("!II", packet[40:])
    assert seconds == 1_700_000_000 + helper.NTP_EPOCH_OFFSET and fraction == 2**31


def test_tcpcheck_opens_and_closes_without_sending(monkeypatch):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    received = []

    def accept():
        for _ in range(3):
            conn, _ = server.accept()
            received.append(conn.recv(16))  # b"": closed without data
            conn.close()
    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    monkeypatch.setattr(helper, "POOL", ("127.0.0.1",))
    monkeypatch.setattr(helper, "VICTIM", "127.0.0.1")
    now = [0.0]
    args = helper.argparse.Namespace(src="127.0.0.1", target="127.0.0.1", port=port, every=10.0, duration=30.0)
    assert helper.run_tcpcheck(args, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)) == 0
    thread.join(5)
    server.close()
    assert received == [b"", b"", b""]  # three checks in 30 s at one per 10 s


def test_the_dns_names_are_the_ones_dnsmasq_answers():
    conf = (REPO / "scripts" / "victim" / "dnsmasq-lab.conf").read_text(encoding="utf-8")
    names = [line.split("=", 1)[1].split(",")[0] for line in conf.splitlines() if line.startswith("host-record=")]
    assert names == list(helper.DNS_NAMES) and len(names) == 100
    assert "interface=enp0s8" in conf and "no-resolv" in conf and "server=" not in conf


def test_the_committed_victim_files_are_the_generator_output(tmp_path):
    gen = _load(REPO / "scripts" / "victim" / "make_5d_site.py", "make_5d_site")
    files = gen.files()
    assert len([n for n in files if n.startswith("site/pages/")]) == 200
    for name, text in files.items():
        assert (REPO / "scripts" / "victim" / name).read_bytes() == text.encode("utf-8"), name
    pages = sorted((REPO / "scripts" / "victim" / "site" / "pages").iterdir())
    assert [p.name for p in pages] == [f"p{n:03d}.html" for n in range(1, 201)]
    assert all(p.stat().st_size < 2000 for p in pages)
    assert (REPO / "scripts" / "victim" / "site" / "health.txt").read_text(encoding="utf-8") == "ok\n"


def test_the_existing_site_files_are_unchanged():
    # The 2C.1 site is only added to: the page and its assets stay as they were.
    assert sorted(p.name for p in (REPO / "scripts" / "victim" / "site").iterdir()) == [
        "app.js", "data.json", "health.txt", "img", "index.html", "pages", "style.css"]


# --- realistic.sh -----------------------------------------------------------------------------------------

@needs_bash
def test_help_prints_the_header(tree):
    result, _ = run(tree, "--help")
    assert result.returncode == 0 and "Realistic benign traffic" in result.stdout and "--print-plan" in result.stdout


@needs_bash
def test_print_plan_matches_the_scenario_defaults(tree):
    result, log = run(tree, "--print-plan")
    assert result.returncode == 0, result.stderr
    assert log == []  # nothing sent, no guard needed
    lines = result.stdout.splitlines()
    d = sc.REALISTIC_DEFAULTS
    assert lines[0] == "target 192.168.56.20 duration 1800 seed 20261124 only browse,monitor,udp,f1,f2,b1,b2"
    assert [line.split()[1:] for line in lines[1:9]] == [list(p) for p in helper.plan(20261124, POOL[:8])]
    assert f"monitor {d['monitor_src']} ssh-every {d['monitor_ssh_every_s']} http-every {d['monitor_http_every_s']}" \
        in lines
    assert (f"f1 at {d['f1_at_s']} len {d['f1_len_s']} users {d['f1_users']} think {d['crowd_think'][0]}-"
            f"{d['crowd_think'][1]} on {' '.join(POOL[:8])}") in lines
    assert f"f2 at {d['f2_at_s']} len {d['f2_len_s']} users {d['f2_users']} think 0.2-1.0 on {d['proxy_src']}" in lines
    assert f"b1 at {d['b1_at_s']} files {d['b1_files']} from {d['backup_src']}" in lines
    assert f"b2 at {d['b2_at_s']} files {d['b2_files']} from {d['backup_src']}" in lines
    assert (f"udp {' '.join(POOL)} dns-rate 0.2-2.0 burst {d['dns_burst'][0]}-{d['dns_burst'][1]} "
            f"ntp {d['ntp_every_s'][0]}-{d['ntp_every_s'][1]}") in lines


@needs_bash
@pytest.mark.parametrize(("args", "message"), [
    (["--target", "192.168.56.30"], "is not the Victim"),
    (["--proxy-src", "192.168.56.40"], "is not in the benign pool"),
    (["--backup-src", "192.168.56.52"], "is not in the benign pool"),
    (["--monitor-src", "192.168.56.41"], "must be distinct"),
    (["--proxy-src", "192.168.56.50"], "must be distinct"),
    (["--b2-at", "700"], "must be >= 120 s apart"),
    (["--f2-at", "1790"], "does not fit"),
    (["--duration", "600"], "does not fit"),
    (["--only", "browse,ssh"], "unknown stream"),
    (["--b2-files", "13"], "--b2-files"),
    (["--crowd-think-min", "2", "--crowd-think-max", "1"], "<="),
    (["--dns-burst-min", "60"], "<="),
    (["--rate", "10"], "unknown option"),
])
def test_bad_arguments_are_refused_before_anything_runs(tree, args, message):
    result, log = run(tree, *args, "--print-plan")
    assert result.returncode != 0 and message in result.stderr, result.stderr
    assert log == []


# Cowork review of 2026-11-24: think in [0.05, 60] s, DNS rate in [0, 50] q/s, min <= max, checked by the script.
@needs_bash
@pytest.mark.parametrize(("args", "message"), [
    (["--crowd-think-min", "0.04"], "--crowd-think-min must be in [0.05, 60], got '0.04'"),
    (["--crowd-think-min", "0"], "--crowd-think-min must be in [0.05, 60]"),
    (["--crowd-think-max", "60.5"], "--crowd-think-max must be in [0.05, 60], got '60.5'"),
    (["--crowd-think-min", "61", "--crowd-think-max", "70"], "--crowd-think-min must be in [0.05, 60]"),
    (["--crowd-think-min", "-1"], "--crowd-think-min must be a number"),
    (["--crowd-think-max", "1e3"], "--crowd-think-max must be a number"),
    (["--crowd-think-min", "0.9", "--crowd-think-max", "0.5"], "--crowd-think-min must be <= --crowd-think-max"),
    (["--dns-rate-max", "50.01"], "--dns-rate-max must be in [0, 50], got '50.01'"),
    (["--dns-rate-min", "51", "--dns-rate-max", "60"], "--dns-rate-min must be in [0, 50]"),
    (["--dns-rate-min", "nan"], "--dns-rate-min must be a number"),
    (["--dns-rate-min", "3", "--dns-rate-max", "2"], "--dns-rate-min must be <= --dns-rate-max"),
    (["--dns-rate-min", "0"], "--dns-rate-min must be > 0"),  # in [0, 50], but the helper needs a rate above 0
])
def test_numeric_flags_out_of_bounds_are_refused(tree, args, message):
    result, log = run(tree, *args, "--print-plan")
    assert result.returncode != 0 and message in result.stderr, result.stderr
    assert log == []


@needs_bash
@pytest.mark.parametrize("args", [
    ["--crowd-think-min", "0.05", "--crowd-think-max", "60"],
    ["--crowd-think-min", "60", "--crowd-think-max", "60"],
    ["--dns-rate-min", "0.01", "--dns-rate-max", "50"],
    ["--dns-rate-min", "50", "--dns-rate-max", "50"],
])
def test_numeric_flags_at_the_bounds_are_accepted(tree, args):
    result, _ = run(tree, *args, "--print-plan")
    assert result.returncode == 0, result.stderr


# Cowork review of 2026-11-24: the script itself refuses any source outside .41-.51, not only the agent.
@needs_bash
@pytest.mark.parametrize("flag", ["--proxy-src", "--backup-src", "--monitor-src"])
@pytest.mark.parametrize("address", ["192.168.56.40", "192.168.56.52", "192.168.56.4", "192.168.56.410",
                                     "192.168.56.20", "10.0.2.15", "192.168.56.041", " 192.168.56.49", ""])
def test_the_script_refuses_every_source_outside_the_pool(tree, flag, address):
    result, log = run(tree, flag, address, "--print-plan")
    assert result.returncode != 0 and "is not in the benign pool 192.168.56.41-.51" in result.stderr, result.stderr
    assert log == []


@needs_bash
def test_the_pool_check_runs_on_a_real_run_too(tree):
    """Not only for --print-plan: a run with a source outside the pool stops before the guard and any traffic."""
    result, log = run(tree, "--duration", "2", "--only", "monitor", "--monitor-src", "192.168.56.40")
    assert result.returncode != 0 and "is not in the benign pool" in result.stderr
    assert not [line for line in log if line.startswith(("CURL", "SCP", "PY", "GUARD"))]


def test_the_script_checks_every_source_it_binds():
    """Every address the script binds (browse list and the three role flags) goes through in_pool."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'for src in "${BROWSE_SRC[@]}" "$PROXY_SRC" "$BACKUP_SRC" "$MONITOR_SRC"; do\n' \
           '    in_pool "$src" || die' in text
    assert 'ALL_SRC=( "${BROWSE_SRC[@]}" "$PROXY_SRC" "$BACKUP_SRC" "$MONITOR_SRC" )' in text
    assert "in_pool() { [[ \"$1\" =~ ^192\\.168\\.56\\.(4[1-9]|5[01])$ ]]; }" in text


@needs_bash
def test_a_short_run_binds_every_stream_to_its_own_source(tree):
    """4 s: browse, monitor, a crowd on the proxy at 1 s, a backup at 1 s. Real sleeps, stub tools."""
    # Without udp: its FIFO is checked on its own below (the MSYS FIFO of Git Bash is not Linux's).
    result, log = run(tree, "--duration", "4", "--only", "browse,monitor,f2,b1",
                      "--f2-at", "1", "--f2-len", "2", "--f2-users", "2", "--b1-at", "1", "--b1-files", "3",
                      "--monitor-http-every", "1", timeout=120)
    assert result.returncode == 0, result.stderr
    assert "GUARD 192.168.56.20" in log
    curls = [line for line in log if line.startswith("CURL")]
    sources = {line.split("--interface ")[1].split()[0] for line in curls}
    profiles = dict(helper.plan(20261124, POOL[:8]))
    browsing = {a for a, p in profiles.items() if p in ("light", "busy", "crawler")}
    assert sources == browsing | {"192.168.56.49", "192.168.56.51"}  # no .40, no .50 (scp only)
    assert all("http://192.168.56.20/lab/" in line for line in curls)
    assert any("/lab/health.txt" in line and "192.168.56.51" in line for line in curls)
    crawler = next(a for a, p in profiles.items() if p == "crawler")
    assert all("/lab/pages/p" in line for line in curls if f"--interface {crawler} " in line)
    scps = [line for line in log if line.startswith("SCP")]
    assert [line.split()[-2].rsplit(":", 1)[1] for line in scps] == ["backup-01.bin", "backup-02.bin",
                                                                       "backup-03.bin"]
    assert all("BindAddress=192.168.56.50" in line and " ptyxbackup@192.168.56.20:" in line for line in scps)
    py = [line for line in log if line.startswith("PY")]
    assert not [line for line in py if line.startswith("PY udp")]
    api = next(a for a, p in profiles.items() if p == "api")
    assert any(line.startswith(f"PY api --src {api} ") for line in py)
    assert any(line.startswith("PY tcpcheck --src 192.168.56.51 --target 192.168.56.20 --port 22") for line in py)
    assert "f2 start (2 users on 192.168.56.49)" in result.stderr and "b1 end" in result.stderr


@needs_bash
def test_udp_runs_one_helper_per_pool_address(tree):
    # 3 s, not 1: on a loaded Windows host Git Bash can take more than 1 s to start all 11 helpers.
    result, log = run(tree, "--duration", "3", "--only", "udp", "--dns-burst-min", "5", "--dns-burst-max", "9",
                      timeout=60)
    assert result.returncode == 0, result.stderr
    udp = [line for line in log if line.startswith("PY udp")]
    assert sorted(line.split("--src ")[1].split()[0] for line in udp) == POOL  # every pool address, .40 never
    assert all("--target 192.168.56.20" in line and "--burst-min 5 --burst-max 9" in line and "--burst-fifo" in line
               for line in udp)
    assert len({line.split("--seed ")[1].split()[0] for line in udp}) == len(POOL)  # one seed per address


@pytest.mark.skipif(sys.platform == "win32", reason="a POSIX FIFO")
def test_the_udp_helper_sends_a_burst_per_line_of_its_fifo(tmp_path, monkeypatch):
    fifo = tmp_path / "dns"
    os.mkfifo(fifo)
    sent = []
    monkeypatch.setattr(helper, "_bound_udp", lambda source: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    monkeypatch.setattr(helper, "_send", lambda sock, data, address: sent.append((address[1], data)))
    writer = os.open(fifo, os.O_RDWR)
    os.write(writer, b"b\nb\n")
    args = helper.argparse.Namespace(src=POOL[0], target="192.168.56.20", duration=0.3, seed=1, dns_rate_min=0.0001,
                                     dns_rate_max=0.0001, burst_min=3, burst_max=3, ntp_min=1000, ntp_max=1000,
                                     burst_fifo=str(fifo))
    assert helper.run_udp(args) == 0
    os.close(writer)
    assert [port for port, _ in sent].count(53) == 6  # two page loads, three queries each


@needs_bash
def test_a_source_not_configured_on_the_vm_stops_the_run(tree):
    _executable(tree / "bin" / "ip", 'echo "3: enp0s8    inet 192.168.56.40/24 scope global enp0s8"\n')
    result, log = run(tree, "--duration", "2", "--only", "browse")
    assert result.returncode != 0 and "is not configured on this VM" in result.stderr
    assert not [line for line in log if line.startswith(("CURL", "SCP", "PY", "GUARD"))]


# --- the deadlines and the F2 pause (spec amendment of 2026-11-26) --------------------------------------------

def _times(stderr: str) -> dict[str, float]:
    """The time of the `start`, `f1/f2/b1/b2 start|end` and `done` lines of the generator's log, as epoch seconds."""
    times = {}
    for line in stderr.splitlines():
        stamp, _, rest = line.partition(" ")
        words = rest.split()
        if not (stamp.endswith("Z") and "T" in stamp and words):
            continue
        key = " ".join(words[:2]) if words[0] in ("f1", "f2", "b1", "b2") else words[0]
        times[key] = datetime.fromisoformat(stamp).timestamp()
    return times


def _lib(script: str, timeout: int = 30) -> subprocess.CompletedProcess:
    """Runs SCRIPT after sourcing common.sh and lib_deadline.sh, as realistic.sh does."""
    lib = (REPO / "scripts" / "benign" / "lib_deadline.sh").as_posix()
    common = (REPO / "scripts" / "attacks" / "common.sh").as_posix()
    return subprocess.run([BASH, "-c", f'source "{common}"; source "{lib}"; deadline_init 2>/dev/null; {script}'],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)


@needs_bash
def test_log_end_gives_the_real_end_the_deadline_and_a_warning_past_2_s():
    result = _lib('now_us; log_end f2 "f2 end" $(( NOW_US - 3000000 )); now_us; log_end b1 "b1 end" $NOW_US')
    assert result.returncode == 0, result.stderr
    lines = result.stderr.splitlines()
    f2 = next(line for line in lines if " f2 end (deadline " in line)
    assert f2.split(" ")[0].endswith("Z") and ", 3.0" in f2 and " s after it)" in f2
    assert any(line.startswith("warning: f2 ended 3.0") and "more than 2 s" in line for line in lines)
    b1 = next(line for line in lines if " b1 end (deadline " in line)
    assert ", 0.0" in b1 and not any(line.startswith("warning: b1") for line in lines)


@needs_bash
def test_fmt_us_is_the_utc_time_to_the_millisecond():
    result = _lib("fmt_us 1795729430117431")
    expected = datetime.fromtimestamp(1795729430, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ".117Z"
    assert result.stdout.strip() == expected, result.stderr


@needs_bash
def test_stop_groups_kills_a_whole_group_and_a_term_group_that_ignores_term():
    script = '''
        job() { sleep 20 & sleep 21 & wait; }
        stubborn() { trap "" TERM; sleep 22; }
        spawn kill job; a=$SPAWNED; spawn term stubborn; b=$SPAWNED
        sleep 0.5
        group_alive $a && group_alive $b && echo both-alive
        now_us; t=$NOW_US
        stop_groups $a $b
        now_us; echo "took $(( (NOW_US - t) / 1000 )) ms"
        group_alive $a || echo a-gone
        sleep 0.3
        group_alive $b || echo b-gone
    '''
    result = _lib(script)
    out = result.stdout.split()
    assert "both-alive" in out and "a-gone" in out and "b-gone" in out, (result.stdout, result.stderr)
    assert int(out[out.index("took") + 1]) < 3000  # KILL at once; TERM, then KILL after the 1 s grace
    assert "did not stop on TERM: KILL" in result.stderr


@needs_bash
def test_f2_pauses_the_browsing_users_but_not_the_api_poller(tree):
    """F2 at 4 s for 5 s: no light/busy/crawler page load starts inside F2, the API poller goes on, and every
    stream ends with the run."""
    _executable(tree / "bin" / "curl", 'echo "CURL $EPOCHREALTIME $*" >> "$LOG"\n')
    python = Path(sys.executable).as_posix()
    _executable(tree / "bin" / "pyhelper", f'if [[ "$2" == plan ]]; then exec "{python}" "$@"; fi\n'
                                           'if [[ "$2" == api ]]; then while :; do echo "API $EPOCHREALTIME" >> "$LOG";'
                                           ' sleep 0.2; done; fi\n'
                                           'echo "PY ${*:2}" >> "$LOG"\n')
    # F2 at 4 s, not 2, and 14 s in all: Git Bash on a loaded Windows host can take more than 2 s to start the
    # 25 browsing users, and the test needs a page load before F2 and one after it.
    result, _ = run(tree, "--duration", "14", "--only", "browse,f2", "--f2-at", "4", "--f2-len", "5",
                    "--f2-users", "1", timeout=120)
    assert result.returncode == 0, result.stderr
    time.sleep(1.5)  # anything left of the run would still write after it
    log = (tree / "log.txt").read_text(encoding="utf-8").splitlines()
    times = _times(result.stderr)
    start, done = times["f2 start"], times["done"]
    end = datetime.fromisoformat(re.search(r" f2 end \(deadline (\S+),", result.stderr).group(1)).timestamp()
    assert end <= times["f2 end"] < end + 2.0
    profiles = dict(helper.plan(20261124, POOL[:8]))
    browsing = {a for a, p in profiles.items() if p in ("light", "busy", "crawler")}
    curls = [(float(line.split()[1]), line.split("--interface ")[1].split()[0], line.split()[-1]) for line in log
             if line.startswith("CURL")]
    curls_at = [(t, src) for t, src, _ in curls]
    # A page load starts with the page /lab/ (light, busy) or is one /lab/pages/ page (crawler). One already under
    # way at the start of F2 finishes, as in f1; none starts inside F2.
    loads = [t for t, src, url in curls if src in browsing and (url.endswith("/lab/") or "/lab/pages/p" in url)]
    assert not [t for t in loads if start + 1.0 <= t < end], (start, end)
    assert any(t < start for t in loads) and any(end <= t < done for t in loads)  # before and after F2
    assert any(start <= t < end for t, src in curls_at if src == "192.168.56.49")
    api = [float(line.split()[1]) for line in log if line.startswith("API")]
    assert len([t for t in api if start <= t < end]) >= 5  # the poller goes on during F2
    assert not [t for t in api if t > done + 0.5]  # and its group was ended with the run
    assert not [t for t, _ in curls_at if t > done + 0.5]


@needs_bash
def test_a_hung_crowd_is_ended_at_its_deadline(tree):
    """A curl that hangs past --max-time (as under the load of 2026-11-25) cannot hold F2 or the run open."""
    _executable(tree / "bin" / "curl", 'echo "CURL-START $*" >> "$LOG"; sleep 8; echo "CURL-END $*" >> "$LOG"\n')
    began = time.monotonic()
    result, _ = run(tree, "--duration", "4", "--only", "f2", "--f2-at", "1", "--f2-len", "2", "--f2-users", "2",
                    timeout=120)
    took = time.monotonic() - began
    assert result.returncode == 0, result.stderr
    assert took < 7.5, took  # not the 8 s of the hung curls
    times = _times(result.stderr)
    assert 1.9 <= times["f2 end"] - times["f2 start"] <= 3.5
    assert "f2 end (deadline " in result.stderr and "done (deadline " in result.stderr
    assert "warning: f2" not in result.stderr and "warning: run" not in result.stderr, result.stderr
    time.sleep(max(0.0, 9.5 - (time.monotonic() - began)))
    log = (tree / "log.txt").read_text(encoding="utf-8").splitlines()
    assert any(line.startswith("CURL-START") for line in log)
    assert not any(line.startswith("CURL-END") for line in log)  # the whole group was killed, curls included


@needs_bash
def test_a_backup_still_copying_at_its_deadline_is_cut_with_a_warning(tree):
    _executable(tree / "bin" / "scp", 'echo "SCP $*" >> "$LOG"; sleep 8\n')
    result, log = run(tree, "--duration", "3", "--only", "b1", "--b1-at", "1", "--b1-files", "3", timeout=120)
    assert result.returncode == 0, result.stderr
    assert "b1 start (3 files" in result.stderr
    assert "b1 end (deadline " in result.stderr and "cut at its deadline" in result.stderr
    assert "warning: b1 was cut at its deadline" in result.stderr
    assert len([line for line in log if line.startswith("SCP")]) == 1


@needs_bash
def test_a_backup_that_finishes_logs_its_own_end_only(tree):
    result, _ = run(tree, "--duration", "3", "--only", "b1", "--b1-at", "1", "--b1-files", "2", timeout=120)
    assert result.returncode == 0, result.stderr
    assert [line.split(" ", 1)[1] for line in result.stderr.splitlines() if " b1 end" in line] == ["b1 end"]
    assert "cut at its deadline" not in result.stderr


def test_the_helper_streams_print_their_summary_when_stopped(monkeypatch, capsys):
    """SIGTERM at a deadline raises Stopped inside the loop: the stream stops and still prints its summary."""
    def stop(_seconds):
        raise helper.Stopped()

    args = helper.argparse.Namespace(src=POOL[0], target="192.168.56.20", duration=30.0, every=1.0, port=22,
                                     path="/lab/data.json")
    now = iter([0.0, 0.0, 0.5, 0.5])
    assert helper.run_tcpcheck(args, clock=lambda: next(now, 0.5), sleep=stop) == 0
    now = iter([0.0, 0.0, 0.5, 0.5])
    assert helper.run_api(args, clock=lambda: next(now, 0.5), sleep=stop) == 0
    err = capsys.readouterr().err  # the one check before the stop may fail here (no pool address on this host)
    assert re.search(rf"^tcpcheck {re.escape(POOL[0])}: \d+ checks, \d+ failed$", err, re.M), err
    assert re.search(rf"^api {re.escape(POOL[0])}: \d+ requests, \d+ failed$", err, re.M), err

    monkeypatch.setattr(helper, "_bound_udp", lambda source: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    monkeypatch.setattr(helper, "_send", lambda sock, data, address: None)
    calls = iter([0.0, 0.0])

    def clock():
        try:
            return next(calls)
        except StopIteration:
            raise helper.Stopped() from None

    udp = helper.argparse.Namespace(src=POOL[0], target="192.168.56.20", duration=30.0, seed=1, dns_rate_min=1.0,
                                    dns_rate_max=1.0, burst_min=2, burst_max=5, ntp_min=16, ntp_max=64,
                                    burst_fifo=None)
    assert helper.run_udp(udp, clock=clock) == 0
    assert f"udp {POOL[0]}: rate 1.00/s, sent " in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM to a child process")
def test_the_helper_turns_sigterm_into_a_clean_stop():
    child = subprocess.Popen([sys.executable, str(REPO / "scripts" / "benign" / "realistic_helper.py"), "tcpcheck",
                              "--src", POOL[0], "--target", "192.168.56.20", "--duration", "60", "--every", "30"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    child.send_signal(signal.SIGTERM)
    _, err = child.communicate(timeout=10)
    assert child.returncode == 0 and f"tcpcheck {POOL[0]}: " in err and " checks, " in err


# --- A6 review of 2026-12-01 ------------------------------------------------------------------------------

def _late_clock(step: float):
    """A clock that moves `step` s at every read: time passes between the `due > clock()` check and the sleep."""
    now = [0.0]

    def clock() -> float:
        now[0] += step
        return now[0]
    return clock


def _strict_sleep(seconds: float) -> None:
    if seconds < 0:
        raise ValueError("sleep length must be non-negative")  # as time.sleep


def test_tcpcheck_survives_a_due_time_that_passes_before_the_sleep(monkeypatch):
    monkeypatch.setattr(helper, "POOL", ("127.0.0.1",))
    monkeypatch.setattr(helper, "VICTIM", "127.0.0.1")
    opened = []

    class Conn:
        def __enter__(self):
            opened.append(1)
            return self

        def __exit__(self, *exc):
            return False
    monkeypatch.setattr(helper.socket, "create_connection", lambda *a, **k: Conn())
    args = helper.argparse.Namespace(src="127.0.0.1", target="127.0.0.1", port=22, every=10.0, duration=30.0)
    assert helper.run_tcpcheck(args, clock=_late_clock(4.0), sleep=_strict_sleep) == 0
    assert len(opened) == 3


def test_api_poller_survives_a_due_time_that_passes_before_the_sleep(monkeypatch):
    monkeypatch.setattr(helper, "POOL", ("127.0.0.1",))
    monkeypatch.setattr(helper, "VICTIM", "127.0.0.1")
    requests = []

    class Response:
        def read(self):
            return b"{}"

        def getheader(self, name, default=""):
            return default

    class Connection:
        def __init__(self, *a, **k):
            pass

        def request(self, method, path, headers=None):
            requests.append(path)

        def getresponse(self):
            return Response()

        def close(self):
            pass
    monkeypatch.setattr(helper.http.client, "HTTPConnection", Connection)
    args = helper.argparse.Namespace(src="127.0.0.1", target="127.0.0.1", path="/lab/data.json", every=10.0,
                                     duration=30.0)
    assert helper.run_api(args, clock=_late_clock(4.0), sleep=_strict_sleep) == 0
    assert len(requests) == 3


@needs_bash
def test_the_seed_gives_the_same_think_times(tree):
    """`--seed` reproduces the think times: every pause of a user is one its seed gives. Before the fix
    `$RANDOM` was read inside `$(think ...)`, a subshell that bash reseeds from the clock."""
    real = "/usr/bin/sleep" if Path("/usr/bin/sleep").exists() else "sleep"
    _executable(tree / "bin" / "curl", 'echo "CURL $PPID $*" >> "$LOG"\n')
    # Log the pause and its caller, then really sleep (the first `PATH` entry is this stub folder).
    _executable(tree / "bin" / "sleep", f'echo "SLEEP $PPID $1" >> "$LOG"\nPATH="${{PATH#*:}}" exec {real} "$@"\n')
    seed = 20261124
    result, log = run(tree, "--duration", "4", "--only", "browse", "--seed", str(seed), timeout=120)
    assert result.returncode == 0, result.stderr

    # The first 5 pauses of every user, as realistic.sh draws them: RANDOM=<user seed>, then one $RANDOM each.
    bounds = {"light": (2, "2.0", "8.0"), "busy": (6, "0.5", "2.0"), "crawler": (1, "0.5", "1.5")}
    users_of = []
    for src, profile in helper.plan(seed, POOL[:8]):
        if profile in bounds:
            users, low, high = bounds[profile]
            base = (seed + 100 * int(src.rsplit(".", 1)[1])) % 32768
            users_of += [(src, float(low), float(high), (base + u) % 32768) for u in range(users)]
    # bash gives the $RANDOM sequence of each seed; the formula is `think`'s awk line.
    script = "\n".join(f"RANDOM={s}; echo $RANDOM $RANDOM $RANDOM $RANDOM $RANDOM" for *_, s in users_of)
    out = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=True).stdout.splitlines()
    expected: dict[str, set[str]] = {}
    for (src, low, high, _), line in zip(users_of, out, strict=True):
        expected.setdefault(src, set()).update(f"{low + (int(r) / 32767) * (high - low):.2f}" for r in line.split())

    # Each pause belongs to the last curl of the same parent before it (Git Bash reuses PIDs quickly, and a
    # curl left by a killed user has PPID 1). Only the 2-decimal pauses are think times; sleep_until uses 6.
    last: dict[str, str] = {}
    checked = 0
    for line in log:
        words = line.split()
        if words[0] == "CURL" and words[1] != "1":
            last[words[1]] = line.split("--interface ")[1].split()[0]
        elif words[0] == "SLEEP" and words[1] in last and re.fullmatch(r"\d+\.\d\d", words[2]):
            src = last[words[1]]
            assert words[2] in expected[src], (src, words[2], sorted(expected[src]))
            checked += 1
    assert checked  # at least one user reached a pause
