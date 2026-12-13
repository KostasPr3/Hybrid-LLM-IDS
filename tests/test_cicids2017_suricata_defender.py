"""Phase 5C A4, scripts/cicids2017/suricata_defender.py: the SSH retry after the stop of 2026-11-22.

The remote side is a temporary directory and a real bash (Git Bash on Windows), so the chunk-copy commands
run as they would on the Defender. A fake `run_ssh` drops the connection before the command, after it, after a
cut transfer, or between the marker and the move into in/, and returns 255 (ssh's own exit code).
"""

import importlib.util
import subprocess
from pathlib import Path

import pytest
from test_traffic_agent import BASH

REPO = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(BASH is None, reason="needs a real bash (Git Bash on Windows)")


def _module():
    spec = importlib.util.spec_from_file_location("suricata_defender",
                                                  REPO / "scripts" / "cicids2017" / "suricata_defender.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeDefender:
    """Runs each remote command in `root` with bash; `plan` lists what happens to each chunk-copy attempt."""

    def __init__(self, root: Path, plan: list[str]):
        self.root, self.plan, self.copies = root, list(plan), []
        for name in ("in", "stage", "sent"):
            (root / "cic-a4" / name).mkdir(parents=True)

    def _bash(self, command, data=None):
        return subprocess.run([BASH, "-c", command], cwd=self.root, input=data, capture_output=True, check=False)

    def __call__(self, command, data=None):
        if data is None and not command.startswith("mv "):
            return self._bash(command)  # a state query: never dropped here
        self.copies.append(command)
        mode = self.plan.pop(0) if self.plan else "ok"
        if mode == "before":
            return subprocess.CompletedProcess(command, 255, b"", b"Timeout, server not responding")
        if mode == "cut":
            self._bash(command, data[: len(data) // 2])
            return subprocess.CompletedProcess(command, 255, b"", b"Broken pipe")
        if mode == "before-move":  # the connection drops after the marker, before the move into in/
            self._bash(command.rsplit(" && mv ", 1)[0], data)
            return subprocess.CompletedProcess(command, 255, b"", b"Timeout, server not responding")
        result = self._bash(command, data)
        if mode == "after":  # the command ran to the end, but the client saw the connection drop
            return subprocess.CompletedProcess(command, 255, result.stdout, b"Timeout, server not responding")
        return result

    def inbox(self):
        return sorted(p.name for p in (self.root / "cic-a4" / "in").iterdir())


@pytest.fixture
def defender(tmp_path, monkeypatch):
    module = _module()
    monkeypatch.setattr(module.time, "sleep", lambda s: None)

    def make(plan):
        fake = FakeDefender(tmp_path, plan)
        monkeypatch.setattr(module, "run_ssh", fake)
        return module, fake
    return make


DATA = bytes(range(256)) * 1000


@pytest.mark.parametrize("mode", ["before", "cut", "after", "before-move"])
def test_a_dropped_connection_delivers_the_chunk_exactly_once(defender, mode):
    module, fake = defender([mode])
    failed = module.deliver("00032.pcapng", DATA)
    assert failed == 1  # one failed attempt, whatever it left behind
    assert fake.inbox() == ["00032.pcapng"]
    assert (fake.root / "cic-a4" / "in" / "00032.pcapng").read_bytes() == DATA
    assert list((fake.root / "cic-a4" / "stage").iterdir()) == []  # no partial copy left behind
    # "after": the second look sees the marker, so the chunk is not sent again; "before-move": only the move.
    expected = {"before": 2, "cut": 2, "after": 1, "before-move": 2}[mode]
    assert len(fake.copies) == expected
    if mode == "before-move":
        assert fake.copies[-1].startswith("mv ")


def test_a_chunk_suricata_already_read_is_not_sent_again(defender):
    module, fake = defender(["after"])
    original = fake.__call__

    def consume(command, data=None):  # Suricata reads and deletes the chunk before the client looks again
        result = original(command, data)
        for path in (fake.root / "cic-a4" / "in").iterdir():
            path.unlink()
        return result
    module.run_ssh = consume
    assert module.deliver("00007.pcapng", DATA) == 1
    assert fake.inbox() == [] and len(fake.copies) == 1


def test_delivery_gives_up_after_the_retries(defender):
    module, fake = defender(["before"] * 3)
    with pytest.raises(SystemExit, match="not delivered after 3 attempts"):
        module.deliver("00001.pcapng", DATA, retries=2)
    assert fake.inbox() == []


def test_a_remote_failure_is_not_retried(defender, monkeypatch):
    module, fake = defender([])
    monkeypatch.setattr(module, "REMOTE", "missing-dir")
    with pytest.raises(SystemExit, match="not delivered \\(1\\)"):
        module.deliver("00001.pcapng", DATA)
    assert len(fake.copies) == 1


def test_ssh_retries_only_its_own_failures(defender, monkeypatch):
    module, _ = defender([])
    calls = []

    def flaky(command, data=None):
        calls.append(command)
        code = 255 if len(calls) < 3 else 0
        return subprocess.CompletedProcess(command, code, b"3\n", b"Timeout, server not responding")
    monkeypatch.setattr(module, "run_ssh", flaky)
    assert module.ssh("ls cic-a4/in | wc -l") == "3\n" and len(calls) == 3
    calls.clear()
    with pytest.raises(SystemExit):
        module.ssh("start", retries=0)
    assert len(calls) == 1  # the detached start is never repeated
    monkeypatch.setattr(module, "run_ssh",
                        lambda c, d=None: calls.append(c) or subprocess.CompletedProcess(c, 1, b"", b"no"))
    calls.clear()
    with pytest.raises(SystemExit, match="ssh failed \\(1\\)"):
        module.ssh("false")
    assert len(calls) == 1


def test_the_keepalive_tolerates_ten_minutes():
    module = _module()
    assert module.SSH_OPTIONS[::2] == ["-o"] * (len(module.SSH_OPTIONS) // 2)
    pairs = dict(option.split("=") for option in module.SSH_OPTIONS[1::2])
    assert int(pairs["ServerAliveInterval"]) * int(pairs["ServerAliveCountMax"]) >= 600
    assert pairs["BatchMode"] == "yes"


# --- send rate (--rate-mb), added 2026-11-24 after the T-friday stall ------------------------------------------

_COUNT = ["-c", "import sys; data = sys.stdin.buffer.read(); sys.stdout.write(str(len(data)))"]


def test_the_paced_copy_sends_every_byte_and_keeps_to_the_rate():
    import sys

    module = _module()
    now, slept = [0.0], []

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    data = b"x" * (5 * module.SLICE + 123)
    result = module.paced_run([sys.executable, *_COUNT], data, rate=2 * module.SLICE, clock=lambda: now[0],
                              sleep=sleep)
    assert result.returncode == 0 and result.stdout == str(len(data)).encode()
    assert sum(slept) == pytest.approx(6 / 2)  # six slices at two slices per second, on a clock that never moves alone


def test_the_paced_copy_reports_a_dropped_connection():
    import sys

    module = _module()
    result = module.paced_run([sys.executable, "-c", "import sys; sys.stderr.write('gone'); sys.exit(255)"],
                              b"y" * (3 * module.SLICE), rate=1e12)
    assert result.returncode == 255 and b"gone" in result.stderr


def test_run_ssh_paces_only_a_copy_and_only_with_a_rate(monkeypatch):
    module = _module()
    calls = []
    monkeypatch.setattr(module, "paced_run", lambda argv, data, rate: calls.append(("paced", rate)) or "p")
    monkeypatch.setattr(module.subprocess, "run", lambda argv, **kw: calls.append(("plain", kw.get("input"))) or "r")
    module.RATE = None
    module.run_ssh("cat > x", b"data")
    module.RATE = 5.0
    module.run_ssh("ls")
    module.run_ssh("cat > x", b"data")
    assert calls == [("plain", b"data"), ("plain", None), ("paced", 5.0)]


def test_rate_and_vm_note_are_new_options_and_off_by_default():
    module = _module()
    source = (REPO / "scripts" / "cicids2017" / "suricata_defender.py").read_text(encoding="utf-8")
    assert module.RATE is None and '"--rate-mb"' in source and '"--vm-note"' in source


# --- the whole run against a scripted Defender (review of 2026-11-24) --------------------------------------------

def _block(kind: int, body: bytes) -> bytes:
    import struct

    length = 12 + len(body)
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def _pcapng() -> bytes:
    shb = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + b"\x01\x00\x00\x00" + b"\xff" * 8)
    idb = _block(1, b"\x01\x00\x00\x00" + b"\x00\x00\x04\x00")
    return shb + idb + b"".join(_block(6, bytes([n]) * 20) for n in range(4))


class ScriptedDefender:
    """Answers every command main() sends; records the chunk copies."""

    def __init__(self, module, pid: str = "4242"):
        self.module, self.pid, self.copies, self.commands = module, pid, [], []

    def __call__(self, command, data=None):
        self.commands.append(command)
        m = self.module
        if data is not None:
            self.copies.append(command)
            out = ""
        elif command == "suricata -V":
            out = "This is Suricata version 8.0.3 RELEASE"
        elif command.startswith("sha256sum /var/lib"):
            out = f"{m.ET_OPEN_SHA256}  suricata.rules"
        elif command.startswith("sha256sum "):
            out = f"{m.RULE_SHA256['R']}  local-R.rules"
        elif command.startswith("cat ") and command.endswith("suricata.pid 2>/dev/null || true"):
            out = self.pid
        elif command.startswith("if [ -e "):
            out = "new"
        elif "reader-done.txt" in command:
            out = "done"
        elif command.startswith("ls ") and "wc -l" in command:
            out = "0"
        else:
            out = ""
        return subprocess.CompletedProcess(command, 0, out.encode(), b"")


@pytest.fixture
def scripted(tmp_path, monkeypatch):
    import hashlib

    module = _module()
    pcap = _pcapng()
    (tmp_path / "pcaps").mkdir()
    (tmp_path / "pcaps" / module.PCAPS["friday"]).write_bytes(pcap)
    monkeypatch.setattr(module, "PCAP_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(module, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    scp = []
    monkeypatch.setattr(module.subprocess, "run", lambda argv, **kw: scp.append(argv) or
                        subprocess.CompletedProcess(argv, 0, b"", b""))

    def make(pid="4242", frozen=None):
        fake = ScriptedDefender(module, pid)
        monkeypatch.setattr(module, "run_ssh", fake)
        monkeypatch.setattr(module, "frozen_pcap_sha256",
                            lambda day: frozen or hashlib.sha256(pcap).hexdigest())
        return module, fake, scp
    return make


def test_a_matching_pcap_is_copied_to_the_data_drive(scripted, tmp_path):
    module, fake, scp = scripted()
    assert module.main(["--day", "friday", "--variant", "R"]) == 0
    assert len(fake.copies) == 1 and len(scp) == 7
    assert (tmp_path / "data" / "a4" / "suricata" / "R" / "friday.run.json").exists()
    assert fake.commands[-1] == "rm -rf cic-a4/out/R-friday"


def test_a_pcap_that_is_not_the_frozen_one_copies_nothing(scripted, tmp_path):
    module, fake, scp = scripted(frozen="0" * 64)
    assert module.main(["--day", "friday", "--variant", "R"]) == 2
    assert scp == []  # the eve file never reaches the data drive, so `cicids2017_a4 suricata` cannot map it
    assert not (tmp_path / "data" / "a4").exists()
    assert "rm -rf cic-a4/out/R-friday" not in fake.commands  # the outputs stay on the Defender
    log = (tmp_path / "data" / "logs" / "a4" / "suricata-R-friday.host.log").read_text(encoding="utf-8")
    assert "nothing copied" in log


def test_no_pid_file_stops_the_run_before_any_chunk(scripted, tmp_path):
    module, fake, scp = scripted(pid="")
    assert module.main(["--day", "friday", "--variant", "R"]) == 3
    assert fake.copies == [] and scp == []
    polls = [c for c in fake.commands if c.endswith("suricata.pid 2>/dev/null || true")]
    assert len(polls) == module.PID_WAIT
    log = (tmp_path / "data" / "logs" / "a4" / "suricata-R-friday.host.log").read_text(encoding="utf-8")
    assert "Suricata did not start" in log


def test_a_cut_section_header_is_an_error():
    import hashlib
    import io

    module = _module()
    pcap = _pcapng()
    with pytest.raises(SystemExit, match="cut pcapng section header block"):
        list(module.blocks(io.BytesIO(pcap[:20]), hashlib.sha256()))
    with pytest.raises(SystemExit, match="cut pcapng section header block"):
        list(module.blocks(io.BytesIO(pcap[:10]), hashlib.sha256()))
    kinds = [kind for kind, _ in module.blocks(io.BytesIO(pcap), hashlib.sha256())]
    assert kinds == [0x0A0D0D0A, 1, 6, 6, 6, 6]
