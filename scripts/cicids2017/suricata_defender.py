"""Phase 5C A4: Suricata 8.0.3 on the Defender over one CIC-IDS2017 PCAP that does not fit on the VM disk.

    python scripts/cicids2017/suricata_defender.py --day tuesday --variant default|T|R [--limit-mb N]

Suricata 8 opens a `-r` file twice (it reads the first packet's timestamp first), so it cannot read a pipe,
and the Defender has about 2 GB free. So the host cuts the pcapng into chunks at block boundaries (each chunk
starts with the section header and the interface blocks, then whole packet blocks) and copies them over SSH,
at most `QUEUE` chunks ahead. Suricata reads the directory in continuous mode (`--pcap-file-continuous
--pcap-file-delete`): one engine over every chunk in order, flows and thresholds kept across chunks, each chunk
deleted once read. When the last chunk is read, Suricata is stopped with SIGINT (a clean shutdown).

Only the eve `alert` lines are kept (gzipped, through a FIFO named eve.json), with suricata.log, stats.log and
fast.log. Rules: the ET Open file (SHA-256 checked) plus, for T or R, that condition's `local.rules`
(`~/cic-a4/rules/local-<variant>.rules`, SHA-256 checked). HOME_NET is the CIC victim network 192.168.10.0/24,
EXTERNAL_NET !$HOME_NET, `-k none`, as in 3B/4A otherwise. The SHA-256 of the whole PCAP is computed while it is
streamed and must be the frozen one. The output is copied to the data drive:
`E:/ptyxiaki-data/cicids2017/a4/suricata/<variant>/<day>.eve-alerts.json.gz` plus the logs.

SSH under load (technical fix after the 2026-11-22 stop, "Timeout, server not responding" on chunk 00032):
keepalive tolerates 20 x 30 s without an answer, and a command that fails at the SSH level (exit 255) is tried
again. A chunk is delivered exactly once even when the connection drops mid-way: it is written to a temporary
file, its size is checked, it is renamed into stage/, a marker sent/<chunk> is written, and only then is it moved
into in/. A retry first asks for that state: marker and staged file -> only the move; marker alone -> already
delivered (Suricata may have read and deleted it); no marker -> the whole chunk again.

Send rate (technical fix after the T-friday stall of 2026-11-23, added 2026-11-24): `--rate-mb N` writes each
chunk into ssh in 1 MiB slices at no more than N MiB/s on average, instead of as fast as the link allows. It changes
only the pace of the copy, never what is sent or how Suricata reads it. `--vm-note` records the Defender's vCPU and
memory in run.json. Both are new options; without them the script behaves exactly as before.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HOST = "kostas@192.168.56.30"
SSH_OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=60", "-o", "ServerAliveInterval=30",
               "-o", "ServerAliveCountMax=20"]
SSH = ["ssh", *SSH_OPTIONS, HOST]
SSH_FAILED = 255  # the exit code of ssh itself (connection lost or refused), not of the remote command
RETRIES = 8
RETRY_WAIT = 30
PCAP_DIR = Path("E:/cicdis")
DATA_DIR = Path("E:/ptyxiaki-data/cicids2017")
PCAPS = {"tuesday": "Tuesday-WorkingHours.pcap", "wednesday": "Wednesday-workingHours.pcap",
         "friday": "Friday-WorkingHours.pcap"}
REMOTE = "cic-a4"
CHUNK_BYTES = 300 * 2**20
QUEUE = 2
#: Seconds to wait for suricata.pid after the detached start.
PID_WAIT = 30
ET_OPEN_SHA256 = "abf634328488c2e107020c237012aecd7e80f696250a06011376a1a2736d692a"
RULE_SHA256 = {"T": "9abfb12adc870596c5782361359f3acd2878c02f7c769c9c69b0fa2bb13df899",
               "R": "0183fa332a66a51e0acb246c1920728d412eb74285340f092c712ed0c4e6fdf8"}
SHB, IDB = 0x0A0D0D0A, 0x00000001
SLICE = 2**20
#: bytes per second for the chunk copy (`--rate-mb`); None = as fast as the link allows (the behaviour before)
RATE: float | None = None


def paced_run(argv: list[str], data: bytes, rate: float, clock=time.monotonic,
              sleep=time.sleep) -> subprocess.CompletedProcess:
    """Run `argv` with `data` on its stdin, written in `SLICE` pieces at no more than `rate` bytes/s on average."""
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    captured: dict[str, bytes] = {}
    readers = [threading.Thread(target=lambda n=n, h=h: captured.__setitem__(n, h.read()), daemon=True)
               for n, h in (("out", process.stdout), ("err", process.stderr))]
    for reader in readers:
        reader.start()
    start = clock()
    try:
        for offset in range(0, len(data), SLICE):
            process.stdin.write(data[offset:offset + SLICE])
            ahead = (offset + SLICE) / rate - (clock() - start)
            if ahead > 0:
                sleep(ahead)
        process.stdin.close()
    except (BrokenPipeError, OSError):
        pass  # the connection dropped: the exit code (255) says so
    code = process.wait()
    for reader in readers:
        reader.join()
    return subprocess.CompletedProcess(argv, code, captured.get("out", b""), captured.get("err", b""))


def run_ssh(command: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    """One SSH attempt."""
    if data is not None and RATE:
        return paced_run([*SSH, command], data, RATE)
    return subprocess.run([*SSH, command], input=data, capture_output=True, check=False)


def warn(text: str) -> None:
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {text}", file=sys.stderr, flush=True)


def ssh(command: str, data: bytes | None = None, check: bool = True, retries: int = RETRIES) -> str:
    """Run a remote command; tried again (up to `retries` times) when SSH itself fails. Only for idempotent
    commands: the chunk copy goes through `deliver`, and the detached start is never repeated."""
    for attempt in range(retries + 1):
        result = run_ssh(command, data)
        if result.returncode != SSH_FAILED or attempt == retries:
            break
        reason = result.stderr.decode(errors="replace").strip().splitlines()[-1:] or [""]
        warn(f"ssh failed ({reason[0]}), attempt {attempt + 1} of {retries + 1}, again in {RETRY_WAIT} s: "
             f"{command[:80]}")
        time.sleep(RETRY_WAIT)
    if check and result.returncode != 0:
        raise SystemExit(f"ssh failed ({result.returncode}): {command}\n{result.stderr.decode(errors='replace')}")
    return result.stdout.decode(errors="replace")


def blocks(handle, digest) -> tuple[int, bytes]:
    """(type, raw block) of a pcapng file, in order; updates `digest` with every byte read."""
    endian = "<"
    while True:
        head = handle.read(8)
        if not head:
            return
        if len(head) < 8:
            raise SystemExit("cut pcapng block header")
        digest.update(head)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            magic = handle.read(4)
            digest.update(magic)
            endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
            length = struct.unpack(endian + "I", head[4:8])[0]
            rest = handle.read(length - 12)
            if len(magic) != 4 or len(rest) != length - 12:
                raise SystemExit("cut pcapng section header block")
            digest.update(rest)
            block = head + magic + rest
        else:
            length = struct.unpack(endian + "I", head[4:8])[0]
            rest = handle.read(length - 8)
            if len(rest) != length - 8:
                raise SystemExit("cut pcapng block")
            digest.update(rest)
            block = head + rest
        yield struct.unpack(endian + "I", head[:4])[0], block


def shb_unknown_length(block: bytes) -> bytes:
    """The section header with section length -1 (unknown), so a chunk is a valid section on its own."""
    return block[:16] + b"\xff" * 8 + block[24:]


def deliver(name: str, data: bytes, retries: int = RETRIES) -> int:
    """Copy one chunk into in/ exactly once; returns the number of failed attempts before it got there."""
    stage, inbox, marker = f"{REMOTE}/stage/{name}", f"{REMOTE}/in/{name}", f"{REMOTE}/sent/{name}"
    state_command = f"if [ -e {marker} ]; then if [ -e {stage} ]; then echo staged; else echo delivered; fi; "                     "else echo new; fi"
    for attempt in range(retries + 1):
        state = ssh(state_command).strip()
        if state == "delivered":
            return attempt
        if state == "staged":
            command, payload = f"mv {stage} {inbox}", None
        elif state == "new":
            part = f"{stage}.part{attempt}"
            command = (f"rm -f {stage}.part* && cat > {part} && [ \"$(stat -c %s {part})\" = {len(data)} ] && "
                       f"mv {part} {stage} && touch {marker} && mv {stage} {inbox}")
            payload = data
        else:
            raise SystemExit(f"ssh: unexpected chunk state {state!r} for {name}")
        result = run_ssh(command, payload)
        if result.returncode == 0:
            return attempt
        if result.returncode != SSH_FAILED:
            raise SystemExit(f"chunk {name} not delivered ({result.returncode}): "
                             f"{result.stderr.decode(errors='replace')}")
        warn(f"chunk {name}: ssh failed, attempt {attempt + 1} of {retries + 1} ({state}), again in {RETRY_WAIT} s")
        time.sleep(RETRY_WAIT)
    raise SystemExit(f"chunk {name} not delivered after {retries + 1} attempts")


def frozen_pcap_sha256(day: str) -> str:
    """The day's PCAP SHA-256 in the freeze list."""
    freeze = Path(__file__).resolve().parents[2] / "experiments/cicids2017/freeze.json"
    return json.loads(freeze.read_text(encoding="utf-8"))["values"][f"pcap_sha256_{day}"]


def wait_queue(limit: int) -> None:
    while int(ssh(f"ls {REMOTE}/in | wc -l").strip() or 0) >= limit:
        time.sleep(3)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--day", choices=tuple(PCAPS), required=True)
    parser.add_argument("--variant", choices=("default", "T", "R"), required=True)
    parser.add_argument("--limit-mb", type=int, help="smoke test: stop after this many MB (no hash check, no copy)")
    parser.add_argument("--chunk-mb", type=int, default=CHUNK_BYTES // 2**20)
    parser.add_argument("--rate-mb", type=float, help="send the chunks at no more than this many MiB/s")
    parser.add_argument("--vm-note", help="the Defender's vCPU and memory for this run, recorded in run.json")
    args = parser.parse_args(argv)
    global RATE
    RATE = args.rate_mb * 2**20 if args.rate_mb else None
    run = f"{args.variant}-{args.day}" + ("-smoke" if args.limit_mb else "")
    remote_out = f"{REMOTE}/out/{run}"
    log = DATA_DIR / "logs" / "a4" / f"suricata-{run}.host.log"
    log.parent.mkdir(parents=True, exist_ok=True)

    def note(text: str) -> None:
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {text}"
        print(line, file=sys.stderr, flush=True)
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    # Checks on the Defender before anything is sent.
    version = ssh("suricata -V").strip()
    if "8.0.3" not in version:
        raise SystemExit(f"error: {version}")
    if ssh("sha256sum /var/lib/suricata/rules/suricata.rules").split()[0] != ET_OPEN_SHA256:
        raise SystemExit("error: the ET Open file is not the frozen one")
    rules = ""
    if args.variant != "default":
        path = f"$HOME/{REMOTE}/rules/local-{args.variant}.rules"
        if ssh(f"sha256sum {path}").split()[0] != RULE_SHA256[args.variant]:
            raise SystemExit(f"error: local-{args.variant}.rules is not the frozen one")
        rules = f"-s {path}"
    if ssh("pgrep -u kostas -f '[s]uricata -r' || true").strip():
        raise SystemExit("error: a Suricata process is already running on the Defender")
    ssh(f"rm -rf {REMOTE}/in {REMOTE}/stage {REMOTE}/sent {remote_out} && "
        f"mkdir -p {REMOTE}/in {REMOTE}/stage {REMOTE}/sent {remote_out}")
    # A detached start script (~/cic-a4/cic-start.sh): the FIFO reader and Suricata, nothing tied to this SSH.
    ssh(f"setsid nohup $HOME/{REMOTE}/cic-start.sh $HOME/{remote_out} {rules} > /dev/null 2>&1 < /dev/null &",
        retries=0)
    # The pid file shows up about 2 s after the start (A4 host logs of 2026-11-24). Without it nothing reads
    # in/, and the queue wait below would poll forever: stop instead.
    for _ in range(PID_WAIT):
        if ssh(f"cat {remote_out}/suricata.pid 2>/dev/null || true").strip():
            break
        time.sleep(1)
    else:
        note(f"ERROR: no suricata.pid in ~/{remote_out} after {PID_WAIT} s; Suricata did not start")
        return 3
    note(f"started Suricata on the Defender: {version}; variant {args.variant}; day {args.day}; out ~/{remote_out}"
         + (f"; send rate {args.rate_mb} MiB/s" if args.rate_mb else "") + (f"; VM {args.vm_note}" if args.vm_note else ""))
    # Rule loading takes about two minutes; chunks wait in the queue meanwhile.
    digest = hashlib.sha256()
    pcap = PCAP_DIR / PCAPS[args.day]
    header: list[bytes] = []
    chunk: list[bytes] = []
    size = sent = number = retried = 0
    limit = args.limit_mb * 2**20 if args.limit_mb else None
    chunk_bytes = args.chunk_mb * 2**20
    t0 = time.time()

    def send() -> None:
        nonlocal chunk, size, number, sent, retried
        if not chunk:
            return
        wait_queue(QUEUE)
        data = b"".join(header) + b"".join(chunk)
        name = f"{number:05d}.pcapng"
        failed = deliver(name, data)
        if failed:
            retried += failed
            note(f"chunk {name} delivered after {failed} failed ssh attempt(s)")
        sent += len(data)
        number += 1
        chunk, size = [], 0
        if number % 5 == 0:
            note(f"sent {number} chunks, {sent / 2**30:.2f} GiB, {time.time() - t0:.0f} s")

    with open(pcap, "rb") as handle:
        in_header = True
        read = 0
        for kind, block in blocks(handle, digest):
            read += len(block)
            if kind == SHB:
                if chunk:
                    send()
                header, in_header = [shb_unknown_length(block)], True
                continue
            if kind == IDB and in_header:
                header.append(block)
                continue
            in_header = False
            chunk.append(block)
            size += len(block)
            if size >= chunk_bytes:
                send()
            if limit is not None and read >= limit:
                break
        send()
    note(f"all {number} chunks sent ({sent / 2**30:.2f} GiB) in {time.time() - t0:.0f} s; "
         f"failed ssh attempts on chunks: {retried}")
    full = digest.hexdigest()
    # Wait until Suricata has read and deleted every chunk, then stop it cleanly.
    wait_queue(1)
    time.sleep(30)
    ssh(f"kill -INT $(cat {remote_out}/suricata.pid)")
    while ssh(f"kill -0 $(cat {remote_out}/suricata.pid) 2>/dev/null && echo alive || true").strip() == "alive":
        time.sleep(5)
    while not ssh(f"cat {remote_out}/reader-done.txt 2>/dev/null || true").strip():
        time.sleep(2)
    ssh(f"cd {remote_out} && rm -f eve.json && date -u +%Y-%m-%dT%H:%M:%SZ > ended.txt")
    summary = ssh(f"cd {remote_out} && grep -E 'pcap: read|Alerts:|time elapsed|Error' suricata.log | tail -20; "
                  "echo alerts $(zcat eve-alerts.json.gz | wc -l)")
    note("suricata finished:\n" + summary)
    if limit is not None:
        note("smoke test: no hash check, nothing copied")
        return 0
    record = {"day": args.day, "variant": args.variant, "pcap": str(pcap), "pcap_sha256": full,
              "suricata": version, "et_open_sha256": ET_OPEN_SHA256,
              "local_rules_sha256": RULE_SHA256.get(args.variant), "chunks": number, "bytes_sent": sent,
              "chunk_ssh_retries": retried,
              "home_net": "[192.168.10.0/24]", "summary": summary}
    if args.rate_mb:
        record["send_rate_mib_s"] = args.rate_mb
    if args.vm_note:
        record["defender_vm"] = args.vm_note
    # The PCAP hash is checked before anything reaches the data drive: `cicids2017_a4 suricata` maps whatever
    # eve file is there, so a run over the wrong PCAP must never land in it. Its outputs stay on the Defender.
    frozen = frozen_pcap_sha256(args.day)
    if full != frozen:
        note(f"ERROR: the PCAP streamed is {full[:12]}, not the frozen {frozen[:12]}; nothing copied, "
             f"outputs left in ~/{remote_out}")
        return 2
    target = DATA_DIR / "a4" / "suricata" / args.variant
    target.mkdir(parents=True, exist_ok=True)
    for name in ("eve-alerts.json.gz", "suricata.log", "stats.log", "fast.log", "suricata.stdout", "started.txt",
                 "ended.txt"):
        local = target / (f"{args.day}.{name}" if name != "eve-alerts.json.gz" else f"{args.day}.eve-alerts.json.gz")
        for attempt in range(RETRIES + 1):
            copied = subprocess.run(["scp", "-q", *SSH_OPTIONS, f"{HOST}:{remote_out}/{name}", str(local)],
                                    check=False)
            if copied.returncode == 0:
                break
            if attempt == RETRIES:
                raise SystemExit(f"scp of {name} failed ({copied.returncode})")
            warn(f"scp of {name} failed, attempt {attempt + 1} of {RETRIES + 1}, again in {RETRY_WAIT} s")
            time.sleep(RETRY_WAIT)
    (target / f"{args.day}.run.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    ssh(f"rm -rf {remote_out}")
    note(f"copied to {target}; PCAP SHA-256 matches the freeze")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
