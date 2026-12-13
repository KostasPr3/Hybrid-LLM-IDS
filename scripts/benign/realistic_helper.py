#!/usr/bin/env python3
"""Helpers of scripts/benign/realistic.sh (Phase 5D, spec N1, N3): Python 3 standard library only.

Every stream binds to its own source address of the client pool 192.168.56.41-.51 (N1) and talks only to
the Victim 192.168.56.20. Subcommands:

- `plan`: the browsing profile of each address, drawn once from the seed (N3a: 3 light, 3 busy, 1 API
  poller, 1 polite crawler), one `address profile` line each;
- `udp`: DNS and NTP from one address (N3c): DNS queries at a rate drawn once in [rate-min, rate-max] per
  second, a burst of burst-min..burst-max queries for every line written to `--burst-fifo` (realistic.sh
  writes one per simulated page load), and an NTP client poll every ntp-min..ntp-max seconds;
- `api`: one keep-alive HTTP client that fetches a small JSON file every `--every` seconds (the API poller);
- `tcpcheck`: open and close a TCP connection every `--every` seconds, no data, no login (monitoring, N3b).

Each subcommand stops on its own after `--duration` seconds, or at once on SIGTERM (realistic.sh ends every
stream at its deadline, amendment of 2026-11-26), and prints its summary line either way. Not an attack tool: the rates are those of
normal clients, and the address checks below refuse anything outside the lab pool and the Victim.
"""

from __future__ import annotations

import argparse
import errno
import http.client
import os
import random
import select
import signal
import socket
import struct
import sys
import time

#: The benign source pool of the client VM (spec N1). `.40` is the client's own address and sends nothing.
POOL = tuple(f"192.168.56.{n}" for n in range(41, 52))
#: The only destination.
VICTIM = "192.168.56.20"
#: The local zone the Victim's dnsmasq answers (spec N8); scripts/victim/dnsmasq-lab.conf has the same names.
DNS_ZONE = "lab.internal"
DNS_NAMES = tuple(f"n{i:03d}.{DNS_ZONE}" for i in range(1, 101))
#: N3a: the eight browsing profiles, assigned to the eight browsing addresses by a seeded shuffle.
PROFILES = ("light", "light", "light", "busy", "busy", "busy", "api", "crawler")
NTP_EPOCH_OFFSET = 2208988800  # seconds from 1900-01-01 to 1970-01-01


class HelperError(Exception):
    """A refused address or a bad argument."""


class Stopped(Exception):
    """SIGTERM from realistic.sh at a deadline: the stream stops and still prints its summary."""


def _stop(signum, frame) -> None:
    raise Stopped()


def check_source(address: str) -> str:
    if address not in POOL:
        raise HelperError(f"source {address!r} is not in the benign pool {POOL[0]}-{POOL[-1].rsplit('.', 1)[1]}")
    return address


def check_target(address: str) -> str:
    if address != VICTIM:
        raise HelperError(f"target {address!r} is not the Victim {VICTIM}")
    return address


def plan(seed: int, sources: list[str]) -> list[tuple[str, str]]:
    """(address, profile) for the browsing addresses, the same for the same seed on every machine."""
    if len(sources) != len(PROFILES):
        raise HelperError(f"plan needs {len(PROFILES)} browsing addresses, got {len(sources)}")
    if len(set(sources)) != len(sources):
        raise HelperError("the browsing addresses must be distinct")
    for source in sources:
        check_source(source)
    profiles = list(PROFILES)
    random.Random(seed).shuffle(profiles)
    return list(zip(sources, profiles))


def dns_query(query_id: int, name: str) -> bytes:
    """A standard A query with recursion desired, as a stub resolver sends it."""
    header = struct.pack("!HHHHHH", query_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def ntp_request(now: float) -> bytes:
    """A 48-byte NTPv4 client request (mode 3) with the transmit timestamp set."""
    seconds = int(now) + NTP_EPOCH_OFFSET
    fraction = int((now % 1) * 2**32)
    return bytes([0x23]) + b"\x00" * 39 + struct.pack("!II", seconds & 0xFFFFFFFF, fraction & 0xFFFFFFFF)


def _bound_udp(source: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((source, 0))
    sock.setblocking(False)
    return sock


def _drain(sock: socket.socket) -> None:
    while True:
        try:
            sock.recv(4096)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return  # e.g. ICMP port unreachable reported on the next recv: ignore, keep going


def _send(sock: socket.socket, data: bytes, address: tuple[str, int]) -> None:
    try:
        sock.sendto(data, address)
    except OSError as exc:  # a full buffer or an unreachable port must not stop the stream
        if exc.errno not in (errno.EAGAIN, errno.ENOBUFS, errno.ECONNREFUSED):
            print(f"udp {address}: {exc}", file=sys.stderr)


def run_udp(args: argparse.Namespace, clock=time.monotonic) -> int:
    source, target = check_source(args.src), check_target(args.target)
    rng = random.Random(args.seed)
    rate = rng.uniform(args.dns_rate_min, args.dns_rate_max)
    dns, ntp = _bound_udp(source), _bound_udp(source)
    fifo = keep = None
    if args.burst_fifo:
        fifo = os.open(args.burst_fifo, os.O_RDONLY | os.O_NONBLOCK)
        keep = os.open(args.burst_fifo, os.O_WRONLY | os.O_NONBLOCK)  # so the last writer closing is not an EOF
    start = clock()
    end = start + args.duration
    next_dns = start + rng.expovariate(rate)
    next_ntp = start + rng.uniform(0, args.ntp_min)  # the first poll soon after the start, as after a boot
    query_id = rng.randrange(65536)
    sent = {"dns": 0, "burst": 0, "ntp": 0}

    def query() -> None:
        nonlocal query_id
        query_id += 1
        _send(dns, dns_query(query_id, rng.choice(DNS_NAMES)), (target, 53))

    try:
        while True:
            now = clock()
            if now >= end:
                break
            wait = max(0.0, min(next_dns, next_ntp, end) - now)
            readers = [dns, ntp] + ([fifo] if fifo is not None else [])
            ready, _, _ = select.select(readers, [], [], wait)
            if dns in ready:
                _drain(dns)
            if ntp in ready:
                _drain(ntp)
            if fifo is not None and fifo in ready:
                try:
                    data = os.read(fifo, 4096)
                except BlockingIOError:
                    data = b""
                for _ in range(data.count(b"\n")):
                    for _ in range(rng.randint(args.burst_min, args.burst_max)):
                        query()
                        sent["burst"] += 1
            now = clock()
            if now >= next_dns:
                query()
                sent["dns"] += 1
                next_dns = max(next_dns + rng.expovariate(rate), now)
            if now >= next_ntp:
                _send(ntp, ntp_request(time.time()), (target, 123))
                sent["ntp"] += 1
                next_ntp = now + rng.uniform(args.ntp_min, args.ntp_max)
    except Stopped:
        pass
    finally:
        for handle in (fifo, keep):
            if handle is not None:
                os.close(handle)
        dns.close()
        ntp.close()
    print(f"udp {source}: rate {rate:.2f}/s, sent {sent}", file=sys.stderr)
    return 0


def run_api(args: argparse.Namespace, clock=time.monotonic, sleep=time.sleep) -> int:
    source, target = check_source(args.src), check_target(args.target)
    start = clock()
    connection = None
    ok = failed = 0
    tick = 0
    try:
        while True:
            due = start + tick * args.every
            if due >= start + args.duration:
                break
            delay = due - clock()  # one read: the clock can pass `due` between a check and the sleep
            if delay > 0:
                sleep(delay)
            tick += 1
            try:
                if connection is None:
                    connection = http.client.HTTPConnection(target, 80, timeout=5, source_address=(source, 0))
                connection.request("GET", args.path, headers={"Connection": "keep-alive"})
                response = connection.getresponse()
                response.read()
                ok += 1
                if response.getheader("Connection", "").lower() == "close":
                    connection.close()
                    connection = None
            except (OSError, http.client.HTTPException) as exc:
                failed += 1
                print(f"api {source}: {exc}", file=sys.stderr)
                if connection is not None:
                    connection.close()
                connection = None
    except Stopped:
        pass
    if connection is not None:
        connection.close()
    print(f"api {source}: {ok} requests, {failed} failed", file=sys.stderr)
    return 0


def run_tcpcheck(args: argparse.Namespace, clock=time.monotonic, sleep=time.sleep) -> int:
    source, target = check_source(args.src), check_target(args.target)
    start = clock()
    ok = failed = 0
    tick = 0
    try:
        while True:
            due = start + tick * args.every
            if due >= start + args.duration:
                break
            delay = due - clock()  # one read: the clock can pass `due` between a check and the sleep
            if delay > 0:
                sleep(delay)
            tick += 1
            try:
                with socket.create_connection((target, args.port), timeout=5, source_address=(source, 0)):
                    ok += 1  # open, then close at once: a port check, no data, no login
            except OSError as exc:
                failed += 1
                print(f"tcpcheck {source} -> {target}:{args.port}: {exc}", file=sys.stderr)
    except Stopped:
        pass
    print(f"tcpcheck {source}: {ok} checks, {failed} failed", file=sys.stderr)
    return 0


def _positive(text: str) -> float:
    value = float(text)
    if not value > 0:
        raise argparse.ArgumentTypeError(f"must be > 0, got {text}")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="realistic_helper.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("sources", nargs="+")
    for name in ("udp", "api", "tcpcheck"):
        s = sub.add_parser(name)
        s.add_argument("--src", required=True)
        s.add_argument("--target", required=True)
        s.add_argument("--duration", type=_positive, required=True)
        if name == "udp":
            s.add_argument("--seed", type=int, required=True)
            s.add_argument("--dns-rate-min", type=_positive, default=0.2)
            s.add_argument("--dns-rate-max", type=_positive, default=2.0)
            s.add_argument("--burst-min", type=int, default=20)
            s.add_argument("--burst-max", type=int, default=50)
            s.add_argument("--ntp-min", type=_positive, default=16)
            s.add_argument("--ntp-max", type=_positive, default=64)
            s.add_argument("--burst-fifo")
        else:
            s.add_argument("--every", type=_positive, required=True)
        if name == "api":
            s.add_argument("--path", default="/lab/data.json")
        if name == "tcpcheck":
            s.add_argument("--port", type=int, default=22)
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            for address, profile in plan(args.seed, args.sources):
                print(address, profile)
            return 0
        if args.command == "udp":
            if not (args.dns_rate_min <= args.dns_rate_max and 0 <= args.burst_min <= args.burst_max
                    and args.ntp_min <= args.ntp_max):
                raise HelperError("every min must be <= its max (and the burst sizes >= 0)")
            return run_udp(args)
        if args.command == "api":
            return run_api(args)
        return run_tcpcheck(args)
    except HelperError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _stop)  # a stream stopped at its deadline still prints its summary
    raise SystemExit(main())
