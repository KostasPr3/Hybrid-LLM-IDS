"""Phase 1: capture packets from the Defender interface.

Two entry points:
- capture_packets(): wraps Scapy's callback-based AsyncSniffer behind a
  plain iterator so features/extractor.py can consume packets with a
  simple `for pkt in ...` loop.
- main(): a standalone CLI (`python -m ptyxiaki.capture.sniffer`) that
  calls scapy.sniff() directly and prints one formatted line per packet.

Needs root / CAP_NET_RAW on Linux (run inside the Defender VM, see
CLAUDE.md).
"""

import argparse
import logging
import queue
import socket
import struct
import threading
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

from scapy.all import AsyncSniffer, conf, sniff
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

logger = logging.getLogger(__name__)

# Linux socket option numbers that Python's socket module does not export.
# SO_RCVBUFFORCE sets the receive buffer past net.core.rmem_max, which needs
# CAP_NET_ADMIN (the capture already runs as root). PACKET_STATISTICS on
# SOL_PACKET is the drop counter tcpdump reports.
SO_RCVBUFFORCE = 33
SOL_PACKET = 263
PACKET_STATISTICS = 6

DEFAULT_RCVBUF_BYTES = 16 * 2**20
# setsockopt takes a C int, so 2048 MiB (2**31 bytes) raises OverflowError.
MAX_RCVBUF_MB = 2047


@dataclass
class CaptureStats:
    """What the kernel saw on the capture socket during one live run.

    kernel_packets is every packet that passed the BPF filter, dropped ones
    included (the kernel adds the drops in before reporting). kernel_drops is
    the part of it that never reached Python because the receive buffer was
    full. effective_rcvbuf is the buffer size as Linux reports it back.
    """

    kernel_packets: int = 0
    kernel_drops: int = 0
    effective_rcvbuf: int = 0


def set_receive_buffer(raw_socket: socket.socket, rcvbuf_bytes: int) -> int:
    """Give the capture socket an `rcvbuf_bytes` receive buffer; return the effective size.

    Scapy sets SO_RCVBUF to conf.bufsize (64 KiB, doubled to 128 KiB by the
    kernel) right after bind(). That is about 170 small packets, and a nmap
    burst overflows it: 75-90% of a 1000-port scan was dropped silently on
    the Defender. So the size is set here, after Scapy has built the socket.
    conf.bufsize is not used: it is global state and capped by rmem_max.
    """
    try:
        raw_socket.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, rcvbuf_bytes)
    except PermissionError:
        raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf_bytes)
        logger.warning(
            "no CAP_NET_ADMIN for SO_RCVBUFFORCE; fell back to SO_RCVBUF, "
            "so the buffer is capped by net.core.rmem_max"
        )
    effective = raw_socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    # Linux doubles the requested size for its own bookkeeping and reports
    # the doubled value. Less than double means rmem_max capped the request.
    logger.info(
        "capture receive buffer: requested %d bytes, Linux reports %d (%.1f MiB, "
        "twice the request unless capped)",
        rcvbuf_bytes,
        effective,
        effective / 2**20,
    )
    return effective


def read_kernel_stats(raw_socket: socket.socket, stats: CaptureStats) -> None:
    """Add the socket's PACKET_STATISTICS counters to `stats`.

    Reading the counters resets them in the kernel, so every read is added
    to the running totals rather than replacing them.
    """
    data = raw_socket.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
    packets, drops = struct.unpack("II", data)
    stats.kernel_packets += packets
    stats.kernel_drops += drops


def capture_summary_lines(stats: CaptureStats) -> list[str]:
    """The capture counters for a CLI's closing summary on stderr.

    A run that lost packets in the kernel is marked loudly: every count and
    alert from it undercounts the traffic.
    """
    lines = [
        f"capture_kernel_packets: {stats.kernel_packets}",
        f"capture_kernel_drops: {stats.kernel_drops}",
    ]
    if stats.kernel_drops > 0:
        lines.append(f"WARNING: kernel dropped {stats.kernel_drops} packets - results undercount the traffic")
    return lines


def capture_packets(
    iface: str,
    bpf_filter: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    idle_yield: bool = False,
    rcvbuf_bytes: int = DEFAULT_RCVBUF_BYTES,
    stats: CaptureStats | None = None,
) -> Iterator[Packet | None]:
    """Yield packets sniffed on `iface` as they arrive.

    `count` and `timeout` behave like Scapy's `sniff()`: 0 / None means
    unbounded. Stopping iteration early (e.g. `break`) stops the sniffer
    via the `finally` block.

    With `idle_yield=True`, every 0.2 s poll that found no packet yields
    `None` instead of looping silently. The live detection path needs those
    idle ticks to seal a window after traffic stops (see
    features/extractor.py::extract_windows_live); the default False keeps
    the plain "packets only" iterator that other callers expect.

    The capture socket is built here rather than by AsyncSniffer, so its
    receive buffer can be raised to `rcvbuf_bytes` (see set_receive_buffer).
    Pass a CaptureStats as `stats` to get the kernel's packet and drop
    counts; they are filled in when the capture ends, before the socket
    closes, including on Ctrl+C.
    """
    if stats is None:
        stats = CaptureStats()
    # conf.L2listen is L2ListenSocket on Linux: the socket AsyncSniffer would
    # have opened itself, with the same filter and promiscuous-mode handling.
    capture_socket = conf.L2listen(iface=iface, filter=bpf_filter)
    try:
        stats.effective_rcvbuf = set_receive_buffer(capture_socket.ins, rcvbuf_bytes)
    except BaseException:
        capture_socket.close()
        raise

    q: "queue.Queue[Packet]" = queue.Queue()
    # AsyncSniffer sets `running` inside its own thread, so right after
    # start() it can still read False, and the loop below would end the
    # capture at once. Wait until the thread says it is sniffing.
    started = threading.Event()
    sniffer = AsyncSniffer(
        opened_socket=capture_socket,
        store=False,
        count=count,
        prn=q.put,
        started_callback=started.set,
    )
    sniffer.start()
    started.wait(timeout=5.0)
    deadline = time.monotonic() + timeout if timeout is not None else None

    try:
        while True:
            if deadline is not None and sniffer.running and time.monotonic() >= deadline:
                sniffer.stop()
            if not sniffer.running and q.empty():
                break
            try:
                yield q.get(timeout=0.2)
            except queue.Empty:
                if idle_yield:
                    yield None
    finally:
        # AsyncSniffer leaves a socket it was given open, so it is closed
        # here, after its counters are read.
        try:
            if sniffer.running:
                sniffer.stop()
            try:
                read_kernel_stats(capture_socket.ins, stats)
            except OSError as exc:
                # Never let the counters mask whatever ended the capture.
                logger.warning("could not read the kernel drop counters: %s", exc)
        finally:
            capture_socket.close()


def _classify_protocol(pkt: Packet) -> str:
    """Return "TCP", "UDP", "ICMP", or "OTHER" for `pkt`."""
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


def _format_packet(pkt: Packet) -> str | None:
    """Format one packet as `HH:MM:SS.mmm PROTO src[:port] -> dst[:port] [FLAGS] size`.

    ICMP has no ports (shows `type=<n>` instead); `[FLAGS]` is TCP-only.
    Only TCP/UDP/ICMP-over-IP packets are formatted; anything else (ARP,
    IPv6, ...) is skipped by returning None.
    """
    if not pkt.haslayer(IP):
        return None
    ip_layer = pkt[IP]
    ts = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    size = len(pkt)
    proto = _classify_protocol(pkt)

    if proto == "TCP":
        tcp_layer = pkt[TCP]
        flags = str(tcp_layer.flags)
        return f"{ts} TCP {ip_layer.src}:{tcp_layer.sport} -> {ip_layer.dst}:{tcp_layer.dport} [{flags}] {size}"
    if proto == "UDP":
        udp_layer = pkt[UDP]
        return f"{ts} UDP {ip_layer.src}:{udp_layer.sport} -> {ip_layer.dst}:{udp_layer.dport} {size}"
    if proto == "ICMP":
        icmp_layer = pkt[ICMP]
        return f"{ts} ICMP {ip_layer.src} -> {ip_layer.dst} type={icmp_layer.type} {size}"
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Sniff packets on an interface and print one formatted line per packet.")
    parser.add_argument("--iface", default="enp0s8", help="network interface to sniff on (default: enp0s8)")
    parser.add_argument("--bpf", dest="bpf_filter", default=None, help="BPF filter, e.g. 'tcp or icmp'")
    parser.add_argument("--count", type=int, default=0, help="stop after N packets (0 = unbounded)")
    args = parser.parse_args()

    counts: Counter[str] = Counter()

    def handle(pkt: Packet) -> None:
        counts[_classify_protocol(pkt)] += 1
        line = _format_packet(pkt)
        if line is not None:
            print(line)

    # sniff() catches Ctrl+C internally and returns the packets seen so
    # far, so this print runs on Ctrl+C too, not just on --count reached.
    sniff(iface=args.iface, filter=args.bpf_filter, count=args.count, store=False, prn=handle)

    print(f"--- {sum(counts.values())} packets captured ---")
    for proto in ("TCP", "UDP", "ICMP", "OTHER"):
        if counts[proto]:
            print(f"{proto}: {counts[proto]}")


if __name__ == "__main__":
    main()
