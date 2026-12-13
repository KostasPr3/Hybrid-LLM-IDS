"""Phase 1: turn packets into time-windowed JSON feature records.

Groups packets into fixed-size windows keyed on packet capture time (not
wall-clock, so this also replays cleanly from a saved pcap), and within
each window aggregates per source IP into a record shaped for detect/rules.py
and for the eventual labeled dataset:

    {"ts": "2026-09-21T21:52:00Z", "window_end": "...", "src_ip": "...",
     "src_macs": ["08:00:27:..."],
     "features": {"packet_rate": ..., "window_seconds": ..., "syn_count": ...,
                  "ack_count": ..., "syn_ack_ratio": ..., "unique_ports": ...,
                  "conns_per_ip": ..., "protocol_counts": {"tcp": .., "udp": .., "icmp": ..},
                  "new_conns": ..., "new_conns_per_port": {"80": ..},
                  "completed_conns_per_port": {"80": ..}, "http_requests": ...,
                  "recent_horizon_seconds": 60.0,
                  "recent_new_conns_per_port": {"22": ..},
                  "recent_completed_conns_per_port": {"22": ..}},
     "label": null}

The connection features (Phase 2C.1) count what a source *opened*: a pure SYN
(SYN set, ACK clear) is a new connection, and the source's own ACK on the same
(dst_ip, dst_port, src_port) completes it, in the same window or the next one.
The `recent_*` features sum a source's per-port counts over the last
`recent_horizon_seconds` of window time. That short memory lives here, not in
the rules, so every rule stays a function of one record and the Phase 3 LLM
sees the same information a rule does.

`src_macs` is identity metadata, not a feature (Phase 2B.1): the distinct
Ethernet source MACs seen for that source IP in that window, sorted, empty
when the packets carry no Ethernet header. It lives outside `features` so the
feature schema, and whatever is built on it, does not change.

Standalone CLI (`python -m ptyxiaki.features.extractor --iface enp0s8` or
`--pcap capture.pcap`) prints one such record per line (JSON Lines) to stdout.
The live path seals an idle window on a timer (WindowAggregator.tick), so the
last window of an attack still appears after the traffic stops.
"""

import argparse
import json
import logging
import re
import sys
import time
from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import PcapReader

DEFAULT_WINDOW_SECONDS = 2.0

# How far back the recent_* features reach, in window time (Phase 2C.1).
RECENT_HORIZON_SECONDS = 60.0

# Source IPs whose recent per-port counts are kept. The least recently updated
# goes first, so a forged-source flood of random IPs cannot grow the memory.
MAX_RECENT_SOURCES = 4096

# Half-open connections: pure SYN tuples waiting for the source's ACK. Bounded
# per source (a SYN flood fills only its own share) and in total (a flood from
# many forged sources).
MAX_PENDING_PER_SOURCE = 1024
MAX_PENDING_TOTAL = 16384

# The per-port dicts keep this many ports, the busiest first, so a 1000-port
# scan does not put 1000 keys into every record (and into the Phase 3 prompt).
MAX_PORTS_PER_RECORD = 10

# Destination ports whose TCP payload is read for HTTP request lines.
HTTP_PORTS = frozenset({80})

# Ports the detection rules key on. The size cap above must never hide one of
# them, or a rule reads 0 for a port that is under attack (e.g. ssh_bruteforce
# counting the SSH port while a connect-scan fills the busiest ten). They are
# always kept in the per-port dicts when they carry any count. 22 is
# ssh_bruteforce's default port; a rule configured to a non-standard port is a
# known gap, noted in the Phase 2C.1 spec.
MONITORED_PORTS = frozenset({22}) | HTTP_PORTS

# A request line at the start of a segment, or after the blank line that ends
# the previous request (pipelining): method, one space, a non-space byte.
_HTTP_REQUEST_LINE = re.compile(
    rb"(?:\A|\r\n\r\n)(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT) [^ \r\n]"
)

logger = logging.getLogger(__name__)

# Called with (sender IP, sender MAC) for every ARP request and reply seen.
# The mitigation layer uses it to learn IP-to-MAC bindings (Phase 2B.1).
ArpSink = Callable[[str, str], None]

# ARP opcodes: who-has (request) and is-at (reply).
_ARP_OPS = (1, 2)


@dataclass
class _FlowAccumulator:
    packet_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    tcp_count: int = 0
    udp_count: int = 0
    icmp_count: int = 0
    dst_ports: set[int] = field(default_factory=set)
    connections: set[tuple[str, int]] = field(default_factory=set)
    src_macs: set[str] = field(default_factory=set)
    # (dst_ip, dst_port, src_port) of every pure SYN, so a retransmission counts once.
    syn_tuples: set[tuple[str, int, int]] = field(default_factory=set)
    completed_per_port: Counter = field(default_factory=Counter)
    http_requests: int = 0


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Divide, treating a zero denominator as "return the numerator".

    Quirk worth knowing: with denominator == 0 the result is the raw count, so
    syn_ack_ratio == 40.0 can mean "40 SYN and 0 ACK" or "400 SYN and 10 ACK".
    Kept as-is for backward compatibility with records already captured; rules
    that need to tell those apart read the raw syn_count / ack_count features.
    """
    if denominator == 0:
        return float(numerator)
    return numerator / denominator


def _top_ports(counts: Counter) -> dict[str, int]:
    """The MAX_PORTS_PER_RECORD busiest ports, ties to the lower port, as {"port": count}.

    The monitored service ports are always kept when they carry a count, even
    below the cap, so a rule never reads 0 for a port pushed out by busier ones.
    """
    busiest = sorted((item for item in counts.items() if item[1] > 0), key=lambda item: (-item[1], item[0]))
    kept = {str(port): count for port, count in busiest[:MAX_PORTS_PER_RECORD]}
    for port in sorted(MONITORED_PORTS):
        count = counts.get(port, 0)
        if count > 0:
            kept[str(port)] = count
    return kept


def count_http_requests(payload: bytes) -> int:
    """HTTP request lines in one TCP payload: at its start, and after each blank line."""
    return len(_HTTP_REQUEST_LINE.findall(payload))


def _window_start(pkt_time: float, window_seconds: float) -> float:
    return (pkt_time // window_seconds) * window_seconds


def _iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class WindowAggregator:
    """Group packets into fixed-size time windows and seal them into records.

    Windows are keyed on packet capture time (`pkt.time`, epoch seconds), so a
    PCAP replays exactly the same way it was captured. Three entry points, so
    that both the offline path and the live IPS path can use one implementation:

    - `add(pkt)`      feed one packet; returns the records sealed by it (usually []);
    - `tick(now)`     seal the open window if it has expired (live path, see below);
    - `flush()`       seal whatever is still open (shutdown, or end of a PCAP).

    ARP packets are not windowed. With `on_arp` set, each ARP request or
    reply is handed to it as (sender IP, sender MAC) the moment it is added;
    without it they are skipped like any other non-IP packet.

    Clock: `now` in `tick()` must come from the *same clock as `pkt.time`*, i.e.
    `time.time()`, not a monotonic clock. Window keys come from packet
    timestamps, so mixing in a monotonic clock would break PCAP
    reproducibility. Known limitation: a system clock jump during a live run
    can mis-time one window.
    """

    def __init__(
        self,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        idle_grace: float = 0.5,
        on_arp: ArpSink | None = None,
        recent_horizon_seconds: float = RECENT_HORIZON_SECONDS,
    ) -> None:
        self.window_seconds = window_seconds
        self.idle_grace = idle_grace
        self.on_arp = on_arp
        self.recent_horizon_seconds = recent_horizon_seconds
        self._current_start: float | None = None
        self._last_sealed_start: float | None = None
        self._by_src: dict[str, _FlowAccumulator] = defaultdict(_FlowAccumulator)
        # source IP -> {(dst_ip, dst_port, src_port): start of the SYN's window}.
        self._pending: dict[str, dict[tuple[str, int, int], float]] = {}
        self._pending_total = 0
        # source IP -> (window_end, new per port, completed per port) of its
        # recent windows, oldest first. The dict itself is kept in LRU order.
        self._recent: OrderedDict[str, deque[tuple[float, Counter, Counter]]] = OrderedDict()
        self._recent_entries_per_source = int(recent_horizon_seconds // window_seconds) + 1
        self._caps_logged = False
        # Memory-cap counters, logged once at flush() when nonzero.
        self.stats: dict[str, int] = {"pending_syn_dropped": 0, "recent_state_evictions": 0}

    def add(self, pkt: Packet) -> list[dict]:
        """Fold one packet into the current window.

        Returns the records of the previous window if this packet belongs to a
        later one, otherwise an empty list. Packets without an IP layer are
        skipped, except that ARP goes to `on_arp` first.
        """
        if not pkt.haslayer(IP):
            if self.on_arp is not None and pkt.haslayer(ARP):
                arp = pkt[ARP]
                if arp.op in _ARP_OPS:
                    self.on_arp(str(arp.psrc), str(arp.hwsrc).lower())
            return []
        ip_layer = pkt[IP]
        start = _window_start(float(pkt.time), self.window_seconds)

        if self._last_sealed_start is not None and start <= self._last_sealed_start:
            # This window was already sealed (usually by tick(), after the
            # capture went quiet for idle_grace). Reopening it would emit a
            # second record with the same ts / window_end / src_ip and corrupt
            # the dataset, so the packet folds forward into the window after
            # the sealed one instead.
            start = self._last_sealed_start + self.window_seconds

        sealed: list[dict] = []
        if self._current_start is None:
            self._current_start = start
        elif start > self._current_start:
            sealed = self._seal()
            self._current_start = start
        # start <= current: same window, or a late/out-of-order packet - fold
        # into the current window either way.
        # TODO(limitation): a late packet is counted in the *current* window
        # instead of reopening the window it belongs to. Deliberate
        # trade-off for simplicity - at 2 s windows the effect is negligible,
        # and reopening a sealed window would mean re-running detection on it.
        # Candidate for the thesis limitations section.

        acc = self._by_src[ip_layer.src]
        acc.packet_count += 1
        if pkt.haslayer(Ether):
            acc.src_macs.add(str(pkt[Ether].src).lower())

        dst_port = None
        if pkt.haslayer(TCP):
            acc.tcp_count += 1
            tcp_layer = pkt[TCP]
            dst_port = tcp_layer.dport
            flags = tcp_layer.flags
            if "S" in flags:
                acc.syn_count += 1
            if "A" in flags:
                acc.ack_count += 1
            conn = (ip_layer.dst, dst_port, tcp_layer.sport)
            if "S" in flags and "A" not in flags:
                # A SYN whose tuple is still waiting for its ACK - from this
                # window or a previous one - is a retransmission of the same
                # attempt, not a new connection: restart its wait, do not count
                # it again. A genuine reconnect picks a fresh source port, so
                # its tuple is not pending and it counts.
                already_pending = conn in self._pending.get(ip_layer.src, {})
                if already_pending:
                    self._track_pending(ip_layer.src, conn)
                elif conn not in acc.syn_tuples:
                    acc.syn_tuples.add(conn)
                    self._track_pending(ip_layer.src, conn)
            elif "A" in flags and "S" not in flags and "R" not in flags:
                self._complete_pending(ip_layer.src, conn, acc)
            if dst_port in HTTP_PORTS:
                acc.http_requests += count_http_requests(bytes(tcp_layer.payload))
        elif pkt.haslayer(UDP):
            acc.udp_count += 1
            dst_port = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            acc.icmp_count += 1

        if dst_port is not None:
            acc.dst_ports.add(dst_port)
            acc.connections.add((ip_layer.dst, dst_port))

        return sealed

    def _track_pending(self, src_ip: str, conn: tuple[str, int, int]) -> None:
        """Remember a new connection until the source ACKs it, within the caps."""
        pending = self._pending.get(src_ip)
        if pending is not None and conn in pending:
            # A new SYN on a tuple still waiting (a reconnect): restart its wait.
            pending[conn] = self._current_start
            return
        if (pending is not None and len(pending) >= MAX_PENDING_PER_SOURCE) or self._pending_total >= MAX_PENDING_TOTAL:
            if self.stats["pending_syn_dropped"] == 0:
                logger.warning(
                    "half-open connection memory full (%d per source, %d in total) at a SYN from %s: "
                    "SYNs over the cap are not tracked and cannot count as completed",
                    MAX_PENDING_PER_SOURCE,
                    MAX_PENDING_TOTAL,
                    src_ip,
                )
            self.stats["pending_syn_dropped"] += 1
            return
        self._pending.setdefault(src_ip, {})[conn] = self._current_start
        self._pending_total += 1

    def _complete_pending(self, src_ip: str, conn: tuple[str, int, int], acc: _FlowAccumulator) -> None:
        """Count a waiting connection as completed by this ACK, once."""
        pending = self._pending.get(src_ip)
        if pending is None or conn not in pending:
            return
        syn_start = pending.pop(conn)
        self._pending_total -= 1
        if not pending:
            del self._pending[src_ip]
        # Sealing expires by window, so after a quiet gap a SYN from two or more
        # windows back can still be waiting here; it no longer counts.
        if syn_start >= self._current_start - self.window_seconds:
            acc.completed_per_port[conn[1]] += 1

    def _expire_pending(self, sealed_start: float) -> None:
        """Drop the half-open tuples whose SYN came before the window just sealed.

        A SYN waits through its own window and the next one, so a handshake
        that straddles a window boundary still completes.
        """
        for src_ip in list(self._pending):
            pending = self._pending[src_ip]
            for conn in [conn for conn, start in pending.items() if start < sealed_start]:
                del pending[conn]
                self._pending_total -= 1
            if not pending:
                del self._pending[src_ip]

    def _recent_counts(
        self, src_ip: str, window_end: float, new: Counter, completed: Counter
    ) -> tuple[Counter, Counter]:
        """Add this window to the source's memory and sum what is within the horizon."""
        history = self._recent.get(src_ip)
        if history is None:
            history = deque(maxlen=self._recent_entries_per_source)
        oldest_kept = window_end - self.recent_horizon_seconds
        while history and history[0][0] <= oldest_kept:
            history.popleft()
        if new or completed:
            history.append((window_end, new, completed))

        if history:
            self._recent[src_ip] = history
            self._recent.move_to_end(src_ip)
            while len(self._recent) > MAX_RECENT_SOURCES:
                evicted, _ = self._recent.popitem(last=False)
                if self.stats["recent_state_evictions"] == 0:
                    logger.warning(
                        "recent-connection memory full (%d sources): forgetting the least recently seen, from %s on",
                        MAX_RECENT_SOURCES,
                        evicted,
                    )
                self.stats["recent_state_evictions"] += 1
        else:
            self._recent.pop(src_ip, None)

        recent_new: Counter = Counter()
        recent_completed: Counter = Counter()
        for _, window_new, window_completed in history:
            recent_new.update(window_new)
            recent_completed.update(window_completed)
        return recent_new, recent_completed

    def tick(self, now: float) -> list[dict]:
        """Seal the open window if it has expired, without waiting for a packet.

        `now` is epoch seconds on the same clock as `pkt.time` (see the class
        docstring). The window is sealed once `now` has passed its end by
        `idle_grace`, which gives slightly late packets a chance to land
        first. Returns [] when no window is open or the window is still live.
        """
        if self._current_start is None:
            return []
        if now >= self._current_start + self.window_seconds + self.idle_grace:
            return self._seal()
        return []

    def flush(self) -> list[dict]:
        """Seal the open window, if any. Calling this twice returns [] the second time.

        A run that hit a memory cap says so here, once, with the totals.
        """
        records = self._seal()
        if any(self.stats.values()) and not self._caps_logged:
            self._caps_logged = True
            logger.warning(
                "extractor memory caps hit: pending_syn_dropped=%d recent_state_evictions=%d",
                self.stats["pending_syn_dropped"],
                self.stats["recent_state_evictions"],
            )
        return records

    def _seal(self) -> list[dict]:
        """Turn the open window into records and reset to "no window open"."""
        if self._current_start is None:
            return []

        window_end = self._current_start + self.window_seconds
        records = []
        for src_ip, acc in self._by_src.items():
            new_per_port = Counter(conn[1] for conn in acc.syn_tuples)
            recent_new, recent_completed = self._recent_counts(
                src_ip, window_end, new_per_port, acc.completed_per_port
            )
            records.append({
                "ts": _iso(self._current_start),
                "window_end": _iso(window_end),
                "src_ip": src_ip,
                "src_macs": sorted(acc.src_macs),
                "features": {
                    "packet_count": acc.packet_count,
                    "packet_rate": acc.packet_count / self.window_seconds,
                    # The exact window length, so a consumer never has to
                    # re-derive it from the two timestamps, which are rounded
                    # to whole seconds.
                    "window_seconds": self.window_seconds,
                    "syn_count": acc.syn_count,
                    "ack_count": acc.ack_count,
                    "syn_ack_ratio": _safe_ratio(acc.syn_count, acc.ack_count),
                    "unique_ports": len(acc.dst_ports),
                    "conns_per_ip": len(acc.connections),
                    "protocol_counts": {
                        "tcp": acc.tcp_count,
                        "udp": acc.udp_count,
                        "icmp": acc.icmp_count,
                    },
                    "new_conns": len(acc.syn_tuples),
                    "new_conns_per_port": _top_ports(new_per_port),
                    "completed_conns_per_port": _top_ports(acc.completed_per_port),
                    "http_requests": acc.http_requests,
                    "recent_horizon_seconds": self.recent_horizon_seconds,
                    "recent_new_conns_per_port": _top_ports(recent_new),
                    "recent_completed_conns_per_port": _top_ports(recent_completed),
                },
                "label": None,
            })
        self._by_src.clear()
        self._expire_pending(self._current_start)
        self._last_sealed_start = self._current_start
        self._current_start = None
        return records


def extract_windows(
    packets: Iterable[Packet],
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    on_arp: ArpSink | None = None,
) -> Iterator[dict]:
    """Yield one feature record per (time window, source IP), for a finite source.

    A window is sealed as soon as a packet from a later window is seen, and
    whatever is still open is sealed when `packets` runs out - so this is the
    right entry point for a PCAP. A live capture that goes quiet never seals
    its last window here: use `extract_windows_live()` for that (Phase 2A).
    """
    aggregator = WindowAggregator(window_seconds, on_arp=on_arp)
    for pkt in packets:
        yield from aggregator.add(pkt)
    yield from aggregator.flush()


def extract_windows_live(
    packets_or_none: Iterable[Packet | None],
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    idle_grace: float = 0.5,
    on_arp: ArpSink | None = None,
) -> Iterator[dict]:
    """Yield feature records from a live capture that may go quiet.

    Feed it `capture_packets(..., idle_yield=True)`: a packet is folded into
    the current window, and a `None` (an idle poll) asks the aggregator
    whether the window has expired. That is what makes the last window of an
    attack appear ~`window_seconds + idle_grace` after the traffic stops,
    instead of waiting for the next packet that may never come.

    A Ctrl+C that lands inside the capture loop still seals the open window,
    so no partial window is lost on shutdown.
    """
    aggregator = WindowAggregator(window_seconds, idle_grace, on_arp)
    try:
        for item in packets_or_none:
            if item is None:
                yield from aggregator.tick(time.time())
            else:
                yield from aggregator.add(item)
    except KeyboardInterrupt:
        pass
    yield from aggregator.flush()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract time-windowed feature records from live traffic or a PCAP file, one JSON record per line."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--iface", help="capture live on this interface, e.g. enp0s8")
    source.add_argument("--pcap", help="read packets from this PCAP file instead of live capture")
    parser.add_argument("--bpf", dest="bpf_filter", default=None, help="live capture only: BPF filter, e.g. 'tcp or icmp'")
    parser.add_argument("--count", type=int, default=0, help="live capture only: stop after N packets (0 = unbounded)")
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        help=f"window size in seconds (default: {DEFAULT_WINDOW_SECONDS})",
    )
    parser.add_argument(
        "--rcvbuf-mb",
        type=int,
        default=16,
        help="live capture only: capture socket receive buffer in MiB; Scapy's default drops most of a burst (default: 16)",
    )
    args = parser.parse_args()
    from ptyxiaki.capture.sniffer import MAX_RCVBUF_MB

    if not 1 <= args.rcvbuf_mb <= MAX_RCVBUF_MB:
        parser.error(f"--rcvbuf-mb must be between 1 and {MAX_RCVBUF_MB}, got {args.rcvbuf_mb}")
    # Logs go to stderr, so stdout stays one JSON record per line.
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if args.pcap:
        for record in extract_windows(PcapReader(args.pcap), args.window_seconds):
            print(json.dumps(record), flush=True)
        return

    from ptyxiaki.capture.sniffer import CaptureStats, capture_packets, capture_summary_lines

    stats = CaptureStats()
    packets = capture_packets(
        args.iface,
        args.bpf_filter,
        args.count,
        idle_yield=True,
        rcvbuf_bytes=args.rcvbuf_mb * 2**20,
        stats=stats,
    )
    try:
        for record in extract_windows_live(packets, args.window_seconds):
            print(json.dumps(record), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        # Closing the capture is what reads the kernel drop counters.
        packets.close()
        for line in capture_summary_lines(stats):
            print(line, file=sys.stderr)


if __name__ == "__main__":
    main()
