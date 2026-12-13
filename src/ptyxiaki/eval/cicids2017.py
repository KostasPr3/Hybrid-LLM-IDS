"""Phase 5C (spec docs/specs/phase-5c-cicids2017.md): CIC-IDS2017 ground truth and the A2 checks.

Everything here is new and is used only for the public dataset; no lab code path changes.

- `scan_pcap`: one fast pass over a day's PCAP (pcap or pcapng, read with `struct`, not Scapy). It
  records the file's SHA-256 (C2), packet counts and time order, and a per-second table of every packet
  to or from the attack side (the NAT address 172.16.0.1 and the external attackers 205.174.165.0/24),
  keyed by (second, src, dst, protocol, port, direction). That table is what the ground truth is
  measured from (C5), and what the C6 label check and the DDoS LOIT check (C1) read.
- `SCHEDULE`: the attacks of the dataset page, in the page's local time, each with its class or
  `OUT_OF_SCOPE` (C1).
- `estimate_offset`: the time-zone offset between the page and the PCAP timestamps, found from the data
  (C5): the whole-hour offset that puts the most attack packets inside the documented intervals.
- `measure_episodes` / `port_scan_runs` / `manifest_lines`: the manifest. `t_start` / `t_end` are the
  first and last packet from the source to the victim on the attack's port inside the documented
  interval (C5). The existing `label.py` then labels the records unchanged.
- `label_stream`: `label.label_for_record` over a day's records, one line at a time (a day is ~1M
  records, too many to hold in memory with `read_jsonl` on this machine), with the histogram by source
  group.
"""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import mmap
import socket
import struct
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ptyxiaki.eval.label import Episode, label_for_record
from ptyxiaki.eval.site import Site
from ptyxiaki.eval.timeutil import parse_iso, to_iso

OUT_OF_SCOPE = "OUT_OF_SCOPE"

# The attack side as the page describes it: the firewall's inside address (the NAT) and the external
# attacker subnet. The scan keeps every packet from or to these addresses.
NAT_ADDRESS = "172.16.0.1"
ATTACK_SIDE_NETS = (ipaddress.ip_network("172.16.0.0/24"), ipaddress.ip_network("205.174.165.0/24"))

WEB_SERVER = "192.168.10.50"
UBUNTU_SERVER = "192.168.10.51"

# Ports whose TCP payload is checked for HTTP request lines (the extractor's HTTP_PORTS).
HTTP_PORT = 80

# Row layout of the scan's per-second table: the key, then the counters.
ROW_KEY = ("second", "src", "dst", "proto", "port", "forward")
ROW_VALUES = ("packets", "syn_only", "payload_packets", "payload_bytes", "http_requests", "rst", "fin",
              "first_ts", "last_ts")

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


# --- the schedule (dataset page, read 2026-11-20; local time, no time zone given) --------------------

@dataclass(frozen=True)
class Attack:
    day: str  # monday | tuesday | wednesday | friday
    name: str
    attack_type: str  # a class of the thesis, or OUT_OF_SCOPE
    local_start: str  # "YYYY-MM-DD HH:MM", the page's local time
    local_end: str
    victim: str
    proto: str  # tcp | any
    port: int | None  # None: any port (port scans)

    def utc_interval(self, offset_hours: int) -> tuple[float, float]:
        """The documented interval in epoch seconds, for local = UTC + offset_hours."""
        return _local_to_epoch(self.local_start, offset_hours), _local_to_epoch(self.local_end, offset_hours) + 59.999


#: C1. DDoS LOIT is HTTP_FLOOD only if A2 shows an HTTP request flood (`ddos_check`); it is listed with
#: the class it would take, and A2 reports the check.
SCHEDULE: tuple[Attack, ...] = (
    Attack("tuesday", "FTP-Patator", OUT_OF_SCOPE, "2017-07-04 09:20", "2017-07-04 10:20", WEB_SERVER, "tcp", 21),
    Attack("tuesday", "SSH-Patator", "SSH_BRUTEFORCE", "2017-07-04 14:00", "2017-07-04 15:00", WEB_SERVER, "tcp", 22),
    Attack("wednesday", "DoS slowloris", OUT_OF_SCOPE, "2017-07-05 09:47", "2017-07-05 10:10", WEB_SERVER, "tcp", 80),
    Attack("wednesday", "DoS Slowhttptest", OUT_OF_SCOPE, "2017-07-05 10:14", "2017-07-05 10:35", WEB_SERVER, "tcp", 80),
    Attack("wednesday", "DoS Hulk", "HTTP_FLOOD", "2017-07-05 10:43", "2017-07-05 11:00", WEB_SERVER, "tcp", 80),
    Attack("wednesday", "DoS GoldenEye", "HTTP_FLOOD", "2017-07-05 11:10", "2017-07-05 11:23", WEB_SERVER, "tcp", 80),
    Attack("wednesday", "Heartbleed", OUT_OF_SCOPE, "2017-07-05 15:12", "2017-07-05 15:32", UBUNTU_SERVER, "tcp", 444),
    Attack("friday", "PortScan", "PORT_SCAN", "2017-07-07 13:55", "2017-07-07 15:29", WEB_SERVER, "any", None),
    Attack("friday", "DDoS LOIT", "HTTP_FLOOD", "2017-07-07 15:56", "2017-07-07 16:16", WEB_SERVER, "tcp", 80),
)


def _local_to_epoch(text: str, offset_hours: int) -> float:
    local = datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=timezone(timedelta(hours=offset_hours)))
    return local.timestamp()


# --- raw PCAP / PCAPNG reader -------------------------------------------------------------------------

class PcapError(ValueError):
    """The file is not a PCAP or PCAPNG file this reader understands."""


_CLASSIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_HASH_STEP = 64 * 2**20


class _HashedMap:
    """A read-only map of the file, hashed in order as the parser moves through it."""

    def __init__(self, path: str | Path) -> None:
        self._handle = open(path, "rb")  # noqa: SIM115 - closed by close()
        self.size = Path(path).stat().st_size
        self.data = mmap.mmap(self._handle.fileno(), 0, access=mmap.ACCESS_READ) if self.size else b""
        self._sha = hashlib.sha256()
        self._hashed = 0

    def advance(self, offset: int) -> None:
        while offset - self._hashed >= _HASH_STEP:
            self._sha.update(self.data[self._hashed:self._hashed + _HASH_STEP])
            self._hashed += _HASH_STEP

    def finish(self) -> str:
        if self._hashed < self.size:
            self._sha.update(self.data[self._hashed:self.size])
            self._hashed = self.size
        return self._sha.hexdigest()

    def close(self) -> None:
        if isinstance(self.data, mmap.mmap):
            self.data.close()
        self._handle.close()


def _iter_classic(hm: _HashedMap, endian: str, unit: float) -> Iterator[tuple[float, int, int, int]]:
    data, size = hm.data, hm.size
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    record = struct.Struct(endian + "IIII")
    off = 24
    while off + 16 <= size:
        sec, frac, caplen, _ = record.unpack_from(data, off)
        off += 16
        if off + caplen > size:
            break  # a cut last record
        yield sec + frac * unit, linktype, off, caplen
        off += caplen
        hm.advance(off)


def _idb_resolution(data, start: int, end: int, endian: str) -> tuple[float, int]:
    """(seconds per tick, offset in seconds) from an Interface Description Block's options."""
    unit, ts_offset = 1e-6, 0
    off = start
    while off + 4 <= end:
        code, length = struct.unpack_from(endian + "HH", data, off)
        if code == 0:
            break
        value = off + 4
        if code == 9 and length >= 1:
            raw = data[value]
            unit = 2.0 ** -(raw & 0x7F) if raw & 0x80 else 10.0 ** -raw
        elif code == 14 and length >= 8:
            ts_offset = struct.unpack_from(endian + "q", data, value)[0]
        off = value + ((length + 3) & ~3)
    return unit, ts_offset


def _iter_pcapng(hm: _HashedMap) -> Iterator[tuple[float, int, int, int]]:
    data, size = hm.data, hm.size
    endian = "<"
    interfaces: list[tuple[int, float, int]] = []  # (linktype, unit, offset)
    off = 0
    while off + 12 <= size:
        if data[off:off + 4] == _PCAPNG_SHB:
            bom = data[off + 8:off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError(f"bad pcapng byte-order magic at offset {off}")
            interfaces = []
            block_type = 0x0A0D0D0A
        else:
            block_type = struct.unpack_from(endian + "I", data, off)[0]
        block_len = struct.unpack_from(endian + "I", data, off + 4)[0]
        if block_len < 12 or off + block_len > size:
            break  # a cut last block
        if block_type == 1:  # Interface Description Block
            linktype = struct.unpack_from(endian + "H", data, off + 8)[0]
            unit, ts_offset = _idb_resolution(data, off + 16, off + block_len - 4, endian)
            interfaces.append((linktype, unit, ts_offset))
        elif block_type == 6:  # Enhanced Packet Block
            iface, ts_high, ts_low, caplen = struct.unpack_from(endian + "IIII", data, off + 8)
            linktype, unit, ts_offset = interfaces[iface]
            yield ((ts_high << 32) | ts_low) * unit + ts_offset, linktype, off + 28, caplen
        elif block_type == 2:  # obsolete Packet Block
            iface = struct.unpack_from(endian + "H", data, off + 8)[0]
            ts_high, ts_low, caplen = struct.unpack_from(endian + "III", data, off + 12)
            linktype, unit, ts_offset = interfaces[iface]
            yield ((ts_high << 32) | ts_low) * unit + ts_offset, linktype, off + 28, caplen
        # Simple Packet Blocks (3) carry no timestamp and are not used; other blocks are metadata.
        off += block_len
        hm.advance(off)


def iter_packets(hm: _HashedMap) -> Iterator[tuple[float, int, int, int]]:
    """(timestamp, linktype, data offset, captured length) of every packet in the mapped file."""
    head = bytes(hm.data[:4])
    if head == _PCAPNG_SHB:
        yield from _iter_pcapng(hm)
    elif head in _CLASSIC:
        endian, unit = _CLASSIC[head]
        yield from _iter_classic(hm, endian, unit)
    else:
        raise PcapError(f"not a pcap or pcapng file (magic {head.hex()})")


def ipv4_offset(data, off: int, caplen: int, linktype: int) -> int | None:
    """Offset of the IPv4 header in a frame, or None if the frame is not IPv4."""
    end = off + caplen
    if linktype == 1:  # Ethernet
        pos, ethertype = off + 12, None
        while pos + 2 <= end:
            ethertype = (data[pos] << 8) | data[pos + 1]
            if ethertype in (0x8100, 0x88A8):
                pos += 4
                continue
            break
        return pos + 2 if ethertype == 0x0800 else None
    if linktype in (101, 228):  # raw IPv4
        return off
    if linktype == 113:  # Linux cooked
        return off + 16 if (data[off + 14] << 8 | data[off + 15]) == 0x0800 else None
    return None


# --- the scan ------------------------------------------------------------------------------------------

def _is_attack_side(raw: bytes, cache: dict) -> bool:
    hit = cache.get(raw)
    if hit is None:
        address = ipaddress.IPv4Address(raw)
        hit = any(address in net for net in ATTACK_SIDE_NETS)
        cache[raw] = hit
    return hit


def scan_pcap(path: str | Path, progress: bool = False) -> dict:
    """One pass over a PCAP: SHA-256, packet counts, time order, and the attack-side table.

    The table holds one row per (second, src, dst, proto, port, forward): `forward` is True for a packet
    from the attack side (port = destination port), False for one to it (port = source port, so a reply
    is keyed by the service port). ICMP rows use the ICMP type as the port.
    """
    from ptyxiaki.features.extractor import count_http_requests

    hm = _HashedMap(path)
    names: dict[bytes, str] = {}
    attack_cache: dict[bytes, bool] = {}
    rows: dict[tuple, list] = {}
    per_minute: Counter = Counter()
    linktypes: Counter = Counter()
    counts = Counter()
    first_ts = last_ts = None
    max_ts = float("-inf")
    max_lag = 0.0
    try:
        data = hm.data
        for ts, linktype, off, caplen in iter_packets(hm):
            counts["packets"] += 1
            linktypes[linktype] += 1
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            if ts < max_ts:
                counts["out_of_order"] += 1
                max_lag = max(max_lag, max_ts - ts)
            else:
                max_ts = ts
            per_minute[int(ts // 60) * 60] += 1
            if progress and counts["packets"] % 1_000_000 == 0:
                print(f"  {counts['packets']:,} packets, at {to_iso(ts)}", file=sys.stderr, flush=True)
            ip = ipv4_offset(data, off, caplen, linktype)
            end = off + caplen
            if ip is None or ip + 20 > end:
                counts["not_ipv4"] += 1
                continue
            counts["ipv4"] += 1
            src_raw = bytes(data[ip + 12:ip + 16])
            dst_raw = bytes(data[ip + 16:ip + 20])
            src_side = _is_attack_side(src_raw, attack_cache)
            if not src_side and not _is_attack_side(dst_raw, attack_cache):
                continue
            ihl = (data[ip] & 0x0F) * 4
            total_len = (data[ip + 2] << 8) | data[ip + 3]
            proto = data[ip + 9]
            fragment = ((data[ip + 6] & 0x1F) << 8) | data[ip + 7]
            l4 = ip + ihl
            port = -1
            syn_only = rst = fin = 0
            payload_len = 0
            http = 0
            if fragment == 0 and proto == 6 and l4 + 14 <= end:
                sport = (data[l4] << 8) | data[l4 + 1]
                dport = (data[l4 + 2] << 8) | data[l4 + 3]
                tcp_hlen = (data[l4 + 12] >> 4) * 4
                flags = data[l4 + 13]
                syn_only = 1 if flags & 0x02 and not flags & 0x10 else 0
                rst = 1 if flags & 0x04 else 0
                fin = 1 if flags & 0x01 else 0
                payload_len = max(0, total_len - ihl - tcp_hlen)
                port = dport if src_side else sport
                if src_side and dport == HTTP_PORT and payload_len:
                    start = l4 + tcp_hlen
                    http = count_http_requests(bytes(data[start:min(end, start + payload_len)]))
            elif fragment == 0 and proto == 17 and l4 + 8 <= end:
                sport = (data[l4] << 8) | data[l4 + 1]
                dport = (data[l4 + 2] << 8) | data[l4 + 3]
                payload_len = max(0, ((data[l4 + 4] << 8) | data[l4 + 5]) - 8)
                port = dport if src_side else sport
            elif fragment == 0 and proto == 1 and l4 + 1 <= end:
                port = data[l4]
            src = names.get(src_raw) or names.setdefault(src_raw, socket.inet_ntoa(src_raw))
            dst = names.get(dst_raw) or names.setdefault(dst_raw, socket.inet_ntoa(dst_raw))
            key = (int(ts), src, dst, proto, port, src_side)
            row = rows.get(key)
            if row is None:
                rows[key] = [1, syn_only, 1 if payload_len else 0, payload_len, http, rst, fin, ts, ts]
            else:
                row[0] += 1
                row[1] += syn_only
                if payload_len:
                    row[2] += 1
                    row[3] += payload_len
                row[4] += http
                row[5] += rst
                row[6] += fin
                row[7] = min(row[7], ts)
                row[8] = max(row[8], ts)
        sha256 = hm.finish()
        size = hm.size
    finally:
        hm.close()
    return {
        "file": Path(path).name,
        "bytes": size,
        "sha256": sha256,
        "packets": counts["packets"],
        "ipv4": counts["ipv4"],
        "not_ipv4": counts["not_ipv4"],
        "out_of_order": counts["out_of_order"],
        "max_backward_seconds": round(max_lag, 6),
        "first_ts": first_ts,
        "last_ts": last_ts,
        "linktypes": {str(k): v for k, v in linktypes.items()},
        "packets_per_minute": {str(k): v for k, v in sorted(per_minute.items())},
        "row_key": list(ROW_KEY),
        "row_values": list(ROW_VALUES),
        "rows": [[*key, *value] for key, value in sorted(rows.items())],
    }


def write_scan(scan: dict, path: str | Path) -> None:
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(scan, handle)


def read_scan(path: str | Path) -> dict:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


@dataclass(frozen=True)
class Row:
    second: int
    src: str
    dst: str
    proto: int
    port: int
    forward: bool
    packets: int
    syn_only: int
    payload_packets: int
    payload_bytes: int
    http_requests: int
    rst: int
    fin: int
    first_ts: float
    last_ts: float


def scan_rows(scan: dict) -> list[Row]:
    return [Row(*raw) for raw in scan["rows"]]


# --- the time-zone offset (C5) -------------------------------------------------------------------------

def _matches(row: Row, attack: Attack, src: str | None = None) -> bool:
    if not row.forward or row.dst != attack.victim:
        return False
    if src is not None and row.src != src:
        return False
    if attack.port is None:
        return True
    return row.proto == 6 and row.port == attack.port


def attack_packets(rows: Iterable[Row], attack: Attack, offset_hours: int, src: str | None = None,
                   margin_seconds: float = 0.0) -> int:
    start, end = attack.utc_interval(offset_hours)
    start, end = start - margin_seconds, end + margin_seconds
    return sum(r.packets for r in rows if start <= r.second <= end and _matches(r, attack, src))


def estimate_offset(rows_by_day: dict[str, list[Row]], attacks: Sequence[Attack] = SCHEDULE,
                    candidates: Iterable[int] = range(-12, 13)) -> list[dict]:
    """Every candidate offset (local = UTC + h), best first: attacks with packets, then packets inside.

    The documented intervals are at minute resolution; the right offset is the one under which every
    attack's traffic falls inside its interval.
    """
    table = []
    for hours in candidates:
        per_attack = {a.name: attack_packets(rows_by_day.get(a.day, []), a, hours) for a in attacks if a.day in rows_by_day}
        table.append({"offset_hours": hours, "attacks_with_packets": sum(1 for v in per_attack.values() if v),
                      "packets": sum(per_attack.values()), "per_attack": per_attack})
    table.sort(key=lambda row: (-row["attacks_with_packets"], -row["packets"], abs(row["offset_hours"])))
    return table


# --- episodes and the manifest (C5) --------------------------------------------------------------------

MARGIN_SECONDS = 30 * 60


@dataclass
class MeasuredAttack:
    attack: Attack
    offset_hours: int
    src: str | None
    sources: dict[str, int]  # attack-side source -> packets to the victim:port inside the interval
    first_ts: float | None
    last_ts: float | None
    packets: int
    packets_before: int  # same source/victim/port, in the margin before the documented start
    packets_after: int  # ... and in the margin after the documented end
    margin_before_seconds: int = MARGIN_SECONDS  # 30 min, or less where the previous attack ends sooner
    margin_after_seconds: int = MARGIN_SECONDS

    def as_dict(self) -> dict:
        out = asdict(self)
        out["attack"] = asdict(self.attack)
        out["t_start"] = to_iso_precise(self.first_ts)
        out["t_end"] = to_iso_precise(self.last_ts)
        return out



def to_iso_precise(epoch: float | None) -> str | None:
    """Epoch seconds as UTC ISO-8601 with milliseconds (`parse_iso` reads it)."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def margin_bounds(attack: Attack, offset_hours: int, attacks: Sequence[Attack] = SCHEDULE) -> tuple[float, float]:
    """The margins around an attack's interval: up to MARGIN_SECONDS, cut at the neighbouring attacks of the day.

    So the traffic counted "before" and "after" an attack is never that of the attack next to it.
    """
    start, end = attack.utc_interval(offset_hours)
    lower, upper = start - MARGIN_SECONDS, end + MARGIN_SECONDS
    for other in attacks:
        if other.day != attack.day or other.name == attack.name:
            continue
        other_start, other_end = other.utc_interval(offset_hours)
        if other_end < start:
            lower = max(lower, other_end)
        elif other_start > end:
            upper = min(upper, other_start)
    return lower, upper


def measure_attack(rows: Sequence[Row], attack: Attack, offset_hours: int,
                   attacks: Sequence[Attack] = SCHEDULE) -> MeasuredAttack:
    """C5: the source as seen, and its first and last packet to the victim on the port inside the interval."""
    start, end = attack.utc_interval(offset_hours)
    lower, upper = margin_bounds(attack, offset_hours, attacks)
    sources: Counter = Counter()
    for row in rows:
        if start <= row.second <= end and _matches(row, attack):
            sources[row.src] += row.packets
    src = sources.most_common(1)[0][0] if sources else None
    inside = [r for r in rows if start <= r.second <= end and _matches(r, attack, src)] if src else []
    before = sum(r.packets for r in rows if lower <= r.second < start and _matches(r, attack, src)) if src else 0
    after = sum(r.packets for r in rows if end < r.second <= upper and _matches(r, attack, src)) if src else 0
    return MeasuredAttack(
        attack=attack, offset_hours=offset_hours, src=src, sources=dict(sources.most_common()),
        first_ts=min((r.first_ts for r in inside), default=None),
        last_ts=max((r.last_ts for r in inside), default=None),
        packets=sum(r.packets for r in inside), packets_before=before, packets_after=after,
        margin_before_seconds=round(start - lower), margin_after_seconds=round(upper - end),
    )


def activity_extent(rows: Sequence[Row], attack: Attack, offset_hours: int, src: str, gap_seconds: float,
                    margin_seconds: float = MARGIN_SECONDS) -> tuple[float, float] | None:
    """The source's activity to the victim:port that overlaps the documented interval, extended past its edges.

    Starting from the first and last packet inside the interval, the extent grows outward (within
    `margin_seconds`) as long as the next packet is at most `gap_seconds` away. This is only reported in
    A2, next to the C5 times, to show how much traffic the documented interval leaves out.
    """
    start, end = attack.utc_interval(offset_hours)
    lower, upper = margin_bounds(attack, offset_hours)
    lower, upper = max(lower, start - margin_seconds), min(upper, end + margin_seconds)
    near = sorted((r for r in rows if lower <= r.second <= upper
                   and _matches(r, attack, src)), key=lambda r: r.first_ts)
    inside = [r for r in near if start <= r.second <= end]
    if not inside:
        return None
    first = min(r.first_ts for r in inside)
    last = max(r.last_ts for r in inside)
    for row in reversed([r for r in near if r.first_ts < first]):
        if first - row.last_ts > gap_seconds:
            break
        first = min(first, row.first_ts)
    for row in (r for r in near if r.last_ts > last):
        if row.first_ts - last > gap_seconds:
            break
        last = max(last, row.last_ts)
    return first, last


@dataclass(frozen=True)
class ScanRun:
    first_ts: float
    last_ts: float
    packets: int
    ports: int  # distinct destination ports probed (TCP and UDP)
    protocols: dict[str, int]
    syn_only: int


def port_scan_runs(rows: Sequence[Row], attack: Attack, offset_hours: int, src: str, gap_seconds: float) -> list[ScanRun]:
    """The scan's runs: the source's packets to the victim inside the interval, split at gaps > gap_seconds."""
    start, end = attack.utc_interval(offset_hours)
    inside = sorted((r for r in rows if start <= r.second <= end and _matches(r, attack, src)), key=lambda r: r.first_ts)
    runs: list[list[Row]] = []
    last = None
    for row in inside:
        if last is None or row.first_ts - last > gap_seconds:
            runs.append([])
        runs[-1].append(row)
        last = row.last_ts if last is None else max(last, row.last_ts)
    out = []
    for group in runs:
        protocols: Counter = Counter()
        for r in group:
            protocols[PROTO_NAMES.get(r.proto, str(r.proto))] += r.packets
        out.append(ScanRun(
            first_ts=min(r.first_ts for r in group), last_ts=max(r.last_ts for r in group),
            packets=sum(r.packets for r in group),
            ports=len({(r.proto, r.port) for r in group if r.proto in (6, 17)}),
            protocols=dict(protocols), syn_only=sum(r.syn_only for r in group),
        ))
    return out


def manifest_lines(measured: Sequence[MeasuredAttack], scan_runs: dict[str, list[ScanRun]] | None = None,
                   attack_type_override: dict[str, str] | None = None) -> list[dict]:
    """The manifest lines of one day: one per attack, or one per run for a split port scan.

    Extra keys (`name`, `run`) are for the reader; `label.Episode` reads only the four it needs.
    """
    lines = []
    for m in measured:
        if m.src is None:
            continue
        attack_type = (attack_type_override or {}).get(m.attack.name, m.attack.attack_type)
        runs = (scan_runs or {}).get(m.attack.name)
        if runs:
            for number, run in enumerate(runs, start=1):
                lines.append({"attack_type": attack_type, "src_ip": m.src, "t_start": to_iso_precise(run.first_ts),
                              "t_end": to_iso_precise(run.last_ts), "name": m.attack.name, "run": number})
        else:
            lines.append({"attack_type": attack_type, "src_ip": m.src, "t_start": to_iso_precise(m.first_ts),
                          "t_end": to_iso_precise(m.last_ts), "name": m.attack.name})
    return lines


# --- the DDoS LOIT check (C1) --------------------------------------------------------------------------

def http_flood_check(rows: Sequence[Row], attack: Attack, offset_hours: int, src: str) -> dict:
    """What the source sends to the victim in the interval: an HTTP request flood, or something else."""
    start, end = attack.utc_interval(offset_hours)
    forward = [r for r in rows if r.forward and r.src == src and r.dst == attack.victim and start <= r.second <= end]
    by_proto: Counter = Counter()
    for r in forward:
        by_proto[f"{PROTO_NAMES.get(r.proto, r.proto)}/{r.port}" if r.proto in (6, 17) and r.port in (80, 443) else
                 PROTO_NAMES.get(r.proto, str(r.proto))] += r.packets
    web = [r for r in forward if r.proto == 6 and r.port == HTTP_PORT]
    seconds = sorted({r.second for r in web})
    per_second = Counter()
    for r in web:
        per_second[r.second] += r.http_requests
    active = [per_second[s] for s in seconds]
    duration = (max(r.last_ts for r in web) - min(r.first_ts for r in web)) if web else 0.0
    return {
        "packets": sum(r.packets for r in forward),
        "by_protocol": dict(by_proto.most_common()),
        "tcp80_packets": sum(r.packets for r in web),
        "tcp80_syn_only": sum(r.syn_only for r in web),
        "tcp80_payload_packets": sum(r.payload_packets for r in web),
        "http_requests": sum(r.http_requests for r in web),
        "active_seconds": len(seconds),
        "duration_seconds": round(duration, 1),
        "requests_per_active_second_median": sorted(active)[len(active) // 2] if active else 0,
        "requests_per_active_second_max": max(active) if active else 0,
    }


# --- labelling, one line at a time ---------------------------------------------------------------------

def source_group(src_ip: str, site: Site) -> str:
    """T3's source groups: victim servers, other internal hosts, the NAT address, other external."""
    if src_ip in site.victim_servers:
        return "victim servers"
    if site.nat_address and src_ip == site.nat_address:
        return "NAT address"
    if site.in_home_net(src_ip):
        return "other internal"
    return "other external"


def iter_jsonl(path: str | Path) -> Iterator[dict]:
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path} line {number}: not JSON: {exc}") from exc


def label_stream(records_path: str | Path, episodes: Sequence[Episode], out_path: str | Path, site: Site) -> dict:
    """Label every record with `label.label_for_record` (unchanged), writing as it goes.

    Returns the histogram {label: {source group: count}}, the record count and the time range, and the
    SHA-256 of the input and the output.
    """
    histogram: dict[str, Counter] = defaultdict(Counter)
    count = 0
    first = last = None
    in_sha, out_sha = hashlib.sha256(), hashlib.sha256()
    with open(records_path, "rb") as raw_in, open(out_path, "wb") as raw_out:
        for number, line in enumerate(raw_in, start=1):
            in_sha.update(line)
            text = line.strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{records_path} line {number}: not JSON: {exc}") from exc
            record["label"] = label_for_record(record, episodes)
            encoded = (json.dumps(record) + "\n").encode("utf-8")
            out_sha.update(encoded)
            raw_out.write(encoded)
            histogram[record["label"]][source_group(record.get("src_ip", ""), site)] += 1
            count += 1
            ts = record.get("ts")
            first = ts if first is None or ts < first else first
            last = record.get("window_end") if last is None or record.get("window_end") > last else last
    return {"records": count, "first_ts": first, "last_window_end": last,
            "records_sha256": in_sha.hexdigest(), "labelled_sha256": out_sha.hexdigest(),
            "histogram": {label: dict(groups) for label, groups in sorted(histogram.items())}}


# --- C6: labelled attack windows with no attack traffic ------------------------------------------------

def window_is_empty(record: dict) -> bool:
    """C6: does a window labelled with an attack carry none of that attack's traffic (by its features)?

    SSH_BRUTEFORCE: no completed connection to port 22 in the window. HTTP_FLOOD: no HTTP request line.
    PORT_SCAN: fewer than two destination ports (no probing of several ports).
    """
    features = record.get("features") or {}
    label = record.get("label")
    if label == "SSH_BRUTEFORCE":
        return int((features.get("completed_conns_per_port") or {}).get("22", 0)) == 0
    if label == "HTTP_FLOOD":
        return int(features.get("http_requests", 0)) == 0
    if label == "PORT_SCAN":
        return int(features.get("unique_ports", 0)) < 2
    return False


def victim_port_packets(rows: Sequence[Row], src: str, victim: str, port: int | None) -> dict[int, int]:
    """Packets per second from `src` to `victim` (on `port`, or any port for None), for the packet-level C6."""
    out: Counter = Counter()
    for r in rows:
        if r.forward and r.src == src and r.dst == victim and (port is None or (r.proto == 6 and r.port == port)):
            out[r.second] += r.packets
    return out


def packets_in_window(per_second: dict[int, int], record: dict) -> int:
    start, end = parse_iso(record["ts"]), parse_iso(record["window_end"])
    return sum(per_second.get(second, 0) for second in range(int(start), int(end)))

