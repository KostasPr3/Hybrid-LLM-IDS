"""Builders shared by the test suite.

The rule tests must break when the extractor's output shape changes, so no
test ever hand-writes a feature dict. Instead tests build Scapy packet
objects in memory - nothing is ever sent on a network, no interface is
opened - and push them through the real extractor with `records_for()`.

Every builder takes an explicit `t` (epoch seconds, same clock as
`pkt.time`), because window boundaries are derived from packet timestamps.
"""

from collections.abc import Iterable

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from ptyxiaki.features.extractor import DEFAULT_WINDOW_SECONDS, extract_windows

# The lab addresses from docs/lab-setup.md, so test data reads like the real thing.
ATTACKER_IP = "192.168.56.10"
VICTIM_IP = "192.168.56.20"
DEFENDER_IP = "192.168.56.30"
INNOCENT_IP = "192.168.56.40"

# Made-up MACs in VirtualBox's 08:00:27 range: A is the attacker's NIC, B the
# innocent host's, C a second attacker that never forges anything.
MAC_A = "08:00:27:aa:aa:aa"
MAC_B = "08:00:27:bb:bb:bb"
MAC_C = "08:00:27:cc:cc:cc"


def tcp_packet(
    t: float,
    src: str = ATTACKER_IP,
    dst: str = DEFENDER_IP,
    dport: int = 80,
    sport: int = 40000,
    flags: str = "S",
) -> Packet:
    """One TCP packet stamped at `t`. `flags` is Scapy syntax: "S", "A", "SA"."""
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = t
    return pkt


def tcp_payload_packet(
    t: float,
    payload: bytes,
    src: str = ATTACKER_IP,
    dst: str = VICTIM_IP,
    dport: int = 80,
    sport: int = 40000,
    flags: str = "PA",
) -> Packet:
    """One TCP segment carrying `payload`, stamped at `t`."""
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / payload
    pkt.time = t
    return pkt


def tcp_session(
    t: float,
    dport: int,
    sport: int,
    src: str = ATTACKER_IP,
    dst: str = VICTIM_IP,
    payloads: Iterable[bytes] = (),
    step: float = 0.001,
) -> list[Packet]:
    """A client's side of one TCP connection: SYN, the handshake ACK, then one
    PSH/ACK segment per payload, `step` seconds apart. Only the client's
    packets, because the features count what a source sends; the server's
    SYN-ACK is its own source's business."""
    packets = [tcp_packet(t, src=src, dst=dst, dport=dport, sport=sport, flags="S")]
    packets.append(tcp_packet(t + step, src=src, dst=dst, dport=dport, sport=sport, flags="A"))
    for i, payload in enumerate(payloads, start=2):
        packets.append(tcp_payload_packet(t + i * step, payload, src=src, dst=dst, dport=dport, sport=sport))
    return packets


HTTP_GET = b"GET /index.html HTTP/1.1\r\nHost: 192.168.56.20\r\n\r\n"


def http_flood_packets(start: float, requests: int, duration: float, keepalive: bool = False) -> list[Packet]:
    """`requests` HTTP GETs from the attacker to the Victim, spread over `duration`.

    Without keep-alive every request has its own connection; with it, one
    connection carries them all.
    """
    if keepalive:
        step = duration / (requests + 2)
        return tcp_session(start, 80, 41000, payloads=[HTTP_GET] * requests, step=step)
    packets: list[Packet] = []
    for i in range(requests):
        packets += tcp_session(start + i * duration / requests, 80, 41000 + i, payloads=[HTTP_GET])
    return packets


def ssh_bruteforce_packets(start: float, attempts: int, interval: float) -> list[Packet]:
    """`attempts` short SSH sessions from the attacker to the Victim, one every `interval` s,
    each a completed handshake plus a few encrypted-looking segments."""
    packets: list[Packet] = []
    for i in range(attempts):
        packets += tcp_session(
            start + i * interval, 22, 42000 + i, payloads=[b"SSH-2.0-client\r\n", b"\x00" * 64, b"\x01" * 48]
        )
    return packets


def udp_packet(
    t: float,
    src: str = ATTACKER_IP,
    dst: str = DEFENDER_IP,
    dport: int = 53,
    sport: int = 40000,
) -> Packet:
    """One UDP packet stamped at `t`."""
    pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    pkt.time = t
    return pkt


def icmp_packet(t: float, src: str = ATTACKER_IP, dst: str = DEFENDER_IP) -> Packet:
    """One ICMP echo request stamped at `t`."""
    pkt = IP(src=src, dst=dst) / ICMP()
    pkt.time = t
    return pkt


def records_for(
    packets: Iterable[Packet],
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> list[dict]:
    """Run `packets` through the real extractor and return every record."""
    return list(extract_windows(packets, window_seconds))


def golden_packets() -> list[Packet]:
    """A small, fixed traffic mix used by the golden regression test.

    Two windows (at 2 s windows), two source IPs, all three protocols, and a
    port-scan-shaped burst - enough that any change to windowing, counting or
    record shape moves the stored output.
    """
    packets: list[Packet] = []
    # Window 0 [1000.0, 1002.0): a 10-port SYN scan from the attacker.
    for i in range(10):
        packets.append(tcp_packet(1000.0 + i * 0.05, dport=20 + i))
    # Window 0: benign-looking traffic from a second host.
    packets.append(tcp_packet(1000.6, src=DEFENDER_IP, dst=ATTACKER_IP, dport=40000, sport=80, flags="SA"))
    packets.append(tcp_packet(1000.7, src=DEFENDER_IP, dst=ATTACKER_IP, dport=40000, sport=80, flags="A"))
    # Window 1 [1002.0, 1004.0): UDP and ICMP from the attacker.
    for i in range(4):
        packets.append(udp_packet(1002.1 + i * 0.1, dport=1000 + i))
    for i in range(3):
        packets.append(icmp_packet(1002.8 + i * 0.1))
    return packets


def on_wire(pkt: Packet, src_mac: str, t: float) -> Packet:
    """`pkt` wrapped in an Ethernet header from `src_mac`, stamped at `t`."""
    frame = Ether(src=src_mac, dst="08:00:27:20:20:20") / pkt
    frame.time = t
    return frame


def arp_packet(t: float, ip: str, mac: str, op: int = 2) -> Packet:
    """An ARP reply (op 2) or request (op 1) from `ip` / `mac`, stamped at `t`."""
    frame = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=op, psrc=ip, hwsrc=mac, pdst=VICTIM_IP)
    frame.time = t
    return frame


def spoofing_packets() -> list[Packet]:
    """The Phase 2B.1 replay: one forged-source flood, one honest flood.

    Window [1000, 1002): the innocent host .40 (MAC B) sends an ARP reply and a
    little benign traffic, and the attacker .10 (MAC C) an ARP request.
    Windows [1002, 1006): 300 SYN per window at the Victim from source IP .40
    but MAC A (forged), and 300 per window from .10 with its own MAC C. Every
    flood window fires syn_flood, so no flood window counts as quiet traffic.
    """
    packets = [
        arp_packet(1000.0, INNOCENT_IP, MAC_B, op=2),
        arp_packet(1000.1, ATTACKER_IP, MAC_C, op=1),
    ]
    for i in range(3):
        benign = IP(src=INNOCENT_IP, dst=VICTIM_IP) / TCP(sport=50000, dport=22, flags="A")
        packets.append(on_wire(benign, MAC_B, 1000.5 + i * 0.1))
    for i in range(600):
        t = 1002.0 + i * (4.0 / 600)
        forged = IP(src=INNOCENT_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        honest = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        packets.append(on_wire(forged, MAC_A, t))
        packets.append(on_wire(honest, MAC_C, t + 0.001))
    return packets
