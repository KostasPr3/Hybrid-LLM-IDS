"""Phase 2B.1: which MAC address really belongs to which IP address.

Phase 2B blocks by source IP, and on a LAN the source IP is easy to forge:
an attacker who floods with the address of an innocent host gets that host
blocked. The forged packets still carry the attacker's own Ethernet source
MAC, though, and the Defender sees the frames. If it knows which MAC really
belongs to the forged IP, it can see the mismatch and refuse the block.

`IpMacBindings` is that knowledge. It is filled from three sources:

1. a static file (`--mac-bindings`), which always wins;
2. ARP on the wire: the sender IP and sender MAC of every request and reply;
3. quiet traffic: a record with exactly one MAC and no alert in its window,
   committed only once the IP's *next* record is quiet too. Windows sit on
   fixed boundaries, so a flood that starts late in a window leaves a short
   first window in which no rule fires; committing it at once would bind a
   forged source IP to the attacker's MAC and make the rest of the flood
   "verified". Held back one record, that window is dropped when the next
   one alerts.

**First binding wins.** A later source that disagrees never overwrites the
binding: it marks the IP *conflicted*, counted and logged at WARNING. A
conflict does not refuse blocks by itself (an attacker could forge one frame
with its own IP and a fake MAC to make that IP unblockable); the firewall
still compares the alert's MAC with the bound one and reports the conflict
in the event.

Known limits, both closed only by `--mac-bindings` for the hosts it lists, or
by switch-level port security / 802.1X outside this lab:

- Trust on first use. The first learned binding is trusted, and a later
  conflict does not undo it. An attacker who speaks first for an IP (by ARP
  or two quiet windows) owns that binding: forging an innocent IP before the
  real host speaks lets the attacker's later flood with that IP verify, and
  binding its own IP to a fake MAC first makes its real flood a mismatch.
- MAC spoofing. The check only catches a forged IP sent from the attacker's
  real MAC. An attacker that forges the MAC as well, per packet and never
  using the bound MAC, is refused (`ipmac_multiple`) or unverified, and so
  avoids a block of its own traffic.

Learning is limited to the lab network, the only addresses the firewall may
block anyway. That also keeps the table at most one /24 in size, whatever a
random-source flood sends.

Thread-safe: the detector learns on its main thread while the mitigation
worker reads on its own.
"""

import json
import logging
import re
import threading
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network

from ptyxiaki.detect.rules.engine import record_src_macs
from ptyxiaki.mitigate import agent

logger = logging.getLogger(__name__)

# What Firewall.block() does with an alert it cannot verify: see firewall.py.
IPMAC_POLICIES = ("learn", "strict", "off")
DEFAULT_IPMAC_POLICY = "learn"

_MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_UNUSABLE_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})


def normalize_mac(text: object) -> str | None:
    """`aa:bb:cc:dd:ee:ff` in lowercase, or None if `text` is not a usable unicast MAC."""
    if not isinstance(text, str):
        return None
    mac = text.strip().lower().replace("-", ":")
    if not _MAC_PATTERN.match(mac) or mac in _UNUSABLE_MACS:
        return None
    return mac


def _normalize_ip(text: object) -> str | None:
    try:
        return str(IPv4Address(text.strip())) if isinstance(text, str) else None
    except ValueError:
        return None


def load_static_bindings(path: str) -> dict[str, str]:
    """Read a `{"192.168.56.20": "08:00:27:7a:19:94", ...}` file.

    Raises OSError if it cannot be read and ValueError if any part of it is
    wrong: a binding file with one typo is fatal, not silently shorter.
    """
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object of IP -> MAC")
    bindings = {}
    for ip_text, mac_text in data.items():
        ip = _normalize_ip(ip_text)
        mac = normalize_mac(mac_text)
        if ip is None or mac is None:
            raise ValueError(f"{path}: bad binding {ip_text!r}: {mac_text!r} (want IPv4 -> aa:bb:cc:dd:ee:ff)")
        if ip in bindings and bindings[ip] != mac:
            raise ValueError(f"{path}: {ip} is bound twice, to {bindings[ip]} and {mac}")
        bindings[ip] = mac
    return bindings


class IpMacBindings:
    """The IP -> MAC table, with conflict marking. See the module docstring."""

    def __init__(self, static: Mapping[str, str] | None = None, network: IPv4Network = agent.LAB_NETWORK) -> None:
        self.network = network
        self._lock = threading.Lock()
        self._bound: dict[str, str] = {}
        self._source: dict[str, str] = {}
        self._conflicted: set[str] = set()
        # Each disagreeing (ip, mac) pair is counted and logged once, so an
        # attacker repeating a forged ARP cannot flood the log.
        self._conflict_pairs: set[tuple[str, str]] = set()
        self.conflicts = 0
        # Quiet-window candidates waiting for the IP's next record: ip -> mac.
        # Touched only by the detector thread (observe_record), so no lock.
        self._pending_quiet: dict[str, str] = {}
        for ip_text, mac_text in (static or {}).items():
            ip = _normalize_ip(ip_text)
            mac = normalize_mac(mac_text)
            if ip is None or mac is None:
                raise ValueError(f"bad static binding {ip_text!r}: {mac_text!r}")
            self._bound[ip] = mac
            self._source[ip] = "static"

    # --- learning --------------------------------------------------------

    def learn(self, ip_text: str, mac_text: str, source: str) -> None:
        """Record that `mac_text` was seen using `ip_text`. Never raises."""
        ip = _normalize_ip(ip_text)
        mac = normalize_mac(mac_text)
        if ip is None or mac is None or IPv4Address(ip) not in self.network:
            return
        with self._lock:
            bound = self._bound.get(ip)
            if bound is None:
                self._bound[ip] = mac
                self._source[ip] = source
                logger.info("ip-mac binding learned from %s: %s -> %s", source, ip, mac)
                return
            if bound == mac or (ip, mac) in self._conflict_pairs:
                return
            self._conflict_pairs.add((ip, mac))
            self._conflicted.add(ip)
            self.conflicts += 1
        logger.warning(
            "ip-mac CONFLICT for %s: bound to %s (from %s), now seen with %s (from %s); "
            "the bound MAC still decides blocks - one of them may be spoofing it",
            ip,
            bound,
            self._source[ip],
            mac,
            source,
        )

    def learn_arp(self, ip_text: str, mac_text: str) -> None:
        """The extractor's ARP sink: sender IP and sender MAC of a request or reply."""
        self.learn(ip_text, mac_text, "arp")

    def observe_record(self, record: dict, alerted: bool) -> None:
        """Feed every record, in order, with whether any rule fired on it.

        A quiet record naming exactly one MAC becomes a candidate binding. The
        candidate is committed when the same IP's next record is quiet too,
        and dropped when that record alerts: the quiet window was then the
        first, partial window of an attack. With two or more MACs in a window
        there is nothing safe to learn. Never raises.
        """
        src_ip = _normalize_ip(record.get("src_ip")) if isinstance(record, dict) else None
        if src_ip is None or IPv4Address(src_ip) not in self.network:
            return
        pending = self._pending_quiet.pop(src_ip, None)
        if alerted:
            if pending is not None:
                logger.debug("dropping quiet candidate %s -> %s: the next window alerted", src_ip, pending)
            return
        if pending is not None:
            self.learn(src_ip, pending, "quiet")
        macs = record_src_macs(record)
        if len(macs) == 1:
            self._pending_quiet[src_ip] = macs[0]

    # --- reading ---------------------------------------------------------

    def lookup(self, ip_text: str) -> tuple[str | None, bool]:
        """(bound MAC or None, whether the IP is conflicted)."""
        ip = _normalize_ip(ip_text)
        if ip is None:
            return None, False
        with self._lock:
            return self._bound.get(ip), ip in self._conflicted

    def __len__(self) -> int:
        with self._lock:
            return len(self._bound)

    @property
    def stats(self) -> dict[str, int]:
        return {"ipmac_bindings": len(self), "ipmac_conflicts": self.conflicts}
