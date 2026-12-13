"""Decide which candidate alerts are worth emitting.

A threshold rule on a 2 s window will re-fire on every window of the same
attack, so a 30-second port scan produces fifteen identical alerts. That is
noise for a human and, in Phase 2B, fifteen identical firewall calls. This
module is where that noise is cut - deliberately separate from the engine, so
"what fired" and "what we act on" stay two answerable questions.
"""

import logging
from collections.abc import Iterable

from ptyxiaki.detect.rules.base import parse_iso
from ptyxiaki.detect.rules.engine import Alert

logger = logging.getLogger(__name__)

# The lab hosts that must never be blocked: the Windows host runs the SSH
# session into the Defender, and the Defender is the machine we are running on.
DEFAULT_WHITELIST = frozenset({"192.168.56.1", "192.168.56.30"})

# The hosts we are defending (the "home net"). Their *outbound* traffic is
# mostly the server answering, not an attack by them. Default: the lab Victim.
# This is what stops the two reply-traffic false positives the calibration
# captures exposed (experiments/calibration-2026-09-27.md): the Victim's RST/ACK
# replies during a SYN flood tripping port_scan, and its echo replies during an
# ICMP flood tripping icmp_flood.
DEFAULT_PROTECTED_HOSTS = frozenset({"192.168.56.20"})

# The Defender: the host that drives the firewall over SSH. Blocking it would
# cut the control channel, so it is never blockable and always in `allow`.
CONTROL_HOST = "192.168.56.30"

# The floor of the never-block set, shared by the firewall (mitigate/firewall.py)
# and the hybrid router's trusted set (detect/hybrid/router.py, H3). Command-line
# options can add to it, never remove from it: `--whitelist ''` switches off alert
# filtering, not this. It lives here, not in the firewall, so the pure router does
# not load the mitigation stack for one constant (review of 2026-11-02, #7).
DEFAULT_NEVER_BLOCK = frozenset(DEFAULT_WHITELIST | DEFAULT_PROTECTED_HOSTS | {CONTROL_HOST})

# The only rules a protected host's reply traffic can trip, so the only ones
# suppressed for a protected source. The others cannot be replies:
# - syn_flood needs min_syn SYN-flagged packets, and the Victim's replies to a
#   SYN flood carry none (RST/ACK to closed ports: syn_count 0 in the captures);
# - udp_flood needs a UDP stream, and a UDP flood is answered with ICMP
#   unreachables, not UDP.
# So a syn_flood or udp_flood naming a protected host as the source is a real
# attack or a spoofed one, and still alerts. A spoofed ICMP flood from a
# protected address is still hidden: the extractor has no ICMP type, so echo
# requests cannot be told from echo replies (an icmp_echo_reply_count feature
# is future work).
REPLY_SHAPED_RULES = frozenset({"port_scan", "icmp_flood"})

# Cap on the cooldown bookkeeping, so a long run against many source IPs
# cannot grow it without bound.
MAX_COOLDOWN_ENTRIES = 1000


def _window_time(alert: Alert) -> float | None:
    """Epoch seconds of the alert's window end, or None if it is unusable.

    Cooldowns are measured in *window* time, not wall-clock time, so replaying
    a PCAP gives exactly the alerts the live run would have given. An alert
    whose timestamp cannot be parsed is still worth emitting - it just cannot
    take part in the cooldown bookkeeping.
    """
    return parse_iso(alert.window_end)


class AlertFilter:
    """Protected host, whitelist, confidence floor and per-(rule, source) cooldown, in that order.

    The order matters: a whitelisted host is never counted as suppressed, and
    an alert dropped for low confidence must not start a cooldown that would
    then hide a later, confident alert from the same source.

    The protected-host check comes first, and it is distinct from the
    whitelist. A whitelisted host is one we must never *block* (a management
    address). A protected host is one we are *defending*: a port_scan or
    icmp_flood alert naming it as the source is the server answering an
    attack, so it is dropped as reply/reflection traffic. Only the
    REPLY_SHAPED_RULES are dropped this way; a syn_flood or udp_flood from a
    protected host cannot be reply traffic and goes on through the other
    checks. Both drops are logged at WARNING, because the source is forgeable:
    an attacker can spoof a protected or whitelisted address, and the operator
    must still see that it supposedly attacked. This is what removes the two
    reply-traffic false positives from the calibration captures (the Victim's
    replies tripping port_scan / icmp_flood). The tradeoffs, worth stating in
    the evaluation: a compromised protected host that scans or ICMP-floods is
    not alerted on, and neither is an ICMP flood spoofed from a protected
    address - both only leave the WARNING line.

    Two things this deliberately does *not* do, both worth knowing when
    reading the evaluation numbers:

    - The whitelist matches on the packet's source address, which is trivially
      forged on a host-only segment (hping3 -a spoofs it). An attacker who
      spoofs a whitelisted address is not alerted on. That is why a
      whitelisted alert is logged at WARNING instead of vanishing: the
      operator still sees that the management address is supposedly flooding
      the Defender.
    - The cooldown suppresses only alerts *newer* than the last one emitted
      for the same (rule, source). An alert older than the stored timestamp is
      emitted and counted separately, so a single record with an implausible
      future window time cannot silence a rule for the rest of the run.
    """

    def __init__(
        self,
        min_confidence: float = 0.3,
        whitelist: Iterable[str] = DEFAULT_WHITELIST,
        cooldown_seconds: float = 30.0,
        protected_hosts: Iterable[str] = DEFAULT_PROTECTED_HOSTS,
    ) -> None:
        self.min_confidence = min_confidence
        self.whitelist = frozenset(whitelist)
        self.cooldown_seconds = cooldown_seconds
        self.protected_hosts = frozenset(protected_hosts)
        self.stats: dict[str, int] = {
            "alerts_protected": 0,
            "alerts_whitelisted": 0,
            "alerts_suppressed": 0,
            "alerts_cooldown": 0,
            "alerts_out_of_order": 0,
            "alerts_undated": 0,
            "alerts_fired": 0,
        }
        # (rule name, source IP) -> window time of the last emitted alert.
        self._last_emitted: dict[tuple[str, str], float] = {}

    def apply(self, alerts: Iterable[Alert]) -> list[Alert]:
        """Return the alerts that survive all three checks, updating stats."""
        emitted: list[Alert] = []

        for alert in alerts:
            if alert.src_ip in self.protected_hosts and alert.rule in REPLY_SHAPED_RULES:
                self.stats["alerts_protected"] += 1
                # A protected host as the source of a reply-shaped alert is the
                # server answering an attack, not attacking. Logged at WARNING
                # like the whitelist: the source is forgeable, so this can also
                # be an attack spoofing the protected address. See the class
                # docstring for the tradeoffs this accepts.
                logger.warning(
                    "protected host %s: not alerting on %s (%s) - taken as reply traffic; the source may be spoofed",
                    alert.src_ip,
                    alert.rule,
                    alert.description,
                )
                continue

            if alert.src_ip in self.whitelist:
                self.stats["alerts_whitelisted"] += 1
                # Logged, not silent: the source address is forgeable, so a
                # whitelisted alert can be the attack itself wearing the
                # management address.
                logger.warning(
                    "whitelisted source %s: not alerting on %s (%s)",
                    alert.src_ip,
                    alert.rule,
                    alert.description,
                )
                continue

            if alert.confidence < self.min_confidence:
                self.stats["alerts_suppressed"] += 1
                continue

            when = _window_time(alert)
            if when is None:
                # No usable window time: emit rather than drop, but keep it
                # out of the cooldown table, which is keyed on that time.
                self.stats["alerts_undated"] += 1
                self.stats["alerts_fired"] += 1
                emitted.append(alert)
                continue

            key = (alert.rule, alert.src_ip)
            previous = self._last_emitted.get(key)
            if previous is not None:
                elapsed = when - previous
                if 0 <= elapsed < self.cooldown_seconds:
                    self.stats["alerts_cooldown"] += 1
                    continue
                if elapsed < 0:
                    # Windows arrive in order on both supported paths, so this
                    # is a record with an implausible timestamp. Emit it, and
                    # let the stored time fall back to this one, so a single
                    # far-future record cannot mute the rule for good.
                    self.stats["alerts_out_of_order"] += 1

            self._last_emitted[key] = when
            self._prune(now=when)
            self.stats["alerts_fired"] += 1
            emitted.append(alert)

        return emitted

    def _prune(self, now: float) -> None:
        """Keep the cooldown table at MAX_COOLDOWN_ENTRIES, whatever the traffic.

        Expired entries go first, measured from ``now``, the window time of the
        alert just emitted. Windows arrive in order, so that is the current
        time. A running maximum is not used on purpose: one far-future record
        would pin it in the future, and every later prune would then treat all
        live cooldowns as expired. With ``now``, such a record can clear the
        table at most once, on its own prune. If every entry is still inside its cooldown -
        a flood from thousands of (spoofed) sources - the oldest are evicted
        anyway: losing a cooldown costs at worst a repeated alert, while an
        unbounded table means scanning every entry on every emitted alert.
        """
        if len(self._last_emitted) <= MAX_COOLDOWN_ENTRIES:
            return

        cutoff = now - self.cooldown_seconds
        for key in [key for key, when in self._last_emitted.items() if when < cutoff]:
            del self._last_emitted[key]

        if len(self._last_emitted) > MAX_COOLDOWN_ENTRIES:
            oldest_first = sorted(self._last_emitted.items(), key=lambda item: item[1])
            for key, _ in oldest_first[: len(self._last_emitted) - MAX_COOLDOWN_ENTRIES]:
                del self._last_emitted[key]

        logger.debug("cooldown table pruned to %d entries", len(self._last_emitted))
