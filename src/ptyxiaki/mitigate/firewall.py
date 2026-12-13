"""Phase 2B: turn an alert into a block on the enforcing host's firewall.

The Defender sniffs passively and is not inline, so it cannot drop anything
itself. `Firewall.block(alert)` asks the firewall agent on the enforcing host
(the Victim, over SSH, in the lab - see agent.py and runner.py) to add the
alert's source address to its nft blocklist, for a fixed time.

Four guarantees live here, not in the caller:

- **Never block a protected or whitelisted host.** Every address is checked
  against `never_block` *inside* `block()`, independent of AlertFilter, so a
  bug in the filter, a `--whitelist ''`, or a spoofed source cannot make the
  firewall block the Victim, the Windows host or the Defender. Addresses
  outside the lab segment are refused as well.
- **The control channel stays open.** The Defender's address is always in
  `never_block`. On the enforcing host, the agent refuses it too, and puts
  it in the nft `allow` set, which the chain checks before the blocklist.
  The guard therefore runs twice, on two machines: here, and in the agent.
- **Never block an address somebody else may be forging** (Phase 2B.1). After
  the never-block check, the alert's source MACs are checked against the
  IP-to-MAC bindings (ipmac.py): a MAC that differs from the bound one, or
  several MACs none of which is the bound one, is refused as `ipmac_*`.
  Several MACs that include the bound one are blocked as verified, with
  `ipmac_multiple_seen: true` - otherwise one forged frame per window would
  make the attacker's real flood unblockable. A conflict on the IP
  never refuses by itself - otherwise one forged frame with the attacker's
  own IP and a fake MAC would make that IP unblockable - it only adds
  `ipmac_conflict_seen: true` to the event. An IP with no binding, or an
  alert without MACs, is "unverified" and handled by `ipmac_policy`:
  `learn` (default) blocks it with a WARNING, `strict` refuses it, `off`
  skips the whole check. Every event carries the alert's `src_macs` and the
  `ipmac` status (verified, unverified, mismatch, multiple, off; None when
  the never-block check refused first).
- **No silent failure.** A block that does not apply is retried, logged at
  ERROR on every attempt, reported as a `block_failed` event and counted in
  `stats`. The address is not marked blocked, so the next alert tries again.
"""

import ipaddress
import logging
import time
from collections.abc import Callable, Iterable
from ipaddress import IPv4Address

from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.detect.rules.filters import CONTROL_HOST, DEFAULT_NEVER_BLOCK  # noqa: F401 - CONTROL_HOST re-exported
from ptyxiaki.mitigate import agent
from ptyxiaki.mitigate.ipmac import DEFAULT_IPMAC_POLICY, IPMAC_POLICIES, IpMacBindings
from ptyxiaki.mitigate.runner import MitigationError, MitigationRefused, Runner

# CONTROL_HOST (the Defender) and DEFAULT_NEVER_BLOCK (the floor of the never-block set:
# options can add to it, never remove from it) live in rules.filters since the review of
# 2026-11-02, so the hybrid router shares them without loading this module.

logger = logging.getLogger(__name__)

# The isolated host-only lab. Blocking anything outside it is refused: in the
# lab it can only be a spoofed or garbage address. The agent's own constant, so
# the two guards cannot drift apart.
LAB_NETWORK = agent.LAB_NETWORK

DEFAULT_TTL_SECONDS = 300

# Waits between attempts, in seconds: three attempts in all. Short, because
# the attack is running while we wait; the worker thread keeps them off the
# detection path.
DEFAULT_RETRY_DELAYS = (0.5, 1.0)

Event = dict
EventSink = Callable[[Event], None]


def build_never_block(*groups: Iterable[str]) -> frozenset[IPv4Address]:
    """DEFAULT_NEVER_BLOCK plus every address in `groups`, parsed.

    A group entry that is not an IPv4 address (say, an SSH target given as a
    hostname) cannot match a packet's source and is skipped with a warning.
    """
    addresses = set()
    for text in DEFAULT_NEVER_BLOCK.union(*groups):
        try:
            addresses.add(IPv4Address(text.strip()))
        except ValueError:
            logger.warning("never-block entry %r is not an IPv4 address; ignored", text)
    return frozenset(addresses)


class Firewall:
    """Blocks alert sources on the enforcing host, for `ttl_seconds` each.

    State is `ip -> expiry` in this process's clock. An alert for an address
    that is still blocked does not add a second block: it refreshes the
    timeout (counted as `blocks_refreshed`). That is the normal case, because
    the passive Defender still sees the attacker's packets on the wire after
    the Victim starts dropping them. The nft set holds each address once,
    so even if this state were lost, nothing would be duplicated.

    Not thread-safe: one MitigationWorker thread drives it.
    """

    def __init__(
        self,
        runner: Runner,
        never_block: Iterable[IPv4Address] = (),
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        retry_delays: Iterable[float] = DEFAULT_RETRY_DELAYS,
        on_event: EventSink | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        bindings: IpMacBindings | None = None,
        ipmac_policy: str = DEFAULT_IPMAC_POLICY,
    ) -> None:
        if (
            not isinstance(ttl_seconds, int)
            or isinstance(ttl_seconds, bool)
            or not 1 <= ttl_seconds <= agent.MAX_TTL_SECONDS
        ):
            # Above the agent's limit, every block would be refused.
            raise ValueError(
                f"ttl_seconds must be an integer between 1 and {agent.MAX_TTL_SECONDS}, got {ttl_seconds!r}"
            )
        if ipmac_policy not in IPMAC_POLICIES:
            raise ValueError(f"ipmac_policy must be one of {', '.join(IPMAC_POLICIES)}, got {ipmac_policy!r}")
        self.runner = runner
        self.bindings = bindings if bindings is not None else IpMacBindings()
        self.ipmac_policy = ipmac_policy
        # The floor is applied here too, so a caller cannot build a Firewall
        # that is allowed to block the control host.
        self.never_block = build_never_block() | frozenset(never_block)
        self.ttl_seconds = ttl_seconds
        self.retry_delays = tuple(retry_delays)
        self.on_event = on_event
        self.clock = clock
        self.sleep = sleep
        self.stats: dict[str, int] = {
            "blocks_requested": 0,
            "blocks_applied": 0,
            "blocks_refreshed": 0,
            "blocks_refused": 0,
            "blocks_refused_ipmac": 0,
            "ipmac_unverified_blocks": 0,
            "blocks_failed": 0,
            "block_retries": 0,
            "blocks_abandoned": 0,
        }
        self._expiry: dict[IPv4Address, float] = {}

    # --- lifecycle -------------------------------------------------------

    def setup(self) -> None:
        """Install the table on the enforcing host, replacing any older copy.

        Raises MitigationError after the retries run out. The caller must
        treat that as fatal: a detector asked to mitigate that runs without
        a working firewall looks exactly like one that is protecting the host.
        """
        self._run_with_retries(["setup"], what="setup")
        self._expiry.clear()
        logger.info(
            "mitigation ready via %s: ttl %d s, never blocking %s; ip-mac policy %s, %d static/learned bindings",
            self.runner.description,
            self.ttl_seconds,
            ", ".join(str(ip) for ip in sorted(self.never_block)),
            self.ipmac_policy,
            len(self.bindings),
        )

    # --- the guard -------------------------------------------------------

    def refusal_reason(self, text: str) -> str | None:
        """Why `text` must not be blocked, or None if it may be."""
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return "not an IP address"
        if not isinstance(ip, IPv4Address):
            return "not IPv4"
        if ip in self.never_block:
            return "protected or whitelisted host"
        if ip not in LAB_NETWORK:
            return f"outside the lab network {LAB_NETWORK}"
        if ip in (LAB_NETWORK.network_address, LAB_NETWORK.broadcast_address):
            return "network or broadcast address"
        return None

    def ipmac_verdict(self, alert: Alert) -> tuple[str, str | None, dict]:
        """(ipmac status, refusal code or None, extra event fields) for one alert.

        The order follows the spec's table: several MACs (verified if the
        bound one is among them, else refused), then "cannot verify" (no
        MAC or no binding, decided by the policy), then the alert's MAC
        against the bound one (static first, else the first learned). A conflict on the IP is reported, never a refusal by itself:
        the bound MAC still decides, so an attacker cannot make its own IP
        unblockable by forging one frame with a fake MAC.
        """
        if self.ipmac_policy == "off":
            return "off", None, {}
        macs = alert.src_macs
        bound, conflicted = self.bindings.lookup(alert.src_ip)
        extra = {"ipmac_conflict_seen": True} if conflicted else {}
        if len(macs) > 1:
            # The bound MAC among others: the bound host did send in this
            # window, and an attacker able to put that MAC on the wire could
            # have sent the whole flood from it anyway.
            if bound is not None and bound in macs:
                return "verified", None, {"ipmac_multiple_seen": True, **extra}
            return "multiple", "ipmac_multiple", extra
        if not macs or bound is None:
            return "unverified", ("ipmac_unverified" if self.ipmac_policy == "strict" else None), extra
        if macs[0] != bound:
            return "mismatch", "ipmac_mismatch", {"observed_mac": macs[0], "bound_mac": bound, **extra}
        return "verified", None, extra

    # --- blocking --------------------------------------------------------

    def block(self, alert: Alert, t_alert: float | None = None) -> Event:
        """Block the alert's source, or refuse, or fail - and report which.

        `t_alert` is when the alert was handed over for mitigation (the
        worker stamps it on submit, so time spent in the queue counts as
        mitigation latency). Returns the event, which also goes to `on_event`.
        """
        self.stats["blocks_requested"] += 1
        if t_alert is None:
            t_alert = self.clock()
        event: Event = {
            "event": "",
            "ip": alert.src_ip,
            "rule": alert.rule,
            "attack_type": alert.attack_type,
            "window_start": alert.ts,
            "window_end": alert.window_end,
            "t_alert": t_alert,
            "t_applied": None,
            "attempts": 0,
            "ttl": self.ttl_seconds,
            "error": None,
            "src_macs": list(alert.src_macs),
            "ipmac": None,
        }

        reason = self.refusal_reason(alert.src_ip)
        if reason is not None:
            self.stats["blocks_refused"] += 1
            logger.warning(
                "refusing to block %r for %s: %s (the source may be spoofed)", alert.src_ip, alert.rule, reason
            )
            event.update(event="block_refused", error=reason)
            return self._emit(event)

        # Refusals are final for this alert and never retried: the same
        # bindings would refuse it again. The next alert is checked afresh.
        ipmac, ipmac_refusal, extra = self.ipmac_verdict(alert)
        event.update(ipmac=ipmac, **extra)
        if ipmac_refusal is not None:
            self.stats["blocks_refused"] += 1
            self.stats["blocks_refused_ipmac"] += 1
            logger.warning(
                "refusing to block %s for %s: %s (alert MACs %s, bound MAC %s) - the source may be spoofed",
                alert.src_ip,
                alert.rule,
                ipmac_refusal,
                ", ".join(alert.src_macs) or "none",
                self.bindings.lookup(alert.src_ip)[0] or "none",
            )
            event.update(event="block_refused", error=ipmac_refusal)
            return self._emit(event)
        if ipmac == "unverified":
            logger.warning(
                "blocking %s for %s WITHOUT ip-mac verification (alert MACs %s, no binding or no MAC); policy %s",
                alert.src_ip,
                alert.rule,
                ", ".join(alert.src_macs) or "none",
                self.ipmac_policy,
            )

        ip = IPv4Address(alert.src_ip)
        already_blocked = self._expiry.get(ip, 0.0) > self.clock()
        try:
            attempts = self._run_with_retries(["block", str(ip), str(self.ttl_seconds)], what=f"block {ip}")
        except MitigationError as exc:
            self.stats["blocks_failed"] += 1
            event.update(event="block_failed", attempts=getattr(exc, "attempts", 1), error=str(exc))
            logger.error("block of %s FAILED after %d attempts: %s", ip, event["attempts"], exc)
            return self._emit(event)

        t_applied = self.clock()
        self._expiry[ip] = t_applied + self.ttl_seconds
        self._prune(t_applied)
        kind = "block_refreshed" if already_blocked else "block_applied"
        self.stats["blocks_refreshed" if already_blocked else "blocks_applied"] += 1
        if ipmac == "unverified":
            self.stats["ipmac_unverified_blocks"] += 1
        event.update(event=kind, t_applied=t_applied, attempts=attempts)
        logger.info(
            "%s %s for %d s (%s, %.3f s after the alert)",
            "refreshed block on" if already_blocked else "blocked",
            ip,
            self.ttl_seconds,
            alert.rule,
            t_applied - t_alert,
        )
        return self._emit(event)

    def abandon(self, alert: Alert, t_alert: float, reason: str) -> Event:
        """Record an alert that was never attempted (shutdown deadline). Loud, like a failure."""
        self.stats["blocks_abandoned"] += 1
        logger.error("block of %s ABANDONED: %s", alert.src_ip, reason)
        return self._emit(
            {
                "event": "block_abandoned",
                "ip": alert.src_ip,
                "rule": alert.rule,
                "attack_type": alert.attack_type,
                "window_start": alert.ts,
                "window_end": alert.window_end,
                "t_alert": t_alert,
                "t_applied": None,
                "attempts": 0,
                "ttl": self.ttl_seconds,
                "error": reason,
                "src_macs": list(alert.src_macs),
                "ipmac": None,
            }
        )

    def unblock(self, text: str) -> None:
        """Remove one address from the blocklist. Raises ValueError / MitigationError."""
        ip = IPv4Address(text)
        self._run_with_retries(["unblock", str(ip)], what=f"unblock {ip}")
        self._expiry.pop(ip, None)
        self._emit({"event": "unblocked", "ip": str(ip), "t_applied": self.clock(), "src_macs": [], "ipmac": None})

    def is_blocked(self, text: str) -> bool:
        """Whether this process believes `text` is blocked right now."""
        try:
            return self._expiry.get(IPv4Address(text), 0.0) > self.clock()
        except ValueError:
            return False

    # --- internals -------------------------------------------------------

    def _run_with_retries(self, command: list[str], what: str) -> int:
        """Send `command`, retrying on MitigationError. Returns the attempt that worked.

        Every failed attempt is logged at ERROR. The last error is re-raised,
        with the number of attempts made as its `attempts` attribute.
        A refusal by the agent is re-raised at once: the same command would
        be refused again.
        """
        delays = self.retry_delays
        for attempt in range(1, len(delays) + 2):
            try:
                self.runner.run(command)
                return attempt
            except MitigationRefused as exc:
                logger.error("%s: REFUSED by the agent: %s", what, exc)
                exc.attempts = attempt
                raise
            except MitigationError as exc:
                if attempt > len(delays):
                    exc.attempts = attempt
                    raise
                self.stats["block_retries"] += 1
                logger.error("%s: attempt %d failed (%s); retrying in %g s", what, attempt, exc, delays[attempt - 1])
                self.sleep(delays[attempt - 1])
        raise AssertionError("unreachable")

    def _emit(self, event: Event) -> Event:
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:  # noqa: BLE001 - a broken log sink must not stop mitigation
                logger.exception("mitigation event sink failed for %s", event.get("event"))
        return event

    def _prune(self, now: float) -> None:
        """Drop expired entries once the table outgrows the nft set it mirrors."""
        if len(self._expiry) > agent.BLOCK_SET_SIZE:
            for ip in [ip for ip, until in self._expiry.items() if until <= now]:
                del self._expiry[ip]
