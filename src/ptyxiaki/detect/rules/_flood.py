"""Shared body of the per-protocol flood rules (UDP, ICMP).

Not a rule itself: the leading underscore keeps engine.load_rules() from
looking at this module. UDP and ICMP floods differ only in which
protocol_counts entry they read and how fast is "too fast", so the rate
arithmetic, the evidence and the config check live here once.
"""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    Rule,
    RuleResult,
    record_window_seconds,
    scaled_confidence,
)


class ProtocolFloodRule(Rule):
    """Fires when one source sends `protocol` packets faster than `rate_key` allows.

    The rate is packets in this window divided by the window length taken from
    the record, so a run with a different --window-seconds stays correct.
    """

    protocol: str  # key inside features.protocol_counts, e.g. "udp"
    rate_key: str  # key inside self.thresholds, e.g. "min_udp_rate"
    attack_type: str  # e.g. "UDP_FLOOD"

    def evaluate(self, record: dict) -> RuleResult:
        window_seconds = record_window_seconds(record)
        if window_seconds <= 0:
            # Unparsable or sub-second window: no trustworthy rate, so no claim.
            return NOT_FIRED

        protocol_counts = record.get("features", {}).get("protocol_counts", {})
        packet_count = protocol_counts.get(self.protocol, 0)
        rate = packet_count / window_seconds
        threshold = self.thresholds[self.rate_key]
        if rate < threshold:
            return NOT_FIRED

        return RuleResult(
            fired=True,
            confidence=scaled_confidence(rate, threshold),
            attack_type=self.attack_type,
            evidence={
                "protocol": self.protocol,
                "packet_count": packet_count,
                "packets_per_second": rate,
                "threshold": threshold,
                "window_seconds": window_seconds,
            },
            description=(
                f"{packet_count} {self.protocol.upper()} packets from {record.get('src_ip')} "
                f"in {window_seconds:.1f} s = {rate:.0f} packets/s (threshold {threshold:.0f})"
            ),
        )

    def check_config(self, window_seconds: float) -> list[str]:
        """Reject a rate that no window could ever carry - or that one packet would trip."""
        threshold = self.thresholds[self.rate_key]
        if threshold <= 0:
            return [f"{self.rate_key} must be greater than 0, got {threshold}"]
        # <= 1, not < 1: at exactly one packet per window a single packet
        # already reaches the rate and fires the rule, which is the case this
        # check exists to reject.
        if threshold * window_seconds <= 1:
            return [
                f"{self.rate_key}={threshold} over a {window_seconds} s window is at most one "
                "packet, so a single packet would fire the rule"
            ]
        return []
