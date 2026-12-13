"""ICMP flood: ping traffic at a rate no interactive use produces."""

from ptyxiaki.detect.rules._flood import ProtocolFloodRule
from ptyxiaki.detect.rules.base import Severity


class IcmpFloodRule(ProtocolFloodRule):
    """Fires on `protocol_counts.icmp / window_seconds >= min_icmp_rate`.

    MEDIUM rather than HIGH: an ICMP flood is loud but rarely the dangerous
    part of an attack, and a misfire here costs less than one on a TCP rule.
    """

    name = "icmp_flood"
    severity = Severity.MEDIUM
    protocol = "icmp"
    rate_key = "min_icmp_rate"
    attack_type = "ICMP_FLOOD"
    # Calibrated 2026-09-27 against lab captures (experiments/calibration-2026-09-27.md):
    # baseline ping is ~1 ICMP/s; a hping3 ICMP flood held ~700-826 packets/s.
    # 100/s sits ~100x above the baseline and well below the flood. NOTE: echo
    # replies make the *victim* cross this too; that reply-traffic false
    # positive is dropped by filters.AlertFilter's protected-host set, not here.
    DEFAULT_THRESHOLDS = {"min_icmp_rate": 100.0}
