"""UDP flood: one source pushing UDP packets far faster than the lab ever does."""

from ptyxiaki.detect.rules._flood import ProtocolFloodRule
from ptyxiaki.detect.rules.base import Severity


class UdpFloodRule(ProtocolFloodRule):
    """Fires on `protocol_counts.udp / window_seconds >= min_udp_rate`."""

    name = "udp_flood"
    severity = Severity.HIGH
    protocol = "udp"
    rate_key = "min_udp_rate"
    attack_type = "UDP_FLOOD"
    # Calibrated 2026-09-27 against lab captures (experiments/calibration-2026-09-27.md):
    # baseline carries 0 UDP; a hping3 UDP flood held ~1257-1449 packets/s.
    # 200/s clears the (zero) noise and catches even a much slower flood.
    DEFAULT_THRESHOLDS = {"min_udp_rate": 200.0}
