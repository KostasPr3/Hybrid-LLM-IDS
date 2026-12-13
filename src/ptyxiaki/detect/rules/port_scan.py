"""Port scan: one source touching many destination ports inside one window."""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    Rule,
    RuleResult,
    Severity,
    record_window_seconds,
    scaled_confidence,
)


class PortScanRule(Rule):
    """Fires on `unique_ports >= min_unique_ports`.

    A scan is the one attack the baseline sees by shape rather than by volume:
    a handful of packets is enough as long as they are spread over many ports.
    A fast SYN scan does not also trip syn_flood (about one SYN per port is
    below its min_syn_per_port), but a SYN flood spread over min_unique_ports
    or more ports trips both rules; the double label is something the
    evaluation discusses.
    """

    name = "port_scan"
    severity = Severity.MEDIUM
    # Calibrated 2026-09-27 against lab captures (experiments/calibration-2026-09-27.md):
    # baseline reaches at most 1 unique port/window, an nmap -sS scan 131-869.
    # 20 sits an order of magnitude above the noise and well below the scan.
    DEFAULT_THRESHOLDS = {"min_unique_ports": 20}

    def evaluate(self, record: dict) -> RuleResult:
        threshold = self.thresholds["min_unique_ports"]
        unique_ports = self.feature(record, "unique_ports")
        if unique_ports < threshold:
            return NOT_FIRED

        window_seconds = record_window_seconds(record)
        if window_seconds <= 0:
            # The evidence and description both quote the window length, and
            # they feed the dashboard and the Phase 3 LLM prompt. Shipping a
            # confident alert that says "in 0.0 s" would be stating a number
            # this code knows is wrong.
            return NOT_FIRED

        return RuleResult(
            fired=True,
            confidence=scaled_confidence(unique_ports, threshold),
            attack_type="PORT_SCAN",
            evidence={
                "unique_ports": unique_ports,
                "threshold": threshold,
                "window_seconds": window_seconds,
                "packet_count": self.feature(record, "packet_count"),
            },
            description=(
                f"{unique_ports} distinct destination ports from {record.get('src_ip')} "
                f"in {window_seconds:.1f} s (threshold {threshold})"
            ),
        )

    def check_config(self, window_seconds: float) -> list[str]:
        threshold = self.thresholds["min_unique_ports"]
        if not 1 <= threshold <= 65535:
            return [f"min_unique_ports must be between 1 and 65535, got {threshold}"]
        return []
