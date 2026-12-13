"""SYN flood: many half-open connections, almost none of them acknowledged."""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    Rule,
    RuleResult,
    Severity,
    record_window_seconds,
    scaled_confidence,
)


class SynFloodRule(Rule):
    """Fires on `syn_count >= min_syn` AND `syn_count / max(ack_count, 1) >= min_syn_ack`
    AND `syn_count / max(unique_ports, 1) >= min_syn_per_port`.

    Volume alone would also fire on a busy but legitimate server, so the
    imbalance matters as much as the count: in a real handshake almost every
    SYN is followed by an ACK, in a flood almost none is. The rule reads the
    raw syn_count / ack_count features rather than syn_ack_ratio, which cannot
    distinguish "40 SYN and no ACK" from "400 SYN and 10 ACK".

    SYNs per port separates a flood from a fast SYN scan. Both send many
    unanswered SYNs, but a flood sends many to each port it hits, while a scan
    sends about one per port: the lab scans (tests/fixtures/portscan_lab.pcap
    and the calibration captures) show exactly 1.0 SYN per port. An earlier
    version capped the number of ports instead (max_unique_ports=10), which
    missed a flood over 11-19 ports outright (spec section 11; the spread15
    lab capture). Measuring density rather than breadth has no such gap. The
    ratio reads another feature of the same record, so the rule still depends
    on no other rule.
    """

    name = "syn_flood"
    severity = Severity.HIGH
    # Calibrated 2026-09-27 against lab captures (experiments/calibration-2026-09-27.md):
    # a hping3 SYN flood put 648-1588 SYN/window with 0 ACK on a single port,
    # baseline at most 1 SYN/window. min_syn=200 clears the noise; min_syn_ack=5
    # separates the flood's huge SYN:ACK ratio from a real ~1:1 handshake;
    # min_syn_per_port=5 splits flood from scan: every scan window measured
    # exactly 1.0 SYN/port, every full flood window 32.8-1588 (32.8-63.9 when
    # spread over 15 ports). 5 leaves room for nmap retransmissions above 1 and
    # sits 6.5x under the lowest flood window.
    # NOTE: min_syn_ack could not be calibrated against a busy legitimate server
    # (the lab has none) - see the report's open items.
    DEFAULT_THRESHOLDS = {"min_syn": 200, "min_syn_ack": 5.0, "min_syn_per_port": 5.0}

    def evaluate(self, record: dict) -> RuleResult:
        min_syn = self.thresholds["min_syn"]
        min_syn_ack = self.thresholds["min_syn_ack"]
        min_syn_per_port = self.thresholds["min_syn_per_port"]

        syn_count = self.feature(record, "syn_count")
        ack_count = self.feature(record, "ack_count")
        if syn_count < min_syn:
            return NOT_FIRED

        syn_per_ack = syn_count / max(ack_count, 1)
        if syn_per_ack < min_syn_ack:
            return NOT_FIRED

        unique_ports = self.feature(record, "unique_ports")
        syn_per_port = syn_count / max(unique_ports, 1)
        if syn_per_port < min_syn_per_port:
            # About one SYN per port means a scan, which port_scan reports.
            return NOT_FIRED

        window_seconds = record_window_seconds(record)
        if window_seconds <= 0:
            # See port_scan: no window length, no trustworthy evidence.
            return NOT_FIRED

        return RuleResult(
            fired=True,
            confidence=scaled_confidence(syn_count, min_syn),
            attack_type="SYN_FLOOD",
            evidence={
                "syn_count": syn_count,
                "ack_count": ack_count,
                "syn_per_ack": syn_per_ack,
                "min_syn": min_syn,
                "min_syn_ack": min_syn_ack,
                "unique_ports": unique_ports,
                "syn_per_port": syn_per_port,
                "min_syn_per_port": min_syn_per_port,
                "window_seconds": window_seconds,
            },
            description=(
                f"{syn_count} SYN and {ack_count} ACK from {record.get('src_ip')} "
                f"in {window_seconds:.1f} s ({syn_per_ack:.1f} SYN per ACK, "
                f"{syn_per_port:.1f} SYN per port over {unique_ports} ports; "
                f"thresholds {min_syn}, {min_syn_ack} and {min_syn_per_port})"
            ),
        )

    def check_config(self, window_seconds: float) -> list[str]:
        problems = []
        if self.thresholds["min_syn"] < 1:
            problems.append(f"min_syn must be at least 1, got {self.thresholds['min_syn']}")
        if self.thresholds["min_syn_ack"] <= 0:
            problems.append(f"min_syn_ack must be greater than 0, got {self.thresholds['min_syn_ack']}")
        if self.thresholds["min_syn_per_port"] <= 0:
            problems.append(
                f"min_syn_per_port must be greater than 0, got {self.thresholds['min_syn_per_port']}"
            )
        return problems
