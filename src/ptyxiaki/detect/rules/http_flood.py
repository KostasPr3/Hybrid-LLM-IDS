"""HTTP flood: one source sending HTTP requests faster than any benign client."""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    Rule,
    RuleResult,
    Severity,
    record_window_seconds,
    scaled_confidence,
)
from ptyxiaki.features.extractor import HTTP_PORTS


class HttpFloodRule(Rule):
    """Fires on `http_requests / window_seconds >= min_http_rate`.

    It counts requests, not connections: a flood without keep-alive sends one
    request per connection, one with keep-alive sends many over a few, and
    the request count covers both. A SYN flood on port 80 carries no payload,
    so it never reaches this rule; that one is syn_flood's.
    """

    name = "http_flood"
    severity = Severity.HIGH
    # Calibrated 2026-10-04 (spec R7, experiments/calibration-2c1-2026-10-04.md):
    # above the busiest benign web (10 users = 71 req/s), below the clear flood
    # (200 req/s run = 84-200 req/s). 78 leaves +7 over benign, -6 under the
    # attack. The 20 and 52 req/s floods sit below benign busy, so they are a
    # documented low-and-slow blind spot (motivation for the Phase 3 LLM).
    DEFAULT_THRESHOLDS = {"min_http_rate": 78.0}

    def evaluate(self, record: dict) -> RuleResult:
        window_seconds = record_window_seconds(record)
        if window_seconds <= 0:
            return NOT_FIRED

        http_requests = self.feature(record, "http_requests")
        rate = http_requests / window_seconds
        threshold = self.thresholds["min_http_rate"]
        if rate < threshold:
            return NOT_FIRED

        new_conns_per_port = record.get("features", {}).get("new_conns_per_port", {})
        new_conns = sum(new_conns_per_port.get(str(port), 0) for port in HTTP_PORTS)
        return RuleResult(
            fired=True,
            confidence=scaled_confidence(rate, threshold),
            attack_type="HTTP_FLOOD",
            evidence={
                "http_requests": http_requests,
                "requests_per_second": rate,
                "new_conns": new_conns,
                "requests_per_conn": http_requests / max(new_conns, 1),
                "min_http_rate": threshold,
                "window_seconds": window_seconds,
            },
            description=(
                f"{http_requests} HTTP requests from {record.get('src_ip')} in {window_seconds:.1f} s = "
                f"{rate:.0f} requests/s over {new_conns} new connections (threshold {threshold:.0f})"
            ),
        )

    def check_config(self, window_seconds: float) -> list[str]:
        """Reject a rate that one request in a window would already reach."""
        threshold = self.thresholds["min_http_rate"]
        if threshold <= 0:
            return [f"min_http_rate must be greater than 0, got {threshold}"]
        if threshold * window_seconds <= 1:
            return [
                f"min_http_rate={threshold} over a {window_seconds} s window is at most one request, "
                "so a single request would fire the rule"
            ]
        return []
