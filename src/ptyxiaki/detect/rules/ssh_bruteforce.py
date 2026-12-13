"""SSH brute force: many completed connections to the SSH port within the last minute."""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    Rule,
    RuleResult,
    Severity,
    scaled_confidence,
)


class SshBruteforceRule(Rule):
    """Fires on `recent_completed_conns_per_port[port] >= min_attempts`.

    A brute force tool opens a few connections per second for tens of
    seconds, which one 2 s window cannot show. The extractor keeps that memory
    (the `recent_*` features, spec R1), so this rule stays a function of one
    record like every other rule.

    It counts *completed* connections: a SYN flood or a SYN scan on the port
    completes none (the sender's kernel answers the SYN-ACK with RST), while a
    real SSH client completes its handshake before the first password. One
    connection can carry several password attempts, and the session is
    encrypted, so the rule counts connections, not passwords.
    """

    name = "ssh_bruteforce"
    severity = Severity.HIGH
    # Calibrated 2026-10-04 (spec R7, experiments/calibration-2c1-2026-10-04.md):
    # completed connections to port 22 over the 60 s horizon. Benign SSH and a
    # slow brute force (hydra -t 1) both reach 5; a normal-pace brute force
    # (hydra -t 4) reaches 13. 9 leaves +4 over benign, -4 under the attack. The
    # -t 1 brute force sits at the benign level, so it is a documented
    # low-and-slow blind spot (motivation for the Phase 3 LLM).
    DEFAULT_THRESHOLDS = {"port": 22, "min_attempts": 9}

    def evaluate(self, record: dict) -> RuleResult:
        port = str(self.thresholds["port"])
        min_attempts = self.thresholds["min_attempts"]
        features = record.get("features", {})

        attempts = features.get("recent_completed_conns_per_port", {}).get(port, 0)
        if attempts < min_attempts:
            return NOT_FIRED

        horizon = features.get("recent_horizon_seconds", 0)
        return RuleResult(
            fired=True,
            confidence=scaled_confidence(attempts, min_attempts),
            attack_type="SSH_BRUTEFORCE",
            evidence={
                "port": int(port),
                "attempts_in_horizon": attempts,
                "new_conns_in_horizon": features.get("recent_new_conns_per_port", {}).get(port, 0),
                "completed_in_window": features.get("completed_conns_per_port", {}).get(port, 0),
                "horizon_seconds": horizon,
                "min_attempts": min_attempts,
            },
            description=(
                f"{attempts} completed connections from {record.get('src_ip')} to port {port} "
                f"in the last {horizon:.0f} s (threshold {min_attempts})"
            ),
        )

    def check_config(self, window_seconds: float) -> list[str]:
        problems = []
        port = self.thresholds["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            problems.append(f"port must be an integer between 1 and 65535, got {port!r}")
        if self.thresholds["min_attempts"] < 2:
            problems.append(f"min_attempts must be at least 2, got {self.thresholds['min_attempts']}")
        return problems
