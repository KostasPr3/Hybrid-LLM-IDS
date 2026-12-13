"""Firewall: the never-block guard, dedup/refresh, retries and reported failures."""

import pytest

from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.mitigate.firewall import Firewall, build_never_block
from ptyxiaki.mitigate.runner import DryRunRunner, MitigationError, MitigationRefused

ATTACKER = "192.168.56.10"


def make_alert(src_ip: str = ATTACKER, rule: str = "syn_flood") -> Alert:
    return Alert(
        ts="2026-09-27T10:00:00Z",
        window_end="2026-09-27T10:00:02Z",
        src_ip=src_ip,
        rule=rule,
        attack_type="SYN_FLOOD",
        severity="high",
        confidence=1.0,
        evidence={},
        description="test",
    )


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FlakyRunner(DryRunRunner):
    """Fails the first `failures` calls, then behaves like a dry run."""

    def __init__(self, failures: int) -> None:
        super().__init__()
        self.failures = failures
        self.calls = 0

    def run(self, command: list[str]) -> str:
        self.calls += 1
        if self.calls <= self.failures:
            raise MitigationError("ssh exited 255: Connection refused")
        return super().run(command)


def make_firewall(runner=None, **kwargs):
    events = []
    clock = kwargs.pop("clock", FakeClock())
    firewall = Firewall(
        runner if runner is not None else DryRunRunner(),
        on_event=events.append,
        clock=clock,
        sleep=lambda seconds: None,
        **kwargs,
    )
    return firewall, events


# --- requirement 1: never block a protected or whitelisted host -----------------


@pytest.mark.parametrize("ip", ["192.168.56.20", "192.168.56.1", "192.168.56.30"])
def test_refuses_the_lab_hosts_even_with_an_empty_never_block_argument(ip):
    firewall, events = make_firewall(never_block=())

    event = firewall.block(make_alert(ip))

    assert event["event"] == "block_refused"
    assert firewall.runner.commands == []
    assert firewall.stats["blocks_refused"] == 1
    assert firewall.stats["blocks_applied"] == 0
    assert events == [event]


def test_refuses_extra_never_block_hosts():
    firewall, _ = make_firewall(never_block=build_never_block(["192.168.56.40"]))

    assert firewall.block(make_alert("192.168.56.40"))["event"] == "block_refused"


@pytest.mark.parametrize(
    "ip",
    ["8.8.8.8", "10.0.0.5", "127.0.0.1", "192.168.56.0", "192.168.56.255", "::1", "fe80::1",
     "not-an-ip", "", "192.168.56.10; nft flush ruleset", "192.168.56.10 }\nflush ruleset"],
)
def test_refuses_out_of_lab_invalid_and_injection_strings(ip):
    firewall, _ = make_firewall()

    event = firewall.block(make_alert(ip))

    assert event["event"] == "block_refused"
    assert firewall.runner.commands == []


def test_setup_sends_the_setup_command():
    firewall, _ = make_firewall()

    firewall.setup()

    assert firewall.runner.commands == [["setup"]]


def test_the_control_host_is_in_the_floor_whatever_the_caller_passes():
    firewall, _ = make_firewall(never_block=())

    assert "192.168.56.30" in {str(ip) for ip in firewall.never_block}


# --- blocking, dedup and refresh ------------------------------------------------


def test_block_applies_and_reports_times():
    clock = FakeClock(1000.0)
    firewall, events = make_firewall(clock=clock, ttl_seconds=60)

    event = firewall.block(make_alert(), t_alert=999.5)

    assert event["event"] == "block_applied"
    assert event["t_alert"] == 999.5 and event["t_applied"] == 1000.0
    assert event["attempts"] == 1 and event["ttl"] == 60
    assert firewall.runner.commands[-1] == ["block", ATTACKER, "60"]
    assert firewall.is_blocked(ATTACKER)


def test_a_second_alert_while_blocked_refreshes_instead_of_blocking_twice():
    clock = FakeClock(1000.0)
    firewall, _ = make_firewall(clock=clock, ttl_seconds=60)
    firewall.block(make_alert())

    clock.now = 1030.0
    event = firewall.block(make_alert())

    assert event["event"] == "block_refreshed"
    assert firewall.stats["blocks_applied"] == 1
    assert firewall.stats["blocks_refreshed"] == 1


def test_after_expiry_the_next_alert_is_a_new_block():
    clock = FakeClock(1000.0)
    firewall, _ = make_firewall(clock=clock, ttl_seconds=60)
    firewall.block(make_alert())

    clock.now = 1061.0
    assert not firewall.is_blocked(ATTACKER)
    assert firewall.block(make_alert())["event"] == "block_applied"
    assert firewall.stats["blocks_applied"] == 2


# --- requirement 3: no silent failure -------------------------------------------


def test_a_flaky_runner_is_retried_and_the_retries_are_counted():
    firewall, _ = make_firewall(FlakyRunner(failures=2))

    event = firewall.block(make_alert())

    assert event["event"] == "block_applied"
    assert event["attempts"] == 3
    assert firewall.stats["block_retries"] == 2


def test_a_permanent_failure_is_reported_counted_and_retried_on_the_next_alert(caplog):
    runner = FlakyRunner(failures=10**6)
    firewall, events = make_firewall(runner)

    event = firewall.block(make_alert())

    assert event["event"] == "block_failed"
    assert "Connection refused" in event["error"]
    assert firewall.stats["blocks_failed"] == 1
    assert not firewall.is_blocked(ATTACKER)
    assert any(record.levelname == "ERROR" and "FAILED" in record.message for record in caplog.records)

    runner.failures = 0
    assert firewall.block(make_alert())["event"] == "block_applied"
    assert [e["event"] for e in events] == ["block_failed", "block_applied"]


def test_a_failed_setup_raises():
    firewall, _ = make_firewall(FlakyRunner(failures=10**6))

    with pytest.raises(MitigationError):
        firewall.setup()


def test_a_broken_event_sink_does_not_stop_the_block():
    def broken(event):
        raise RuntimeError("disk full")

    firewall = Firewall(DryRunRunner(), on_event=broken, sleep=lambda s: None)

    assert firewall.block(make_alert())["event"] == "block_applied"


def test_unblock_removes_the_address():
    firewall, events = make_firewall()
    firewall.block(make_alert())

    firewall.unblock(ATTACKER)

    assert not firewall.is_blocked(ATTACKER)
    assert firewall.runner.commands[-1] == ["unblock", ATTACKER]
    assert events[-1]["event"] == "unblocked"


def test_an_agent_refusal_is_reported_as_failed_and_not_retried():
    class RefusingRunner(DryRunRunner):
        def run(self, command):
            raise MitigationRefused("ssh exited 2: ptyxiaki-fw-agent: refused: 192.168.56.10 is a protected host")

    firewall, events = make_firewall(RefusingRunner())

    event = firewall.block(make_alert())

    assert event["event"] == "block_failed"
    assert event["attempts"] == 1
    assert "refused" in event["error"]
    assert firewall.stats["block_retries"] == 0
    assert firewall.stats["blocks_failed"] == 1


def test_a_refusal_after_transient_failures_reports_every_attempt():
    class FailThenRefuse(FlakyRunner):
        def run(self, command):
            if self.calls >= self.failures:
                self.calls += 1
                raise MitigationRefused("ssh exited 2: refused")
            return super().run(command)

    firewall, _ = make_firewall(FailThenRefuse(failures=2))

    event = firewall.block(make_alert())

    assert event["event"] == "block_failed"
    assert event["attempts"] == 3


def test_a_permanent_failure_reports_every_attempt():
    firewall, _ = make_firewall(FlakyRunner(failures=10**6))

    assert firewall.block(make_alert())["attempts"] == 3


def test_a_ttl_above_the_agent_limit_is_rejected():
    from ptyxiaki.mitigate.agent import MAX_TTL_SECONDS

    with pytest.raises(ValueError):
        make_firewall(ttl_seconds=MAX_TTL_SECONDS + 1)
