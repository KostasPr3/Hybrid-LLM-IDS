"""Tests for detect/rules/filters.py: the outcomes, in order."""

import logging

from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.detect.rules.filters import MAX_COOLDOWN_ENTRIES, AlertFilter


def alert(
    src_ip: str = "192.168.56.10",
    confidence: float = 0.9,
    window_end_second: int = 2,
    rule: str = "port_scan",
) -> Alert:
    """An alert shaped exactly like the engine's, with a settable window time."""
    return Alert(
        ts="1970-01-01T00:00:00Z",
        window_end=f"1970-01-01T00:00:{window_end_second:02d}Z",
        src_ip=src_ip,
        rule=rule,
        attack_type="PORT_SCAN",
        severity="medium",
        confidence=confidence,
        evidence={"unique_ports": 57},
        description="test alert",
    )


def test_a_whitelisted_source_is_dropped_before_any_other_check():
    alert_filter = AlertFilter(min_confidence=0.9, whitelist={"192.168.56.1"})

    assert alert_filter.apply([alert(src_ip="192.168.56.1", confidence=0.1)]) == []
    assert alert_filter.stats["alerts_whitelisted"] == 1
    assert alert_filter.stats["alerts_suppressed"] == 0


def test_a_protected_host_source_is_dropped_before_the_whitelist():
    """An alert naming a protected host as the source is reply traffic, not an attack."""
    alert_filter = AlertFilter(
        min_confidence=0.9, whitelist={"192.168.56.20"}, protected_hosts={"192.168.56.20"}
    )

    assert alert_filter.apply([alert(src_ip="192.168.56.20", confidence=0.1)]) == []
    assert alert_filter.stats["alerts_protected"] == 1
    # Protected is checked first, so the whitelist counter stays untouched.
    assert alert_filter.stats["alerts_whitelisted"] == 0
    assert alert_filter.stats["alerts_suppressed"] == 0


def test_a_protected_host_alert_is_logged_as_a_warning(caplog):
    """The source is forgeable, so the operator must see the drop at WARNING."""
    alert_filter = AlertFilter(protected_hosts={"192.168.56.20"})

    with caplog.at_level(logging.WARNING):
        assert alert_filter.apply([alert(src_ip="192.168.56.20")]) == []

    assert "protected host 192.168.56.20" in caplog.text


def test_a_protected_host_drops_only_the_reply_shaped_rules():
    """A syn_flood or udp_flood cannot be reply traffic, so it still fires."""
    alert_filter = AlertFilter(whitelist=set(), protected_hosts={"192.168.56.20"})
    candidates = [
        alert(src_ip="192.168.56.20", rule=rule, window_end_second=2)
        for rule in ("port_scan", "icmp_flood", "syn_flood", "udp_flood")
    ]

    emitted = alert_filter.apply(candidates)

    assert sorted(a.rule for a in emitted) == ["syn_flood", "udp_flood"]
    assert alert_filter.stats["alerts_protected"] == 2


def test_a_flood_from_a_protected_host_still_meets_the_whitelist():
    """A non-reply rule from a protected host goes on through the later checks."""
    alert_filter = AlertFilter(whitelist={"192.168.56.20"}, protected_hosts={"192.168.56.20"})

    assert alert_filter.apply([alert(src_ip="192.168.56.20", rule="syn_flood")]) == []
    assert alert_filter.stats["alerts_protected"] == 0
    assert alert_filter.stats["alerts_whitelisted"] == 1


def test_an_alert_under_the_confidence_floor_is_suppressed():
    alert_filter = AlertFilter(min_confidence=0.5)

    assert alert_filter.apply([alert(confidence=0.49)]) == []
    assert alert_filter.stats["alerts_suppressed"] == 1


def test_a_suppressed_alert_does_not_start_a_cooldown():
    """Otherwise a weak alert would hide the confident one right behind it."""
    alert_filter = AlertFilter(min_confidence=0.5, cooldown_seconds=30.0)

    alert_filter.apply([alert(confidence=0.4, window_end_second=2)])
    emitted = alert_filter.apply([alert(confidence=0.9, window_end_second=4)])

    assert len(emitted) == 1


def test_the_same_rule_and_source_are_silenced_for_the_cooldown_in_window_time():
    alert_filter = AlertFilter(cooldown_seconds=30.0)

    first = alert_filter.apply([alert(window_end_second=2)])
    during = alert_filter.apply([alert(window_end_second=30)])  # 28 s later
    after = alert_filter.apply([alert(window_end_second=32)])  # 30 s later

    assert (len(first), len(during), len(after)) == (1, 0, 1)
    assert alert_filter.stats == {
        "alerts_protected": 0,
        "alerts_whitelisted": 0,
        "alerts_suppressed": 0,
        "alerts_cooldown": 1,
        "alerts_out_of_order": 0,
        "alerts_undated": 0,
        "alerts_fired": 2,
    }


def test_the_cooldown_is_per_rule_and_per_source():
    alert_filter = AlertFilter(cooldown_seconds=30.0)
    alert_filter.apply([alert()])

    emitted = alert_filter.apply([alert(rule="syn_flood"), alert(src_ip="192.168.56.11"), alert()])

    assert len(emitted) == 2
    assert alert_filter.stats["alerts_cooldown"] == 1


def test_expired_entries_are_dropped_first_when_the_table_fills():
    """The cooldown table must not grow with every source IP ever seen."""
    alert_filter = AlertFilter(cooldown_seconds=30.0)

    # One alert per source, all in the same old window, filling the table.
    alert_filter.apply(
        [alert(src_ip=f"10.0.0.{n}", window_end_second=2) for n in range(MAX_COOLDOWN_ENTRIES + 1)]
    )
    assert len(alert_filter._last_emitted) <= MAX_COOLDOWN_ENTRIES

    # A much later window: every old entry is now past its cooldown.
    alert_filter.apply([alert(src_ip="10.9.9.9", window_end_second=59)])

    assert len(alert_filter._last_emitted) == 1


def test_the_table_stays_capped_even_when_nothing_has_expired():
    """A flood from thousands of (spoofed) sources inside one cooldown window.

    Nothing is expired, so eviction by age is the only thing keeping the table
    - and the per-alert scan over it - bounded.
    """
    alert_filter = AlertFilter(cooldown_seconds=30.0)

    alert_filter.apply(
        [
            alert(src_ip=f"10.1.{n // 256}.{n % 256}", window_end_second=2)
            for n in range(MAX_COOLDOWN_ENTRIES * 2)
        ]
    )

    assert len(alert_filter._last_emitted) == MAX_COOLDOWN_ENTRIES
    assert alert_filter.stats["alerts_fired"] == MAX_COOLDOWN_ENTRIES * 2


def test_a_far_future_alert_cannot_mute_the_rule_for_the_rest_of_the_run():
    """The cooldown poisoning found in the security review.

    One record claiming a window in the year 9999 used to write that time into
    the cooldown table, after which every genuine alert for the same
    (rule, source) measured as "inside the cooldown" and was dropped for good.
    """
    alert_filter = AlertFilter(cooldown_seconds=30.0)
    poisoned = Alert(
        ts="1970-01-01T00:00:00Z",
        window_end="9999-01-01T00:00:00Z",
        src_ip="192.168.56.10",
        rule="port_scan",
        attack_type="PORT_SCAN",
        severity="medium",
        confidence=1.0,
        evidence={},
        description="poisoned",
    )

    assert len(alert_filter.apply([poisoned])) == 1
    genuine = alert_filter.apply([alert(window_end_second=2)])

    assert len(genuine) == 1
    assert alert_filter.stats["alerts_out_of_order"] == 1
    # The stored time fell back to the genuine one, so the cooldown works again.
    assert alert_filter.apply([alert(window_end_second=4)]) == []


def test_a_far_future_alert_does_not_expire_live_cooldowns_on_later_prunes():
    """Pruning used to measure expiry from the newest window time ever seen.

    One year-9999 record pinned that time in the future, so every later prune
    treated all live cooldowns as expired and duplicate alerts came through.
    """
    alert_filter = AlertFilter(cooldown_seconds=30.0)
    poisoned = Alert(
        ts="1970-01-01T00:00:00Z",
        window_end="9999-01-01T00:00:00Z",
        src_ip="172.16.0.1",
        rule="port_scan",
        attack_type="PORT_SCAN",
        severity="medium",
        confidence=1.0,
        evidence={},
        description="poisoned",
    )
    alert_filter.apply([poisoned])

    # With the poisoned entry, the last of these takes the table past the cap,
    # so a prune runs right after the last source's cooldown starts.
    sources = [f"10.1.{n // 256}.{n % 256}" for n in range(MAX_COOLDOWN_ENTRIES)]
    alert_filter.apply([alert(src_ip=src_ip, window_end_second=2) for src_ip in sources])

    # That source is still inside its cooldown and must stay silenced.
    assert alert_filter.apply([alert(src_ip=sources[-1], window_end_second=4)]) == []


def test_an_unparsable_window_end_is_emitted_not_fatal():
    """The filter used to raise ValueError straight out of apply()."""
    alert_filter = AlertFilter()
    broken = Alert(
        ts="1970-01-01T00:00:00Z",
        window_end="not-a-time",
        src_ip="192.168.56.10",
        rule="port_scan",
        attack_type="PORT_SCAN",
        severity="medium",
        confidence=1.0,
        evidence={},
        description="broken timestamp",
    )

    assert len(alert_filter.apply([broken])) == 1
    assert alert_filter.stats["alerts_undated"] == 1
    assert alert_filter._last_emitted == {}


def test_a_whitelisted_alert_is_logged_rather_than_vanishing(caplog):
    """A spoofed management address must not be invisible, only unalerted."""
    alert_filter = AlertFilter(whitelist={"192.168.56.1"})

    with caplog.at_level(logging.WARNING):
        assert alert_filter.apply([alert(src_ip="192.168.56.1")]) == []

    assert "whitelisted source 192.168.56.1" in caplog.text
