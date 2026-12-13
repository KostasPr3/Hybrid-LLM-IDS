"""Tests for detect/rules/engine.py: discovery fails loudly, evaluation does not."""

import logging
import time

import pytest
from helpers import records_for, tcp_packet

from ptyxiaki.detect.rules import base as base_module
from ptyxiaki.detect.rules.base import ConfigError, Rule, RuleLoadError, RuleResult, Severity
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules

WINDOW = 2.0


@pytest.fixture
def record() -> dict:
    """One real extractor record, not a hand-written dict."""
    return records_for([tcp_packet(0.1)], WINDOW)[0]


class _AlwaysFires(Rule):
    name = "always_fires"
    severity = Severity.LOW
    DEFAULT_THRESHOLDS = {"limit": 1}

    def evaluate(self, record: dict) -> RuleResult:
        return RuleResult(fired=True, confidence=0.9, attack_type="TEST", evidence={"n": 1}, description="test")


class _Explodes(Rule):
    name = "explodes"
    severity = Severity.LOW

    def evaluate(self, record: dict) -> RuleResult:
        raise ValueError("this rule is broken")


class _Slow(Rule):
    name = "slow"
    severity = Severity.LOW

    def evaluate(self, record: dict) -> RuleResult:
        time.sleep(0.06)  # over the 50 ms budget
        return RuleResult(fired=False)


class _Impossible(Rule):
    name = "impossible"
    severity = Severity.LOW

    def evaluate(self, record: dict) -> RuleResult:
        return RuleResult(fired=False)

    def check_config(self, window_seconds: float) -> list[str]:
        return ["min_ports must be 1..65535, got 0"]


def test_a_rule_that_raises_does_not_stop_the_others(record, caplog):
    engine = RuleEngine([_Explodes(), _AlwaysFires()], WINDOW)

    with caplog.at_level(logging.ERROR):
        alerts = engine.evaluate(record)

    assert [alert.rule for alert in alerts] == ["always_fires"]
    assert engine.stats["rule_errors"] == 1
    assert "this rule is broken" in caplog.text


def test_a_slow_rule_is_logged_and_counted(record, caplog):
    engine = RuleEngine([_Slow()], WINDOW)

    with caplog.at_level(logging.WARNING):
        engine.evaluate(record)

    assert engine.stats["rule_slow"] == 1
    assert "over the 50 ms budget" in caplog.text


def test_a_fired_result_becomes_an_alert_carrying_the_record_identity(record):
    engine = RuleEngine([_AlwaysFires()], WINDOW)

    alert = engine.evaluate(record)[0]

    assert (alert.ts, alert.window_end, alert.src_ip) == (record["ts"], record["window_end"], record["src_ip"])
    assert (alert.attack_type, alert.severity, alert.confidence) == ("TEST", "low", 0.9)
    assert '"attack_type": "TEST"' in alert.to_json()
    assert engine.stats == {
        "records_seen": 1,
        "records_invalid": 0,
        "alerts_raised": 1,
        "rule_errors": 0,
        "rule_slow": 0,
    }


def test_startup_reports_every_infeasible_threshold_at_once():
    with pytest.raises(ConfigError) as excinfo:
        RuleEngine([_Impossible(), _AlwaysFires()], WINDOW)

    assert "impossible: min_ports must be 1..65535, got 0" in str(excinfo.value)


def test_an_unknown_threshold_key_is_refused():
    with pytest.raises(RuleLoadError, match="unknown threshold 'limitt'"):
        _AlwaysFires({"limitt": 5})


def test_a_known_threshold_key_overrides_the_default():
    assert _AlwaysFires({"limit": 5}).thresholds == {"limit": 5}


def test_thresholds_for_an_unknown_rule_are_refused():
    with pytest.raises(RuleLoadError, match="unknown rule"):
        load_rules({"port_scna": {"min_unique_ports": 5}})


def test_a_rule_module_that_fails_to_import_is_fatal(monkeypatch):
    """A rule that vanishes is worse than a crash: the system would report
    "no attack" for traffic nobody is inspecting any more."""

    def explode(name: str):
        raise ImportError("no numpy for you")

    monkeypatch.setattr(
        "ptyxiaki.detect.rules.engine.pkgutil.iter_modules",
        lambda path: [type("info", (), {"name": "fake_rule"})()],
    )
    monkeypatch.setattr("ptyxiaki.detect.rules.engine.importlib.import_module", explode)

    with pytest.raises(RuleLoadError, match="could not import rule module"):
        load_rules()


def test_duplicate_rule_names_are_fatal(monkeypatch):
    class _Twin(Rule):
        name = "always_fires"
        severity = Severity.LOW

        def evaluate(self, record: dict) -> RuleResult:
            return RuleResult(fired=False)

    fake_module = type("fake", (), {})()
    fake_module.A = _AlwaysFires
    fake_module.B = _Twin
    for cls in (_AlwaysFires, _Twin):
        monkeypatch.setattr(cls, "__module__", "ptyxiaki.detect.rules.fake_rule", raising=False)

    monkeypatch.setattr(
        "ptyxiaki.detect.rules.engine.pkgutil.iter_modules",
        lambda path: [type("info", (), {"name": "fake_rule"})()],
    )
    monkeypatch.setattr("ptyxiaki.detect.rules.engine.importlib.import_module", lambda name: fake_module)

    with pytest.raises(RuleLoadError, match="duplicate rule name"):
        load_rules()


def test_record_window_seconds_reads_the_window_from_the_record(record):
    assert base_module.record_window_seconds(record) == WINDOW


def test_scaled_confidence_is_half_at_the_threshold_and_one_at_double():
    assert base_module.scaled_confidence(20, 20) == 0.5
    assert base_module.scaled_confidence(30, 20) == 0.75
    assert base_module.scaled_confidence(40, 20) == 1.0
    assert base_module.scaled_confidence(400, 20) == 1.0


class _ReturnsNonsense(Rule):
    name = "returns_nonsense"
    severity = Severity.LOW

    def evaluate(self, record: dict) -> RuleResult:
        return None  # the most likely authoring mistake after raising


def test_a_rule_returning_the_wrong_type_is_counted_not_fatal(record, caplog):
    engine = RuleEngine([_ReturnsNonsense(), _AlwaysFires()], WINDOW)

    with caplog.at_level(logging.ERROR):
        alerts = engine.evaluate(record)

    assert [alert.rule for alert in alerts] == ["always_fires"]
    assert engine.stats["rule_errors"] == 1
    assert "not a RuleResult" in caplog.text


@pytest.mark.parametrize(
    "broken",
    [
        {"features": {"unique_ports": 50}},  # no ts / window_end / src_ip at all
        {"ts": "1970-01-01T00:00:00Z", "window_end": "1970-01-01T00:00:02Z", "features": {}},
        {"ts": "1970-01-01T00:00:00Z", "window_end": "not-a-time", "src_ip": "10.0.0.5", "features": {}},
        {"ts": None, "window_end": "1970-01-01T00:00:02Z", "src_ip": "10.0.0.5", "features": {}},
        {"ts": "1970-01-01T00:00:00Z", "window_end": "1970-01-01T00:00:02Z", "src_ip": "", "features": {}},
        [1, 2],  # valid JSON, but not an object
        None,
        42,
    ],
)
def test_a_record_that_cannot_identify_itself_is_skipped_not_fatal(broken, caplog):
    """One truncated JSONL line used to kill a whole live run."""
    engine = RuleEngine([_AlwaysFires()], WINDOW)

    with caplog.at_level(logging.WARNING):
        assert engine.evaluate(broken) == []

    assert engine.stats["records_invalid"] == 1


def test_a_rule_class_without_a_name_is_refused(monkeypatch):
    class _Nameless(Rule):
        severity = Severity.LOW

        def evaluate(self, record: dict) -> RuleResult:
            return RuleResult(fired=False)

    fake_module = type("fake", (), {})()
    fake_module.Nameless = _Nameless  # vars() reads the instance dict, as for a real module
    monkeypatch.setattr(_Nameless, "__module__", "ptyxiaki.detect.rules.fake_rule", raising=False)
    monkeypatch.setattr(
        "ptyxiaki.detect.rules.engine.pkgutil.iter_modules",
        lambda path: [type("info", (), {"name": "fake_rule"})()],
    )
    monkeypatch.setattr("ptyxiaki.detect.rules.engine.importlib.import_module", lambda name: fake_module)

    with pytest.raises(RuleLoadError, match="sets no 'name'"):
        load_rules()
