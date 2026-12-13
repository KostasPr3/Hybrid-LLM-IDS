"""Phase 2: the rule-based baseline detector.

One module per rule (port_scan, syn_flood, ...), each defining a Rule
subclass; engine.py discovers them, runs them over extractor records and
turns fired results into Alerts; filters.py decides which alerts are worth
emitting. This baseline is what the LLM and hybrid detectors are measured
against, so its decisions have to stay explainable: every alert carries the
numbers behind it.
"""

from ptyxiaki.detect.rules.base import (
    NOT_FIRED,
    ConfigError,
    Rule,
    RuleLoadError,
    RuleResult,
    Severity,
    scaled_confidence,
)
from ptyxiaki.detect.rules.engine import Alert, RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import DEFAULT_WHITELIST, AlertFilter

__all__ = [
    "NOT_FIRED",
    "Alert",
    "AlertFilter",
    "ConfigError",
    "DEFAULT_WHITELIST",
    "Rule",
    "RuleEngine",
    "RuleLoadError",
    "RuleResult",
    "Severity",
    "load_rules",
    "scaled_confidence",
]
