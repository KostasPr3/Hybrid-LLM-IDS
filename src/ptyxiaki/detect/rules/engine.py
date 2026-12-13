"""Discover the rules, run them over records, and turn what fires into alerts.

Two jobs that are easy to confuse: `load_rules()` builds the rule set once at
startup and fails loudly if anything about it is wrong, while `RuleEngine`
runs that rule set per record and must never die, whatever a rule does.
"""

import importlib
import json
import logging
import pkgutil
import re
import time
from dataclasses import asdict, dataclass
from inspect import isabstract

import ptyxiaki.detect.rules as rules_package
from ptyxiaki.detect.rules.base import ConfigError, Rule, RuleLoadError, RuleResult, parse_iso

logger = logging.getLogger(__name__)

# Modules in the package that are infrastructure, not rules.
_NON_RULE_MODULES = {"base", "engine", "filters", "__main__"}

# The contract's time budget for one rule on one record (see Rule's docstring).
SLOW_RULE_SECONDS = 0.05

_MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def record_src_macs(record: dict) -> tuple[str, ...]:
    """The record's `src_macs`, lowercased, sorted and de-duplicated.

    Records written before Phase 2B.1 have no such key, and a hand-edited
    JSONL line may hold anything there; both read as "no MAC seen" (an
    empty tuple), which the firewall treats as unverified, never as a match.
    Entries that are not MAC addresses are dropped.
    """
    value = record.get("src_macs") if isinstance(record, dict) else None
    if not isinstance(value, list):
        return ()
    macs = {item.lower() for item in value if isinstance(item, str) and _MAC_PATTERN.match(item.lower())}
    return tuple(sorted(macs))


@dataclass(frozen=True)
class Alert:
    """One rule firing on one (window, source IP), ready to log, show or block on."""

    ts: str
    window_end: str
    src_ip: str
    rule: str
    attack_type: str
    severity: str
    confidence: float
    evidence: dict
    description: str
    # The Ethernet source MACs seen for src_ip in this window (Phase 2B.1),
    # copied from the record. Identity metadata for the firewall's IP-to-MAC
    # check; empty when the capture had no Ethernet header.
    src_macs: tuple[str, ...] = ()

    def to_json(self) -> str:
        """One JSON line, as written to stdout by the CLI."""
        return json.dumps(asdict(self))


def load_rules(thresholds_config: dict | None = None) -> list[Rule]:
    """Import every rule module in this package and instantiate its rules.

    `thresholds_config` is {rule_name: {threshold_key: value}}. Anything that
    does not add up - a module that fails to import, two rules claiming the
    same name, a config entry for a rule that does not exist - raises
    RuleLoadError instead of quietly shrinking the rule set, because a
    detector silently missing a rule still reports "no attack".
    """
    discovered: dict[str, type[Rule]] = {}

    for module_info in pkgutil.iter_modules(rules_package.__path__):
        short_name = module_info.name
        if short_name in _NON_RULE_MODULES or short_name.startswith("_"):
            continue

        full_name = f"{rules_package.__name__}.{short_name}"
        try:
            module = importlib.import_module(full_name)
        except Exception as exc:  # noqa: BLE001 - re-raised as RuleLoadError below
            raise RuleLoadError(f"could not import rule module {full_name!r}: {exc}") from exc

        for attribute in vars(module).values():
            if not (isinstance(attribute, type) and issubclass(attribute, Rule)):
                continue
            # Skip Rule itself, abstract helpers, and classes merely imported
            # into the module (they belong to whichever module defines them).
            if isabstract(attribute) or attribute.__module__ != full_name:
                continue
            for required in ("name", "severity"):
                if not hasattr(attribute, required):
                    raise RuleLoadError(
                        f"{full_name}.{attribute.__name__} is a Rule but sets no {required!r}"
                    )
            if not attribute.enabled:
                logger.info("rule %s is disabled, skipping", attribute.name)
                continue
            if attribute.name in discovered:
                other = discovered[attribute.name]
                raise RuleLoadError(
                    f"duplicate rule name {attribute.name!r}: "
                    f"{other.__module__}.{other.__name__} and {full_name}.{attribute.__name__}"
                )
            discovered[attribute.name] = attribute

    config = thresholds_config or {}
    unknown = sorted(set(config) - set(discovered))
    if unknown:
        known = ", ".join(sorted(discovered)) or "none"
        raise RuleLoadError(f"thresholds given for unknown rule(s): {', '.join(unknown)} (known: {known})")

    # Sorted by name so evaluation order - and therefore the alert order in a
    # window - is the same on every run and on every machine.
    return [discovered[name](config.get(name)) for name in sorted(discovered)]


class RuleEngine:
    """Runs a fixed set of rules over extractor records.

    Startup is strict (see __init__), evaluation is forgiving: a rule that
    raises or runs long is logged and counted, and the other rules still get
    their say on that record.
    """

    def __init__(self, rules: list[Rule], window_seconds: float) -> None:
        """Check every rule's thresholds against `window_seconds` before running any.

        Raises ConfigError listing *all* problems at once, so a misconfigured
        deployment is fixed in one pass instead of one restart per typo. The
        failure this prevents: a threshold that can never be reached inside a
        window, which looks exactly like "no attacks detected".
        """
        self.rules = list(rules)
        self.window_seconds = window_seconds
        self.stats: dict[str, int] = {
            "records_seen": 0,
            "records_invalid": 0,
            "alerts_raised": 0,
            "rule_errors": 0,
            "rule_slow": 0,
        }

        problems = [
            f"{rule.name}: {problem}"
            for rule in self.rules
            for problem in rule.check_config(window_seconds)
        ]
        if problems:
            raise ConfigError(
                f"unusable rule configuration at window_seconds={window_seconds}:\n  "
                + "\n  ".join(problems)
            )

    @staticmethod
    def _identity(record: object) -> tuple[str, str, str] | None:
        """The (ts, window_end, src_ip) an alert needs, or None if unusable.

        Records reach the engine from a PCAP, a live capture, or a JSONL file
        that anything may have written. Reading these keys with bare
        subscripts made one truncated line kill a whole run, which is exactly
        what the rest of this class is written to prevent. A JSONL line can
        also be valid JSON that is not an object at all (``[1, 2]``, ``null``).
        """
        if not isinstance(record, dict):
            return None
        ts = record.get("ts")
        window_end = record.get("window_end")
        src_ip = record.get("src_ip")
        if not (isinstance(ts, str) and isinstance(window_end, str) and isinstance(src_ip, str) and src_ip):
            return None
        if parse_iso(ts) is None or parse_iso(window_end) is None:
            return None
        return ts, window_end, src_ip

    def evaluate(self, record: dict) -> list[Alert]:
        """Run every rule on one record and return the alerts that fired.

        These are candidate alerts: whitelisting, the confidence floor and the
        cooldown are filters.AlertFilter's job, not the engine's. A record
        that cannot identify itself is counted and skipped: an alert nobody
        can attribute to a source and a time is of no use downstream.
        """
        self.stats["records_seen"] += 1
        alerts: list[Alert] = []

        identity = self._identity(record)
        if identity is None:
            self.stats["records_invalid"] += 1
            logger.warning("skipping record without a usable ts / window_end / src_ip: %r", record)
            return alerts
        ts, window_end, src_ip = identity
        src_macs = record_src_macs(record)

        for rule in self.rules:
            started = time.perf_counter()
            try:
                result = rule.evaluate(record)
            except Exception:  # noqa: BLE001 - a broken rule must not stop the others
                self.stats["rule_errors"] += 1
                logger.exception("rule %s raised on record %s/%s", rule.name, record.get("ts"), record.get("src_ip"))
                continue
            duration = time.perf_counter() - started

            if not isinstance(result, RuleResult):
                self.stats["rule_errors"] += 1
                logger.error("rule %s returned %r, not a RuleResult", rule.name, type(result).__name__)
                continue

            if duration > SLOW_RULE_SECONDS:
                self.stats["rule_slow"] += 1
                logger.warning(
                    "rule %s took %.1f ms, over the %.0f ms budget",
                    rule.name,
                    duration * 1000,
                    SLOW_RULE_SECONDS * 1000,
                )

            if not result.fired:
                continue

            alerts.append(
                Alert(
                    ts=ts,
                    window_end=window_end,
                    src_ip=src_ip,
                    rule=rule.name,
                    attack_type=result.attack_type or "UNKNOWN",
                    severity=rule.severity.value,
                    confidence=result.confidence,
                    evidence=result.evidence,
                    description=result.description,
                    src_macs=src_macs,
                )
            )
            self.stats["alerts_raised"] += 1

        return alerts
