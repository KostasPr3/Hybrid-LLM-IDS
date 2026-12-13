"""The rule contract: what a rule is, and what the engine guarantees.

Everything a rule author needs lives here - the Rule base class, the result
it returns, and the two small helpers (`scaled_confidence`,
`record_window_seconds`) that keep the four baseline rules consistent with
each other.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import ClassVar

# The timestamp format features/extractor.py writes into every record.
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class RuleLoadError(Exception):
    """A rule could not be loaded or configured: bad import, duplicate name, unknown threshold.

    Always fatal at startup. A rule that silently disappears is worse than a
    crash, because the system then reports "no attack" for traffic nobody is
    looking at any more.
    """


class ConfigError(Exception):
    """Thresholds that cannot fire (or always fire) at the configured window size."""


class Severity(str, Enum):
    """How bad the attack is if the rule is right. Not the same as confidence."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class RuleResult:
    """What a rule returns for one record.

    `evidence` is for machines - the dashboard, and the LLM prompt in Phase 3
    - so it holds the numbers behind the decision. `description` is the same
    decision in one sentence for a human. Keeping them apart means neither has
    to be parsed out of the other.
    """

    fired: bool
    confidence: float = 0.0  # 0..1
    attack_type: str | None = None  # e.g. "PORT_SCAN", "SYN_FLOOD", "HTTP_FLOOD", "SSH_BRUTEFORCE"
    evidence: dict = field(default_factory=dict)  # JSON-serializable ONLY
    description: str = ""  # human-readable, one sentence


NOT_FIRED = RuleResult(fired=False)


def scaled_confidence(value: float, threshold: float) -> float:
    """Map a metric onto 0.5..1.0: 0.5 exactly at the threshold, 1.0 at twice it.

    Only call this when `value >= threshold`. Barely crossing a placeholder
    threshold should not look certain, which is what a flat confidence of 1.0
    for every fired rule would claim.
    """
    return min(1.0, 0.5 + 0.5 * (value / threshold - 1))


def parse_iso(value: object) -> float | None:
    """Epoch seconds for one extractor timestamp, or None if it is unusable.

    Never raises: callers here run on records that may come from a file
    someone hand-edited, and a bad timestamp must not tear down a live run.
    """
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, ISO_FORMAT).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def record_window_seconds(record: dict) -> float:
    """Length of the window this record covers, taken from the record itself.

    Rules derive rates from this rather than from a global constant, so they
    stay correct when the pipeline runs with a different --window-seconds.
    The extractor writes the exact float as features.window_seconds; the
    fallback to `window_end - ts` is for records captured before that key
    existed, and is only accurate to whole seconds because that is the
    resolution of the two timestamps.

    Returns 0.0 rather than raising when nothing usable is there, because a
    rule must never raise (see Rule). Rate rules treat 0.0 as "cannot decide".
    """
    exact = record.get("features", {}).get("window_seconds")
    if isinstance(exact, (int, float)) and not isinstance(exact, bool) and exact > 0:
        return float(exact)

    start = parse_iso(record.get("ts"))
    end = parse_iso(record.get("window_end"))
    if start is None or end is None:
        return 0.0
    return end - start if end > start else 0.0


class Rule(ABC):
    """One detection rule, evaluated per (window, source IP) record.

    The contract, enforced by engine.RuleEngine:

    1. `evaluate` never raises. Catch internally and return NOT_FIRED.
    2. `evaluate` finishes in under 50 ms.
    3. `evidence` contains only JSON types: dict, list, str, int, float, bool,
       None. No set values - use a sorted list.

    The engine still wraps every call in its own try/except and times it,
    because a baseline detector that dies on one malformed record is worse
    than one that misses it. Breaking the contract is a bug in the rule, and
    the engine's stats counters are how you find it.

    Subclasses set `name` (unique, snake_case), `severity`, and
    `DEFAULT_THRESHOLDS`, and may override `check_config`. A rule must not
    depend on any other rule: the engine gives no ordering guarantee beyond
    "sorted by name".
    """

    name: ClassVar[str]
    severity: ClassVar[Severity]
    enabled: ClassVar[bool] = True
    DEFAULT_THRESHOLDS: ClassVar[dict] = {}

    def __init__(self, thresholds: dict | None = None) -> None:
        """Start from DEFAULT_THRESHOLDS and apply `thresholds` on top.

        An unknown key is a RuleLoadError, not a warning: a typo in a config
        file must not silently leave the default in place.
        """
        merged = dict(self.DEFAULT_THRESHOLDS)
        for key, value in (thresholds or {}).items():
            if key not in merged:
                known = ", ".join(sorted(merged)) or "none"
                raise RuleLoadError(f"rule {self.name!r}: unknown threshold {key!r} (known: {known})")
            merged[key] = value
        self.thresholds = merged

    @abstractmethod
    def evaluate(self, record: dict) -> RuleResult:
        """Decide on one extractor record. Never raises; returns NOT_FIRED when unsure."""

    def check_config(self, window_seconds: float) -> list[str]:
        """Return human-readable reasons why these thresholds cannot work.

        Called once at startup with the pipeline's window size. An empty list
        means the configuration is feasible. See RuleEngine.__init__.
        """
        return []

    @staticmethod
    def feature(record: dict, key: str, default: float = 0) -> float:
        """Read one feature, defaulting instead of raising on an odd record.

        Part of keeping contract rule 1 ("evaluate never raises") cheap to
        honour: a record missing a key reads as 0 and simply does not fire.
        """
        return record.get("features", {}).get(key, default)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} name={self.name!r} thresholds={self.thresholds!r}>"
