"""The hybrid zone bounds (Phase 4A spec H2): `config/hybrid-zones.json`, its hash, its freeze.

The bounds were set on the calibration set only (`scripts/hybrid/zone_table.py`,
`experiments/hybrid/zones-calibration.md`) and approved on 2026-10-26. A zone
exists only for a rule with a doubtful band; every other rule's hit is
CLEAR_ATTACK. Per zoned rule:

- ESCALATE: the rule does not fire and `escalate_min <= value < threshold`;
- CONFIRM: the rule fires and `threshold <= value < confirm_max`;
- CLEAR_ATTACK: `value >= confirm_max`.

`zones_sha256` is the SHA-256 of the file's bytes (the repository checks it out
with LF endings, `.gitattributes`), so `sha256sum config/hybrid-zones.json`
gives the same value. It goes into the header of every hybrid predictions
file. Like the prompt (3A A6), the file is frozen: an evaluation input runs the
hybrid only with `FROZEN_ZONES_SHA256` (`check_frozen_for_evaluation`), and
`test_zones_file_is_frozen` pins both the hash and the values. A change of the
bounds after the freeze is recorded with its date in the spec.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ptyxiaki.detect.llm.fewshot import REPO_ROOT
from ptyxiaki.detect.llm.prompt import is_evaluation_input
from ptyxiaki.detect.rules.base import record_window_seconds

ZONES_PATH = REPO_ROOT / "config" / "hybrid-zones.json"

#: The zone file frozen on 2026-10-26 (spec H2, acceptance A2). An evaluation input runs with this hash only.
FROZEN_ZONES_SHA256 = "81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc"


def _ssh_attempts(record: dict) -> float:
    return record.get("features", {}).get("recent_completed_conns_per_port", {}).get("22", 0)


def _http_rate(record: dict) -> float:
    seconds = record_window_seconds(record)
    return record.get("features", {}).get("http_requests", 0) / seconds if seconds > 0 else 0.0


#: The value each zoned rule compares with its threshold, computed as the rule computes it.
ZONE_VALUES: dict[str, Callable[[dict], float]] = {
    "ssh_bruteforce": _ssh_attempts,
    "http_flood": _http_rate,
}

#: The class a zone's rule alerts as: the only attack answer of the LLM that zone accepts (H1b, 2026-10-30).
ZONE_CLASSES = {"ssh_bruteforce": "SSH_BRUTEFORCE", "http_flood": "HTTP_FLOOD"}

#: The rule threshold key that a zone's `threshold` must equal.
THRESHOLD_KEYS = {"ssh_bruteforce": "min_attempts", "http_flood": "min_http_rate"}


class ZonesError(ValueError):
    """The zone file is missing, malformed, or does not match the rules."""


class ZonesNotFrozen(ValueError):
    """An evaluation input was about to run with a zone file other than the frozen one."""


@dataclass(frozen=True)
class Zone:
    rule: str
    escalate_min: float
    threshold: float
    confirm_max: float

    def value(self, record: dict) -> float:
        return ZONE_VALUES[self.rule](record)


@dataclass(frozen=True)
class Zones:
    path: Path
    sha256: str
    status: str
    zones: dict[str, Zone]


def _number(name: str, key: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ZonesError(f"{name}.{key} must be a number, got {value!r}")
    return float(value)


def load_zones(path: str | Path | None = None) -> Zones:
    """Read and check a zone file; `None` means `config/hybrid-zones.json`."""
    path = Path(path) if path is not None else ZONES_PATH
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ZonesError(f"cannot read the zone file {path}: {exc}") from exc
    try:
        document = json.loads(data)
    except ValueError as exc:
        raise ZonesError(f"{path.name}: not JSON: {exc}") from exc
    entries = document.get("zones") if isinstance(document, dict) else None
    if not isinstance(entries, dict):
        raise ZonesError(f"{path.name}: no \"zones\" object")
    zones: dict[str, Zone] = {}
    for name, entry in entries.items():
        if name not in ZONE_VALUES:
            raise ZonesError(f"{path.name}: no zone value is defined for rule {name!r} "
                             f"(known: {', '.join(sorted(ZONE_VALUES))})")
        if not isinstance(entry, dict):
            raise ZonesError(f"{path.name}: zone {name!r} is not an object")
        low, threshold, high = (_number(name, key, entry.get(key))
                                for key in ("escalate_min", "threshold", "confirm_max"))
        if not 0 < low < threshold < high:
            raise ZonesError(f"{name}: need 0 < escalate_min < threshold < confirm_max, "
                             f"got {low:g} / {threshold:g} / {high:g}")
        zones[name] = Zone(name, low, threshold, high)
    return Zones(path, hashlib.sha256(data).hexdigest(), str(document.get("status", "")), zones)


def check_rule_thresholds(zones: Zones, rules) -> None:
    """Raise ZonesError unless every zone's threshold is its rule's threshold (the rules stay fixed)."""
    by_name = {rule.name: rule for rule in rules}
    for name, zone in zones.zones.items():
        if name not in by_name:
            raise ZonesError(f"zone for rule {name!r}, which is not loaded")
        thresholds = by_name[name].thresholds
        actual = thresholds[THRESHOLD_KEYS[name]]
        if float(actual) != zone.threshold:
            raise ZonesError(f"{name}: zone threshold {zone.threshold:g} is not the rule's "
                             f"{THRESHOLD_KEYS[name]} {actual:g}")
        if name == "ssh_bruteforce" and str(thresholds["port"]) != "22":
            raise ZonesError(f"ssh_bruteforce watches port {thresholds['port']}, the zone reads port 22")


def check_frozen_for_evaluation(path: str | Path, zones: Zones) -> None:
    """Raise ZonesNotFrozen if `path` is an evaluation input and the zone file is not the frozen one (H2)."""
    if is_evaluation_input(path) and zones.sha256 != FROZEN_ZONES_SHA256:
        raise ZonesNotFrozen(
            f"{Path(path).name} is an evaluation input: the hybrid runs it only with the frozen zone file "
            f"{FROZEN_ZONES_SHA256[:12]}, not {zones.sha256[:12]} (spec H2)"
        )
