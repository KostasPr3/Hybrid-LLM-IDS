"""The committed lab captures and the alerts the detector gives on them.

Shared by tests/test_lab_regression.py and tests/data/regenerate_lab_alerts.py
(Phase 2C.1 spec, R4). The golden file was written by the detector as it was
*before* Phase 2C.1 changed anything, so the test proves that the new features
and rules leave every old alert exactly as it was.

Two views per input, because they catch different regressions:

- `candidates`: everything any rule fired, before the AlertFilter;
- `emitted`: what the CLI prints with its default filter options.
"""

import json
from dataclasses import asdict
from pathlib import Path

from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS, DEFAULT_WHITELIST, AlertFilter
from ptyxiaki.features.extractor import DEFAULT_WINDOW_SECONDS, extract_windows

REPO = Path(__file__).resolve().parents[1]
GOLDEN_PATH = Path(__file__).parent / "data" / "lab_alerts_golden.json"

# The CLI's own defaults (detect/rules/__main__.py), so `emitted` is what an
# operator would have seen.
CLI_MIN_CONFIDENCE = 0.5
CLI_COOLDOWN_SECONDS = 30.0


def lab_inputs() -> list[Path]:
    """Every committed lab capture, as repo-relative paths in a fixed order."""
    paths = sorted((REPO / "data" / "calibration").glob("*.jsonl"))
    paths += sorted((REPO / "tests" / "fixtures").glob("*_lab.jsonl"))
    paths += sorted((REPO / "tests" / "fixtures").glob("*_lab.pcap"))
    return paths


def _records(path: Path) -> list[dict]:
    if path.suffix == ".pcap":
        # Imported here so the Scapy layers are registered before the reader opens.
        from scapy.utils import PcapReader

        with PcapReader(str(path)) as packets:
            return list(extract_windows(packets, DEFAULT_WINDOW_SECONDS))
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def alerts_for(path: Path) -> dict:
    """{"candidates": [...], "emitted": [...]} for one capture, as plain dicts."""
    engine = RuleEngine(load_rules(), DEFAULT_WINDOW_SECONDS)
    alert_filter = AlertFilter(CLI_MIN_CONFIDENCE, DEFAULT_WHITELIST, CLI_COOLDOWN_SECONDS, DEFAULT_PROTECTED_HOSTS)
    candidates, emitted = [], []
    for record in _records(path):
        fired = engine.evaluate(record)
        candidates += fired
        emitted += alert_filter.apply(fired)
    # A JSON round trip turns the tuple src_macs into a list, as in the file.
    return json.loads(json.dumps({"candidates": [asdict(a) for a in candidates], "emitted": [asdict(a) for a in emitted]}))


def all_lab_alerts() -> dict:
    """{repo-relative path: alerts_for(path)} over every lab input."""
    return {path.relative_to(REPO).as_posix(): alerts_for(path) for path in lab_inputs()}
