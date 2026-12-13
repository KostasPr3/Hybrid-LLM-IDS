"""Few-shot examples, from the calibration set only (spec D8).

One example per label, taken from `data/calibration/` and rendered exactly like
the query record, each with a full answer (label, confidence, reason). A prompt
version may add more (`EXTRA_FEWSHOT_SOURCES`): v2 has a second BENIGN example
from the busy benign web run (spec D8, amended 2026-10-19). The
evaluation set is never a source: `load_calibration_records` resolves every
path and refuses anything under `data/evaluation/` or outside
`data/calibration/`.

Only the calibration sets written by the current extractor are used
(`CALIBRATION_SETS`): `2c1/` and `2a2-reextract/`, the 2A.2 PCAPs extracted
again so they carry the 2C.1 connection features (spec D8 as amended
2026-10-18). The original 2A.2 files at the top of `data/calibration/` lack
those features and are never a few-shot or smoke source; `validate_features`
would reject them anyway.

Selection is deterministic (`select_examples(seed)`): for each label, the
attacker's windows of one calibration run, the middle half of them by time (so
the ramp-up and ramp-down windows are not picked), and one of those chosen with
a fixed seed. A version's extra examples are drawn the same way, with the same
generator, after the one-per-label draws, so they leave those draws unchanged;
the selection is then ordered by label. No feature threshold is used to pick,
so the examples carry no rule knowledge. The selection is written into the prompt file's header, and a
test checks the header still equals `select_examples(seed)`.

`calibration_root=None` means `CALIBRATION_ROOT`, looked up at call time.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path

from ptyxiaki.detect.llm import LABELS
from ptyxiaki.detect.llm.schema import InvalidRecord, validate_features

#: The repository root (src/ptyxiaki/detect/llm/fewshot.py -> four levels up).
REPO_ROOT = Path(__file__).resolve().parents[4]
CALIBRATION_ROOT = REPO_ROOT / "data" / "calibration"
EVALUATION_ROOT = REPO_ROOT / "data" / "evaluation"

#: Calibration subdirectories written by the current extractor (all features present).
CALIBRATION_SETS = ("2c1", "2a2-reextract")

#: Where to find out how to produce the 2A.2 re-extract.
REEXTRACT_README = "data/calibration/2a2-reextract/README.md"

#: The calibration attacker; used only to pick example windows, never rendered.
CALIBRATION_ATTACKER = "192.168.56.10"

#: Which calibration run each label's example comes from. In the benign runs,
#: .10 was the benign web client.
FEWSHOT_SOURCES = {
    "BENIGN": "2c1/benign_web_light.jsonl",
    "PORT_SCAN": "2a2-reextract/port_scan.jsonl",
    "SYN_FLOOD": "2c1/syn_flood_80.jsonl",
    "UDP_FLOOD": "2a2-reextract/udp_flood.jsonl",
    "ICMP_FLOOD": "2a2-reextract/icmp_flood.jsonl",
    "HTTP_FLOOD": "2c1/http_flood_50.jsonl",
    "SSH_BRUTEFORCE": "2c1/ssh_bruteforce_t4.jsonl",
}

#: Examples a prompt version adds to the one-per-label set, as (label, source).
#: v2: busy benign web browsing, which v1's 4b smoke run called HTTP_FLOOD / SYN_FLOOD.
EXTRA_FEWSHOT_SOURCES = {
    "v2": (("BENIGN", "2c1/benign_web_busy.jsonl"),),
}

DEFAULT_SEED = 20261018

#: Confidence written into every example answer.
EXAMPLE_CONFIDENCE = 0.9


class FewShotError(ValueError):
    """A few-shot source is not allowed, or the selection cannot be made."""


@dataclass(frozen=True)
class Example:
    """One few-shot example: where it came from, its features and its answer."""

    label: str
    source: str  # path relative to data/calibration
    line: int  # 1-based line in that file
    features: dict
    reason: str
    confidence: float = EXAMPLE_CONFIDENCE

    def answer(self) -> dict:
        return {"label": self.label, "confidence": self.confidence, "reason": self.reason}


def _root(calibration_root: str | Path | None) -> Path:
    return Path(calibration_root) if calibration_root is not None else CALIBRATION_ROOT


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def check_calibration_path(path: str | Path, calibration_root: str | Path | None = None) -> Path:
    """Return the resolved path if it is a calibration file, else raise FewShotError.

    Resolved first, so `..` segments and symlinks cannot reach the evaluation
    set. The evaluation directory is refused explicitly, even if a caller
    passes it as the calibration root.
    """
    resolved = Path(path).resolve()
    root = _root(calibration_root).resolve()
    evaluation = EVALUATION_ROOT.resolve()
    if _inside(resolved, evaluation) or _inside(root, evaluation) or "evaluation" in resolved.parts:
        raise FewShotError(f"refusing an evaluation-set path as a few-shot source: {resolved}")
    if not _inside(resolved, root):
        raise FewShotError(f"few-shot sources must be under {root}: {resolved}")
    return resolved


def load_calibration_records(path: str | Path, calibration_root: str | Path | None = None) -> list[tuple[int, dict]]:
    """Read a calibration JSONL as (1-based line, record) pairs, after the path check."""
    resolved = check_calibration_path(path, calibration_root)
    if not resolved.exists():
        hint = f"; see {REEXTRACT_README}" if "2a2-reextract" in resolved.parts else ""
        raise FewShotError(f"calibration file missing: {resolved}{hint}")
    rows: list[tuple[int, dict]] = []
    with open(resolved, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if line.strip():
                rows.append((number, json.loads(line)))
    return rows


def calibration_files(calibration_root: str | Path | None = None) -> list[Path]:
    """The JSONL files of the current-extractor calibration sets, sorted."""
    root = _root(calibration_root)
    return sorted(path for name in CALIBRATION_SETS for path in (root / name).glob("*.jsonl"))


def _middle_half(rows: list[tuple[int, dict]]) -> list[tuple[int, dict]]:
    quarter = len(rows) // 4
    middle = rows[quarter : len(rows) - quarter]
    return middle or rows


def _draw(rng: random.Random, root: Path, label: str, source: str) -> tuple[str, str, int]:
    rows = load_calibration_records(root / source, root)
    attacker = [(number, record) for number, record in rows if record.get("src_ip") == CALIBRATION_ATTACKER]
    if not attacker:
        raise FewShotError(f"no {CALIBRATION_ATTACKER} windows in {source}")
    attacker.sort(key=lambda item: (item[1].get("ts", ""), item[0]))
    number, _ = rng.choice(_middle_half(attacker))
    return label, source, number


def select_examples(seed: int = DEFAULT_SEED, calibration_root: str | Path | None = None,
                    version: str = "v1") -> list[tuple[str, str, int]]:
    """The (label, source, line) of each example of a prompt version, in label order, for this seed."""
    root = _root(calibration_root)
    rng = random.Random(seed)
    selection = [_draw(rng, root, label, FEWSHOT_SOURCES[label]) for label in LABELS]
    selection += [_draw(rng, root, label, source) for label, source in EXTRA_FEWSHOT_SOURCES.get(version, ())]
    return sorted(selection, key=lambda item: LABELS.index(item[0]))


def _num(value: float) -> str:
    return f"{value:g}"


def example_reason(label: str, features: dict) -> str:
    """A one-sentence reason for an example answer, citing its fields."""
    get = features.get
    protocols = get("protocol_counts", {})
    if label == "BENIGN":
        return (f"packet_rate {_num(get('packet_rate', 0))}, unique_ports {get('unique_ports', 0)}, "
                f"ack_count {get('ack_count', 0)}: normal client traffic.")
    if label == "PORT_SCAN":
        return (f"unique_ports {get('unique_ports', 0)} with syn_count {get('syn_count', 0)} and "
                f"ack_count {get('ack_count', 0)}: many ports probed.")
    if label == "SYN_FLOOD":
        return (f"syn_count {get('syn_count', 0)}, unique_ports {get('unique_ports', 0)}, "
                f"ack_count {get('ack_count', 0)}: SYNs never complete.")
    if label == "UDP_FLOOD":
        return f"protocol_counts udp {protocols.get('udp', 0)} at packet_rate {_num(get('packet_rate', 0))}: a UDP stream."
    if label == "ICMP_FLOOD":
        return f"protocol_counts icmp {protocols.get('icmp', 0)} at packet_rate {_num(get('packet_rate', 0))}: an ICMP stream."
    if label == "HTTP_FLOOD":
        return f"http_requests {get('http_requests', 0)} in one window to port 80: a request flood."
    if label == "SSH_BRUTEFORCE":
        recent = get("recent_completed_conns_per_port", {}).get("22", 0)
        return f"recent_completed_conns_per_port 22 is {recent}: repeated SSH logins."
    raise FewShotError(f"unknown label {label!r}")


def load_examples(
    selection: list[tuple[str, str, int]],
    calibration_root: str | Path | None = None,
) -> list[Example]:
    """Load the selected example records and build their answers.

    Each example must come from a current-extractor set and carry every
    feature, so it is rendered exactly like a query.
    """
    root = _root(calibration_root)
    examples: list[Example] = []
    for label, source, line in selection:
        if label not in LABELS:
            raise FewShotError(f"unknown label {label!r} in the few-shot selection")
        if source.split("/", 1)[0] not in CALIBRATION_SETS:
            raise FewShotError(f"{source}: few-shot examples come only from {', '.join(CALIBRATION_SETS)}")
        rows = dict(load_calibration_records(root / source, root))
        if line not in rows:
            raise FewShotError(f"{source} has no record on line {line}")
        features = rows[line].get("features", {})
        try:
            validate_features(features)
        except InvalidRecord as exc:
            raise FewShotError(f"{source}:{line}: {exc}") from None
        examples.append(Example(label=label, source=source, line=line, features=features,
                                reason=example_reason(label, features)))
    return examples
