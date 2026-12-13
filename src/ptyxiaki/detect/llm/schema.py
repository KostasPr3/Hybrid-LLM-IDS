"""What goes into the prompt and what may come back (spec D2, D3, D4).

Two checks, one on each side of the model:

- `validate_features` runs before rendering. Exactly the extractor's feature
  names are allowed, all of them (a record without the 2C.1 connection
  features is from an older extractor and is rejected, 3A spec D8 as amended
  2026-10-18). Every value must be a finite number or a per-port dict with
  digit-only keys (or `protocol_counts` with its three fixed keys). Anything
  else is rejected, which also removes the string channel a prompt injection
  would need: no field the model reads can carry free text.
- `parse_answer` runs on the model's text. It must be one JSON object with
  exactly `label` (one of the seven classes), `confidence` (0..1) and `reason`
  (a non-empty sentence). Anything else is a parse failure, which the detector
  turns into a fail-open BENIGN decision. A reason longer than
  `MAX_REASON_CHARS` is not a failure: it is cut to that length and flagged
  `reason_truncated` (D4 as amended 2026-10-18).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass

from ptyxiaki.detect.llm import LABELS

#: Scalar features the extractor writes (Phase 1 + 2C.1).
SCALAR_FEATURES = frozenset({
    "packet_count",
    "packet_rate",
    "window_seconds",
    "syn_count",
    "ack_count",
    "syn_ack_ratio",
    "unique_ports",
    "conns_per_ip",
    "new_conns",
    "http_requests",
    "recent_horizon_seconds",
})

#: Per-port dict features: {"<port>": count}.
PORT_DICT_FEATURES = frozenset({
    "new_conns_per_port",
    "completed_conns_per_port",
    "recent_new_conns_per_port",
    "recent_completed_conns_per_port",
})

PROTOCOL_KEYS = frozenset({"tcp", "udp", "icmp"})

KNOWN_FEATURES = SCALAR_FEATURES | PORT_DICT_FEATURES | {"protocol_counts"}

_PORT_KEY = re.compile(r"^[0-9]{1,5}$")

#: Upper bound on `reason`, in characters (D4: one sentence, ~15 words).
MAX_REASON_CHARS = 120

#: The answer schema sent to the backends as JSON Schema (Ollama `format`).
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": list(LABELS)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "reason": {"type": "string", "maxLength": MAX_REASON_CHARS},
    },
    "required": ["label", "confidence", "reason"],
    "additionalProperties": False,
}

ANSWER_KEYS = frozenset(OUTPUT_SCHEMA["properties"])


class InvalidRecord(ValueError):
    """A record's features cannot be rendered into a prompt."""


class ParseError(ValueError):
    """The model's answer is not a valid decision."""


@dataclass(frozen=True)
class Answer:
    """One valid model answer."""

    label: str
    confidence: float
    reason: str
    reason_truncated: bool = False


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def validate_features(features: object) -> dict:
    """Return the features unchanged if they are safe to render, else raise InvalidRecord.

    Unknown keys and missing keys are both rejected: every record the model
    sees, examples included, has the same fields.
    """
    if not isinstance(features, dict):
        raise InvalidRecord("features is not an object")
    missing = KNOWN_FEATURES - set(features)
    if missing:
        raise InvalidRecord(f"missing features {sorted(missing)} (a record from an older extractor?)")
    for key, value in features.items():
        if key not in KNOWN_FEATURES:
            raise InvalidRecord(f"unknown feature {key!r}")
        if key in SCALAR_FEATURES:
            if not _is_number(value):
                raise InvalidRecord(f"feature {key!r} is not a finite number")
            continue
        if not isinstance(value, dict):
            raise InvalidRecord(f"feature {key!r} is not an object")
        for sub_key, count in value.items():
            if key == "protocol_counts":
                if sub_key not in PROTOCOL_KEYS:
                    raise InvalidRecord(f"protocol_counts has unknown key {sub_key!r}")
            elif not (isinstance(sub_key, str) and _PORT_KEY.match(sub_key)):
                raise InvalidRecord(f"feature {key!r} has a non-port key {sub_key!r}")
            if not _is_number(count):
                raise InvalidRecord(f"feature {key}[{sub_key!r}] is not a finite number")
    return features


def parse_answer(text: object) -> Answer:
    """Parse and validate one model answer, or raise ParseError."""
    if not isinstance(text, str) or not text.strip():
        raise ParseError("empty answer")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"not JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ParseError("answer is not a JSON object")
    keys = set(data)
    if keys != ANSWER_KEYS:
        missing = sorted(ANSWER_KEYS - keys)
        extra = sorted(keys - ANSWER_KEYS)
        raise ParseError(f"wrong keys (missing {missing}, extra {extra})")
    label = data["label"]
    if label not in LABELS:
        raise ParseError(f"unknown label {label!r}")
    confidence = data["confidence"]
    if not _is_number(confidence) or not 0 <= confidence <= 1:
        raise ParseError(f"confidence {confidence!r} is not a number in 0..1")
    reason = data["reason"]
    if not isinstance(reason, str) or not reason.strip():
        raise ParseError("reason is not a non-empty string")
    reason = reason.strip()
    truncated = len(reason) > MAX_REASON_CHARS
    return Answer(label=label, confidence=float(confidence), reason=reason[:MAX_REASON_CHARS],
                  reason_truncated=truncated)
