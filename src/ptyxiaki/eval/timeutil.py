"""Timestamp helpers shared by the Phase 2D labeller and orchestrator.

The extractor writes whole-second UTC timestamps (`2026-10-14T20:04:50Z`,
`base.ISO_FORMAT`). The manifest is written in the same format so the two are
directly comparable without timezone or NTP games (spec D2). `parse_iso` is
deliberately more forgiving than `base.parse_iso`: it also accepts fractional
seconds, so a hand-edited manifest or a future sub-second timestamp still
reads.
"""

from datetime import datetime, timezone

#: Whole-second UTC, matching the extractor and `detect.rules.base.ISO_FORMAT`.
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def to_iso(epoch_seconds: float) -> str:
    """Format epoch seconds as a whole-second UTC timestamp, like the extractor."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime(ISO_FORMAT)


def parse_iso(value: object) -> float | None:
    """Epoch seconds for one timestamp string, or None if it is unusable.

    Accepts the whole-second form the extractor and manifest use, and also an
    ISO-8601 string with fractional seconds and/or an explicit `+00:00`/`Z`
    offset. Never raises: a bad timestamp in a hand-edited manifest must fail
    loudly at the call site (as a None that the caller rejects), not crash a
    long run.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    # datetime.fromisoformat (3.10) does not accept a trailing 'Z'; normalise.
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()
