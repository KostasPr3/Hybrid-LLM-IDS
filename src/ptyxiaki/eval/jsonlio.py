"""Tiny JSONL read/write shared by the Phase 2D CLIs."""

from __future__ import annotations

import json
from collections.abc import Sequence


def read_jsonl(path: str) -> list[dict]:
    """Read a JSONL file into a list of records. A blank line is skipped."""
    records: list[dict] = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} line {number}: not JSON: {exc}") from exc
    return records


def write_jsonl(records: Sequence[dict], path: str) -> None:
    """Write records to a JSONL file, one compact JSON object per line."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(record) + "\n" for record in records)
