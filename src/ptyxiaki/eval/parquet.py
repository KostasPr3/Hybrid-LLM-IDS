"""Phase 2D Parquet export (spec R8): the labelled JSONL as a Parquet table.

JSON Lines is the source of truth (diff-friendly, the labeller's output); this
module exports it to Parquet for analysis in pandas. One row per record. The
scalar features (`packet_rate`, `http_requests`, ...) become their own typed
columns, which is what analysis reads. The per-port and protocol dictionaries
have keys that vary per row, so they are stored as JSON-string columns rather
than exploded into sparse columns; this keeps the export lossless and the
round-trip exact (`read_parquet(write_parquet(records)) == records`), which the
test checks. `label`, `src_ip`, `ts`, `window_end` and `src_macs` (as a list)
are kept as the spec requires.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import pyarrow as pa
import pyarrow.parquet as pq

# Top-level record keys handled explicitly; everything in `features` is split
# into scalar columns and JSON-string columns below.
_TOP_KEYS = ("ts", "window_end", "src_ip", "src_macs", "label")

# Prefixes that keep features apart from top-level keys in the flat table.
_SCALAR_PREFIX = "feat."
_JSON_PREFIX = "featjson."


def _feature_columns(records: Sequence[dict]) -> tuple[list[str], list[str]]:
    """The scalar and dict feature keys across all records, each sorted.

    The extractor emits a fixed feature schema, but we take the union across
    rows so a record written by an older extractor does not silently drop a
    column. A key seen as a dict anywhere is a JSON column; otherwise scalar.
    """
    dict_keys: set[str] = set()
    scalar_keys: set[str] = set()
    for record in records:
        for key, value in record.get("features", {}).items():
            if isinstance(value, dict):
                dict_keys.add(key)
            else:
                scalar_keys.add(key)
    # A key that is a dict in one row must not also be a scalar column.
    scalar_keys -= dict_keys
    return sorted(scalar_keys), sorted(dict_keys)


def records_to_table(records: Sequence[dict]) -> pa.Table:
    """Build the Arrow table (one row per record)."""
    records = list(records)
    scalar_keys, dict_keys = _feature_columns(records)

    columns: dict[str, list] = {key: [] for key in _TOP_KEYS}
    for key in scalar_keys:
        columns[_SCALAR_PREFIX + key] = []
    for key in dict_keys:
        columns[_JSON_PREFIX + key] = []

    for record in records:
        features = record.get("features", {})
        columns["ts"].append(record.get("ts"))
        columns["window_end"].append(record.get("window_end"))
        columns["src_ip"].append(record.get("src_ip"))
        columns["src_macs"].append(list(record.get("src_macs", [])))
        columns["label"].append(record.get("label"))
        for key in scalar_keys:
            columns[_SCALAR_PREFIX + key].append(features.get(key))
        for key in dict_keys:
            value = features.get(key)
            # sort_keys so the stored JSON is stable and diffable.
            columns[_JSON_PREFIX + key].append(None if value is None else json.dumps(value, sort_keys=True))

    return pa.table(columns)


def write_parquet(records: Sequence[dict], path: str) -> int:
    """Write records to a Parquet file. Returns the number of rows written."""
    table = records_to_table(records)
    pq.write_table(table, path)
    return table.num_rows


def read_parquet(path: str) -> list[dict]:
    """Read a Parquet file written by `write_parquet` back into records.

    Reconstructs the original nested record shape, so the result equals the
    JSONL the table was built from (dict key order aside).
    """
    table = pq.read_table(path)
    data = table.to_pydict()
    names = table.column_names
    scalar_cols = [name for name in names if name.startswith(_SCALAR_PREFIX)]
    json_cols = [name for name in names if name.startswith(_JSON_PREFIX)]

    records: list[dict] = []
    for row in range(table.num_rows):
        features: dict = {}
        for name in scalar_cols:
            features[name[len(_SCALAR_PREFIX):]] = data[name][row]
        for name in json_cols:
            raw = data[name][row]
            features[name[len(_JSON_PREFIX):]] = None if raw is None else json.loads(raw)
        record = {
            "ts": data["ts"][row],
            "window_end": data["window_end"][row],
            "src_ip": data["src_ip"][row],
            "src_macs": list(data["src_macs"][row]) if data["src_macs"][row] is not None else [],
            "features": features,
            "label": data["label"][row],
        }
        records.append(record)
    return records
