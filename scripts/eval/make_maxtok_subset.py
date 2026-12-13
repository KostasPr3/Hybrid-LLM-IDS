#!/usr/bin/env python3
"""Phase 3B post-hoc sensitivity input (spec E8 deviation of 2026-10-21): the MAX_TOKENS records.

    python scripts/eval/make_maxtok_subset.py

For eval-01 and eval-02, takes the Gemini rows of the committed evaluation run
that failed with `finishReason MAX_TOKENS` and writes their records, unchanged
and in capture order, from the canonical input `data/evaluation/eval-0N.parquet`
to `data/evaluation/maxtok2048-eval-0N.jsonl`. The file name keeps the input an
evaluation input (frozen prompt only) without posing as a whole capture.
Deterministic: rerunning it rewrites the same files.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from ptyxiaki.detect.llm.offline import latest_rows, read_predictions, record_key  # noqa: E402
from ptyxiaki.eval.parquet import read_parquet  # noqa: E402

RUN = "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.predictions.jsonl"
SOURCE = "data/evaluation/{capture}.parquet"
OUT = "data/evaluation/maxtok2048-{capture}.jsonl"


def subset(capture: str) -> int:
    _, _, rows = read_predictions(os.path.join(ROOT, RUN.format(capture=capture)))
    keys = {record_key(row) for row in latest_rows(rows)
            if not row.get("skipped_filtered") and row.get("parse_ok") is False
            and (row.get("usage") or {}).get("finishReason") == "MAX_TOKENS"}
    records = [r for r in read_parquet(os.path.join(ROOT, SOURCE.format(capture=capture))) if record_key(r) in keys]
    if len(records) != len(keys):
        raise SystemExit(f"{capture}: {len(keys)} MAX_TOKENS rows but {len(records)} matching records")
    with open(os.path.join(ROOT, OUT.format(capture=capture)), "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")
    return len(records)


if __name__ == "__main__":
    for name in ("eval-01", "eval-02"):
        print(f"{name}: {subset(name)} records -> {OUT.format(capture=name)}")
