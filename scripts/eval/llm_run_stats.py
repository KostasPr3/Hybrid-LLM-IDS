#!/usr/bin/env python3
"""Phase 3B run completeness, one JSON line per predictions file. No accuracy numbers.

    python scripts/eval/llm_run_stats.py experiments/llm/eval/eval-01.ollama.gemma3-4b.predictions.jsonl

Counts the latest row of each record key (a retried transient row is
superseded): rows, decided, skipped_filtered, parse failures, transient errors,
Gemini `http_400` failures, and p50/p95 latency over the decided rows.
`run_llm_eval.sh` calls it after every attempt to decide whether to resume.
"""

import json
import os
import statistics
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"))

from ptyxiaki.detect.llm.offline import is_transient, latest_rows, read_predictions  # noqa: E402


def stats(path: str) -> dict:
    _, _, rows = read_predictions(path)
    latest = latest_rows(rows)
    transient = [row for row in latest if is_transient(row)]
    done = [row for row in latest if not is_transient(row)]
    skipped = [row for row in done if row.get("skipped_filtered")]
    decided = [row for row in done if not row.get("skipped_filtered")]
    latencies = sorted(row["latency_ms"] for row in decided if row.get("latency_ms") is not None)

    def pct(q: int) -> int | None:
        if len(latencies) < 2:
            return round(latencies[0]) if latencies else None
        return round(statistics.quantiles(latencies, n=100, method="inclusive")[q - 1])

    return {
        "rows_total": len(latest),
        "decided": len(decided),
        "skipped_filtered": len(skipped),
        "parse_failures": sum(1 for row in decided if row.get("parse_ok") is False),
        "transient_error": len(transient),
        "http_400": sum(1 for row in decided if row.get("error") == "http_400"),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
    }


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(json.dumps(stats(arg)))
