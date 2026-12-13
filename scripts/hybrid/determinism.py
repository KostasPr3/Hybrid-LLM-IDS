#!/usr/bin/env python3
"""Phase 4A H7: determinism check of a hybrid run against the LLM-only run of the same model.

    python scripts/hybrid/determinism.py --input data/evaluation/eval-03.labelled.jsonl \
        --run experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl \
        --llm experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl [-o FILE.md]

The LLM's input for a record is the same in both runs (H4), so the hybrid
built by synthesis from the LLM-only answers (`detect.hybrid synthesize`)
should give the same label as the real hybrid run on every window, as far as
the model answers the same prompt twice the same way. The script reports the
label agreement per route, multiclass and binary (attack vs BENIGN), and lists
the windows that differ. It is reported as a number; nothing is corrected.
The CLEAR rows agree by construction (the same rules) and are counted as a
check.

Both files must pass E2 (`detect.hybrid check`, `eval check-run`), committed
unless `--allow-uncommitted`. Exit codes: 0 written, 2 refused.
"""

import argparse
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))

from ptyxiaki.detect.hybrid.offline import agreement, agreement_lines, check_hybrid_run  # noqa: E402
from ptyxiaki.detect.hybrid.router import Router  # noqa: E402
from ptyxiaki.detect.hybrid.zones import load_zones  # noqa: E402
from ptyxiaki.detect.llm.offline import file_sha256, load_input  # noqa: E402
from ptyxiaki.detect.rules.base import record_window_seconds  # noqa: E402
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules  # noqa: E402
from ptyxiaki.eval.completeness import check_run  # noqa: E402

#: How many differing windows the report lists.
SHOWN = 50


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--input", required=True, help="the labelled capture JSONL")
    parser.add_argument("--run", required=True, help="the hybrid run predictions file")
    parser.add_argument("--llm", required=True, help="the LLM-only predictions file of the same model")
    parser.add_argument("-o", "--out", help="write the Markdown here (default: stdout)")
    parser.add_argument("--allow-uncommitted", action="store_true", help="accept files that are not committed")
    args = parser.parse_args(argv)

    records = load_input(args.input)
    rules = load_rules()
    seconds = next((s for s in map(record_window_seconds, records) if s > 0), 2.0)
    router = Router(load_zones(), rules)
    committed = not args.allow_uncommitted
    run = check_hybrid_run(args.run, args.input, records, router, RuleEngine(rules, window_seconds=seconds), committed)
    llm = check_run(args.llm, args.input, records, require_committed=committed)
    problems = [f"{args.run}: {p}" for p in run.problems] + [f"{args.llm}: {p}" for p in llm.problems]
    for name in ("backend", "model", "prompt_hash", "options"):
        if run.header.get(name) != llm.header.get(name):
            problems.append(f"the two runs differ in {name}: {run.header.get(name)!r} / {llm.header.get(name)!r}")
    if problems:
        print("error: refused:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2

    result = agreement(records, run.latest, llm.latest, router, RuleEngine(rules, window_seconds=seconds))
    name = f"hybrid {run.header['model']}"
    lines = [
        f"# Determinism check (spec H7): {os.path.basename(args.run)}",
        "",
        f"- Hybrid run: `{args.run}` `{file_sha256(args.run)[:12]}`",
        f"- Synthesis from the LLM-only run: `{args.llm}` `{file_sha256(args.llm)[:12]}`",
        f"- Input: `{args.input}` `{file_sha256(args.input)[:12]}`, {len(records)} records",
        "",
        "| detector | route | windows | same label | same attack / BENIGN |",
        "|---|---|---|---|---|",
        *agreement_lines(name, result),
        "",
        f"Windows with another label ({len(result.differ)}; first {min(SHOWN, len(result.differ))}):",
        "",
        "| ts | window_end | src_ip | route | hybrid run | synthesis |",
        "|---|---|---|---|---|---|",
        *[f"| {key[0]} | {key[1]} | {key[2]} | {route} | {mine} | {theirs} |"
          for key, route, mine, theirs in result.differ[:SHOWN]],
    ]
    text = "\n".join(lines) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print(f"wrote -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
