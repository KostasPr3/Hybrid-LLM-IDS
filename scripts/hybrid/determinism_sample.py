#!/usr/bin/env python3
"""Phase 4A H13 amendment (2026-10-28): Gemini determinism check on a sample of the hybrid run.

    python scripts/hybrid/determinism_sample.py data/evaluation/eval-03.parquet \
        --run experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl \
        --backend gemini --model gemini-3.8-flash --max-output-tokens 2048 [--report FILE.md]

The Gemini LLM-only run on eval-03 reuses the hybrid run's CONFIRM / ESCALATE
answers (`detect.llm offline --reuse-hybrid`), so the full H7 check (hybrid
run against the synthesis from LLM-only) has nothing to compare for Gemini.
Instead, 50 decided CONFIRM / ESCALATE windows of the hybrid run, drawn with
seed 20261030, are sent again, independently, into a separate predictions file
(`...determinism-sample.predictions.jsonl`), and the label agreement with the
hybrid run's answers is reported. Nothing is corrected. The 4b runs a full
LLM-only run and gets the full check (`determinism.py`).

The backend options are those of `python -m ptyxiaki.detect.llm offline`; they
must give the same input SHA-256, prompt hash, backend, model, thinking and
answer-shaping options as the hybrid run, else exit 2. The sample file
resumes like any predictions file: rerun the same command to retry transient
rows; the report is written only when every sampled window is decided.
Exit codes: 0 done, 2 refused, 3 stopped by the provider (rerun), 130 interrupted.
"""

import argparse
import os
import sys
from pathlib import Path

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))

from ptyxiaki.detect.hybrid.reuse import (  # noqa: E402
    SAMPLE_N,
    SAMPLE_SEED,
    hybrid_llm_rows,
    read_hybrid_run,
    reuse_problems,
    sample_agreement,
    sample_keys,
)
from ptyxiaki.detect.hybrid.zones import (
    check_frozen_for_evaluation as check_zones_frozen,  # noqa: E402
)
from ptyxiaki.detect.hybrid.zones import load_zones  # noqa: E402
from ptyxiaki.detect.llm.__main__ import _add_common, build_backend  # noqa: E402
from ptyxiaki.detect.llm.backends import BackendConfigError, BackendStop  # noqa: E402
from ptyxiaki.detect.llm.backends.gemini import MissingApiKey  # noqa: E402
from ptyxiaki.detect.llm.detector import LlmDetector  # noqa: E402
from ptyxiaki.detect.llm.offline import (  # noqa: E402
    PredictionsFile,
    ResumeMismatch,
    code_commit,
    file_sha256,
    load_input,
    read_predictions,
    record_key,
    run_offline,
)
from ptyxiaki.detect.llm.prompt import PromptBuilder, check_frozen_for_evaluation  # noqa: E402
from ptyxiaki.eval.rule_baseline import evaluation_filter  # noqa: E402

#: Header fields a resume of the sample file must find unchanged.
SAMPLE_RESUME_FIELDS = ("input_sha256", "prompt_hash", "backend", "model", "thinking", "sample_of_sha256",
                        "sample_seed", "sample_n")


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input", help="the capture the hybrid run was made on (eval-0N.parquet or JSONL)")
    parser.add_argument("--run", required=True, help="the hybrid run predictions file")
    parser.add_argument("--n", type=int, default=SAMPLE_N, help=f"sample size (default: {SAMPLE_N})")
    parser.add_argument("--seed", type=int, default=SAMPLE_SEED, help=f"sample seed (default: {SAMPLE_SEED})")
    parser.add_argument("--report", help="write the Markdown report here (default: stdout)")
    _add_common(parser)
    return parser.parse_args(argv)


def report_lines(args, out_path: Path, n_keys: int, result) -> list[str]:
    def share(hits: int) -> str:
        return f"{hits}/{result.windows} ({100 * hits / result.windows:.1f}%)" if result.windows else "–"

    return [
        f"# Gemini determinism sample (spec H13 amendment, 2026-10-28): {Path(args.run).name}",
        "",
        f"- Hybrid run: `{Path(args.run).as_posix()}` `{file_sha256(args.run)[:12]}`",
        f"- Sample: `{out_path.as_posix()}` `{file_sha256(out_path)[:12]}`, {n_keys} CONFIRM / ESCALATE windows, "
        f"seed {args.seed}",
        "",
        "| windows | same label | same attack / BENIGN |",
        "|---|---|---|",
        f"| {result.windows} | {share(result.same_label)} | {share(result.same_binary)} |",
        "",
        f"Windows with another label ({len(result.differ)}):",
        "",
        "| ts | window_end | src_ip | hybrid run | sample |",
        "|---|---|---|---|---|",
        *[f"| {key[0]} | {key[1]} | {key[2]} | {mine} | {theirs} |" for key, mine, theirs in result.differ],
    ]


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        records = load_input(args.input)
        hybrid_header, hybrid_rows = read_hybrid_run(args.run)
        backend = build_backend(args)
        builder = PromptBuilder(args.prompt_version)
        check_frozen_for_evaluation(args.input, builder.prompt_hash)
        check_zones_frozen(args.input, load_zones())
    except (MissingApiKey, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        load_ms = backend.warmup()
    except (RuntimeError, BackendConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BackendStop as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 3
    thinking = args.thinking if backend.name == "gemini" else None
    header = {
        "input": str(args.input),
        "input_sha256": file_sha256(args.input),
        "code_commit": code_commit(),
        "prompt_version": builder.version,
        "prompt_hash": builder.prompt_hash,
        "backend": backend.name,
        "model": backend.model,
        "thinking": thinking,
        "options": backend.options(),
        "sample_of": Path(args.run).as_posix(),
        "sample_of_sha256": file_sha256(args.run),
        "sample_seed": args.seed,
        "sample_n": args.n,
    }
    problems = reuse_problems(hybrid_header, hybrid_llm_rows(hybrid_rows), header)
    if problems:
        print(f"error: the sample would not be the hybrid run's configuration: {'; '.join(problems)}", file=sys.stderr)
        return 2
    keys = set(sample_keys(records, hybrid_rows, args.n, args.seed))
    subset = [record for record in records if record_key(record) in keys]
    out_path = Path(args.out) if args.out else Path(args.run).with_name(
        Path(args.run).name.replace(".predictions.jsonl", ".determinism-sample.predictions.jsonl"))
    try:
        out = PredictionsFile(out_path, header, resume_fields=SAMPLE_RESUME_FIELDS)
    except (ResumeMismatch, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    detector = LlmDetector(backend, builder, evaluation_filter().whitelist)
    try:
        out.start_run(code_commit=header["code_commit"], load_ms=load_ms)
        stats = run_offline(subset, detector, out)
    except BackendStop as exc:
        print(f"stopped: {exc}. Rerun the same command to resume.", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130
    finally:
        out.close()
    print(f"sample: {len(subset)} windows, {dict(stats)} -> {out_path}", file=sys.stderr)
    result = sample_agreement(hybrid_rows, read_predictions(out_path)[2])
    if result.windows < len(subset):
        print(f"WARNING: {len(subset) - result.windows} sampled windows are not decided yet (transient); "
              "rerun the same command; no report written", file=sys.stderr)
        return 0
    text = "\n".join(report_lines(args, out_path, len(subset), result)) + "\n"
    if args.report:
        with open(args.report, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print(f"wrote -> {args.report}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
