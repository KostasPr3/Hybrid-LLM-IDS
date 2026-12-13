"""CLI of the hybrid detector: `python -m ptyxiaki.detect.hybrid`.

    python -m ptyxiaki.detect.hybrid synthesize --input data/evaluation/eval-01.labelled.jsonl \
        --llm experiments/llm/eval/eval-01.ollama.gemma3-4b.predictions.jsonl
    python -m ptyxiaki.detect.hybrid run data/evaluation/eval-03.parquet --backend ollama --model gemma3:4b
    python -m ptyxiaki.detect.hybrid run data/evaluation/eval-03.parquet --backend gemini \
        --model gemini-3.8-flash --max-output-tokens 2048
    python -m ptyxiaki.detect.hybrid check experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl \
        --input data/evaluation/eval-03.labelled.jsonl

`synthesize` (spec H7) builds the hybrid on a development capture from the
rules and an existing LLM-only predictions file, and writes a hybrid
predictions file (default `experiments/hybrid/dev/<capture>.hybrid.<backend>.<model>.predictions.jsonl`).
The LLM file must pass the 3B completeness check (E2), committed, unless
`--allow-uncommitted`. An evaluation input needs the frozen zone file (H2).

`--replace FILE --replace-input SUBSET` is the Gemini sensitivity analysis:
FILE is the re-run of only the main run's parse failures (on the subset input
SUBSET). It must pass E2 on SUBSET and cover exactly those parse failures; its
rows then replace the main run's for those keys, and the output name gets the
variant `.maxtok2048` (or `--variant`).

`run` (spec H7, eval-03) is the real hybrid run: the rules and the router on
every record, the LLM called for CONFIRM / ESCALATE only, one row per record
in `experiments/hybrid/eval/<capture>.hybrid.<backend>.<model>.predictions.jsonl`
(or `-o`). It takes the LLM-only options (`python -m ptyxiaki.detect.llm
offline`), resumes like it (rerun the same command; transient rows are
retried), and refuses an evaluation input unless both the prompt and the zone
file are the frozen ones. `--limit` caps the LLM calls of one invocation.
Gemini on eval-03 runs with `--max-output-tokens 2048` (H12).

`check` is E2 for a run file (`offline.check_hybrid_run`); it prints the
counts and the problems.

`estimate RUN --input INPUT [--balance USD]` (H13 point 3, amended
2026-10-28) is the cost of the Gemini LLM-only run that is left after the
hybrid run: only the records that still need a call (not the reused CONFIRM /
ESCALATE answers, not the whitelist, not those an `--llm-only` file already
decided), at the mean usageMetadata cost of the hybrid run's calls, plus the
determinism sample (`scripts/hybrid/determinism_sample.py`). Over `--balance`,
it exits 4: stop and ask. The determinism check against the LLM-only run of the
same model is `scripts/hybrid/determinism.py`.

Exit codes: 0 written / passes, 2 refused (an input or E2 check failed),
3 stopped by the provider (rerun to resume), 4 the estimate is over the
balance, 130 interrupted.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from pathlib import Path

from ptyxiaki.detect.hybrid.offline import (
    check_hybrid_run,
    open_run,
    run_header,
    run_hybrid,
)
from ptyxiaki.detect.hybrid.router import Router
from ptyxiaki.detect.hybrid.synthesis import (
    SynthesisError,
    merge_replacements,
    synthesis_header,
    synthesize,
    write_predictions,
)
from ptyxiaki.detect.hybrid.zones import (
    ZonesError,
    ZonesNotFrozen,
    check_frozen_for_evaluation,
    load_zones,
)
from ptyxiaki.detect.llm.__main__ import _add_common, build_backend
from ptyxiaki.detect.llm.backends import BackendConfigError, BackendStop
from ptyxiaki.detect.llm.backends.gemini import MissingApiKey
from ptyxiaki.detect.llm.detector import LlmDetector
from ptyxiaki.detect.llm.fewshot import REPO_ROOT
from ptyxiaki.detect.llm.offline import (
    InputError,
    ResumeMismatch,
    capture_name,
    code_commit,
    file_sha256,
    load_input,
    record_key,
    safe_name,
)
from ptyxiaki.detect.llm.prompt import PromptBuilder
from ptyxiaki.detect.llm.prompt import (
    check_frozen_for_evaluation as check_prompt_frozen,
)
from ptyxiaki.detect.rules.base import record_window_seconds
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.eval.completeness import check_run
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.rule_baseline import evaluation_filter

DEFAULT_DEV_DIR = REPO_ROOT / "experiments" / "hybrid" / "dev"
DEFAULT_RUN_DIR = REPO_ROOT / "experiments" / "hybrid" / "eval"

logger = logging.getLogger("ptyxiaki.detect.hybrid")


def default_output(capture: str, header: dict, variant: str | None, directory: Path = DEFAULT_DEV_DIR) -> Path:
    suffix = f".{safe_name(variant)}" if variant else ""
    return directory / (f"{capture}.hybrid.{header.get('backend')}.{safe_name(str(header.get('model')))}"
                        f"{suffix}.predictions.jsonl")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.detect.hybrid", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    syn = sub.add_parser("synthesize", help="the hybrid on a development capture from existing LLM predictions (H7)")
    syn.add_argument("--input", required=True, help="the labelled capture JSONL (or its Parquet export)")
    syn.add_argument("--llm", required=True, help="the LLM-only predictions file of that capture")
    syn.add_argument("--replace", help="a re-run of the main run's parse failures (sensitivity analysis)")
    syn.add_argument("--replace-input", help="the subset input the --replace run was made on")
    syn.add_argument("--variant", help="output name variant (default: maxtok2048 with --replace)")
    syn.add_argument("--zones", help="zone file (default config/hybrid-zones.json)")
    syn.add_argument("-o", "--output", help="output predictions file")
    syn.add_argument("--allow-uncommitted", action="store_true",
                     help="accept LLM files that are not committed (a draft; not for the thesis)")
    run = sub.add_parser("run", help="the hybrid run on an evaluation capture, resumable (H7, eval-03)")
    run.add_argument("input", help="eval-0N.parquet (canonical) or a JSONL of records")
    run.add_argument("--limit", type=int, help="make at most this many LLM calls in this invocation")
    run.add_argument("--zones", help="zone file (default config/hybrid-zones.json)")
    _add_common(run)
    check = sub.add_parser("check", help="E2 for a hybrid run file")
    check.add_argument("run", help="the hybrid run predictions file")
    check.add_argument("--input", required=True, help="the labelled capture JSONL")
    check.add_argument("--allow-uncommitted", action="store_true", help="do not require the file to be committed")
    est = sub.add_parser("estimate", help="cost of the Gemini LLM-only run left after the hybrid run (H13)")
    est.add_argument("run", help="the hybrid run predictions file")
    est.add_argument("--input", required=True, help="the capture (eval-0N.parquet or JSONL)")
    est.add_argument("--llm-only", help="an LLM-only file already started: its decided keys cost nothing more")
    est.add_argument("--balance", type=float, help="remaining credit in USD; over it, exit 4")
    est.add_argument("--sample-n", type=int, default=50, help="calls of the determinism sample (default: 50)")
    args = parser.parse_args(argv)
    if args.command == "synthesize" and bool(args.replace) != bool(args.replace_input):
        parser.error("--replace and --replace-input go together")
    return args


def _replacements(args: argparse.Namespace, main_latest: list[dict]) -> list[dict]:
    subset_records = read_jsonl(args.replace_input)
    check = check_run(args.replace, args.replace_input, subset_records, require_committed=not args.allow_uncommitted)
    if not check.ok:
        raise SynthesisError(f"{args.replace} is not a complete run (E2): " + "; ".join(check.problems))
    failed = {record_key(row) for row in main_latest if not row.get("skipped_filtered")
              and not row.get("transient_error") and row.get("parse_ok") is False}
    rerun = {record_key(row) for row in check.latest}
    if rerun != failed:
        raise SynthesisError(f"the re-run covers {len(rerun)} rows, the main run has {len(failed)} parse failures; "
                             f"{len(rerun ^ failed)} keys differ")
    return check.latest


def synthesize_command(args: argparse.Namespace) -> int:
    zones = load_zones(args.zones)
    check_frozen_for_evaluation(args.input, zones)
    records = load_input(args.input)
    check = check_run(args.llm, args.input, records, require_committed=not args.allow_uncommitted)
    if not check.ok:
        raise SynthesisError(f"{args.llm} is not a complete run (E2): " + "; ".join(check.problems))
    llm_rows = check.latest
    replace_sha = None
    if args.replace:
        llm_rows = merge_replacements(llm_rows, _replacements(args, check.latest))
        replace_sha = file_sha256(args.replace)
    rules = load_rules()
    seconds = next((s for s in map(record_window_seconds, records) if s > 0), 2.0)
    rows = synthesize(records, llm_rows, Router(zones, rules), RuleEngine(rules, window_seconds=seconds))
    variant = args.variant or ("maxtok2048" if args.replace else None)
    out = Path(args.output) if args.output else default_output(capture_name(args.input), check.header, variant)
    header = synthesis_header(args.input, file_sha256(args.input), zones, args.llm, file_sha256(args.llm),
                              check.header, code_commit(), args.replace, replace_sha, args.replace_input)
    write_predictions(out, header, rows)
    routed = {}
    for row in rows:
        routed[row["route"]] = routed.get(row["route"], 0) + 1
    print(f"{out}: {len(rows)} rows, routes {dict(sorted(routed.items()))}", file=sys.stderr)
    return 0


def _engine(rules, records) -> RuleEngine:
    seconds = next((s for s in map(record_window_seconds, records) if s > 0), 2.0)
    return RuleEngine(rules, window_seconds=seconds)


def run_command(args: argparse.Namespace) -> int:
    logging.basicConfig(stream=sys.stderr, level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s", force=True)
    try:
        backend = build_backend(args)
    except MissingApiKey as exc:
        raise ValueError(str(exc)) from exc
    builder = PromptBuilder(args.prompt_version)
    zones = load_zones(args.zones)
    # Both freezes, before anything is loaded or spent.
    check_prompt_frozen(args.input, builder.prompt_hash)
    check_frozen_for_evaluation(args.input, zones)
    records = load_input(args.input)
    rules = load_rules()
    router = Router(zones, rules)
    # The same detector as the LLM-only run; the router never sends it a whitelisted source (H3).
    detector = LlmDetector(backend, builder, evaluation_filter().whitelist)
    try:
        load_ms = backend.warmup()
    except BackendStop as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 3
    thinking = args.thinking if backend.name == "gemini" else None
    variant = ".thinking-default" if thinking == "default" else ""
    out_path = Path(args.out) if args.out else DEFAULT_RUN_DIR / (
        f"{capture_name(args.input)}.hybrid.{backend.name}.{safe_name(backend.model)}{variant}.predictions.jsonl")
    header = run_header(args.input, file_sha256(args.input), zones, builder, backend, thinking, code_commit())
    out = open_run(out_path, header)
    logger.info("%s: %d records, %d already done; zones %s, prompt %s %s; -> %s", capture_name(args.input),
                len(records), len(out.done), zones.sha256[:12], builder.version, builder.prompt_hash[:12], out_path)
    stats: Counter = Counter()
    code = 0
    try:
        out.start_run(code_commit=header["code_commit"], load_ms=load_ms)
        run_hybrid(records, router, _engine(rules, records), detector, out, limit=args.limit, stats=stats)
    except BackendStop as exc:
        print(f"stopped: {exc}. Rows so far are saved; rerun the same command to resume.", file=sys.stderr)
        code = 3
    except KeyboardInterrupt:
        code = 130
    finally:
        out.close()
        print("--- hybrid run summary ---", file=sys.stderr)
        for name, value in sorted(stats.items()):
            print(f"{name}: {value}", file=sys.stderr)
    if stats["transient_errors"]:
        print(f"WARNING: {stats['transient_errors']} transient errors: rerun the same command to retry them",
              file=sys.stderr)
    print(f"wrote -> {out_path}", file=sys.stderr)
    return code


def check_command(args: argparse.Namespace) -> int:
    records = load_input(args.input)
    rules = load_rules()
    check = check_hybrid_run(args.run, args.input, records, Router(load_zones(), rules), _engine(rules, records),
                             require_committed=not args.allow_uncommitted)
    for name, value in check.counts.items():
        print(f"{name}: {value}")
    if check.ok:
        print("E2: pass")
        return 0
    print("E2: FAIL\n  " + "\n  ".join(check.problems))
    return 2


def estimate_command(args: argparse.Namespace) -> int:
    from ptyxiaki.detect.hybrid.reuse import estimate, estimate_lines, read_hybrid_run
    from ptyxiaki.detect.llm.offline import is_transient, latest_rows, read_predictions

    records = load_input(args.input)
    header, rows = read_hybrid_run(args.run)
    if header.get("input_sha256") != file_sha256(args.input):
        raise ValueError(f"{args.run} was made on another input than {args.input}")
    done = []
    if args.llm_only and Path(args.llm_only).exists():
        done = [record_key(row) for row in latest_rows(read_predictions(args.llm_only)[2]) if not is_transient(row)]
    result = estimate(records, header, rows, evaluation_filter().whitelist, args.sample_n, done)
    for line in estimate_lines(result, args.balance):
        print(line)
    over = args.balance is not None and result.total_usd is not None and result.total_usd > args.balance
    return 4 if over else 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    commands = {"synthesize": synthesize_command, "run": run_command, "check": check_command,
                "estimate": estimate_command}
    try:
        return commands[args.command](args)
    except (SynthesisError, ZonesError, ZonesNotFrozen, InputError, ResumeMismatch, BackendConfigError,
            ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
