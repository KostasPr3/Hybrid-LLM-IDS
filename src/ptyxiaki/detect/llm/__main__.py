"""CLI for the LLM detector: `python -m ptyxiaki.detect.llm offline|smoke`.

    python -m ptyxiaki.detect.llm offline data/evaluation/eval-01.parquet --backend ollama --model gemma3:4b
    python -m ptyxiaki.detect.llm offline eval-01.parquet --backend gemini --model gemini-3.8-flash --rpm 30
    python -m ptyxiaki.detect.llm smoke --backend ollama --model gemma3:1b --n 50
    python -m ptyxiaki.detect.llm smoke --backend ollama --model gemma3:4b --sample experiments/llm/samples/smoke-A.txt

`offline` writes one prediction per record to
`experiments/llm/<capture>.<backend>.<model>.predictions.jsonl` (or `-o`) and
resumes an interrupted run; records that failed transiently (5xx, timeout,
network) are retried by simply running the same command again. `smoke` sends
`--n` calibration records (current-extractor sets only, never evaluation ones,
never a few-shot example) and prints load time, latency p50/p95 and the
`parse_ok` rate (acceptance A3/A5). `--sample FILE` sends exactly the
records a sample file lists (one `source:line` per line, relative to
`data/calibration/`), so prompt iterations are compared on the same records;
`--exclude-sample FILE` keeps a seeded draw disjoint from such a sample.
`python scripts/eval/smoke_report.py FILE` summarises a smoke predictions file.
Score a predictions file with
`python -m ptyxiaki.eval report LABELLED.jsonl --predictions FILE`.

The Gemini key is read from the environment variable GEMINI_API_KEY only.
`--thinking default` (Gemini, the optional ablation) writes to a separate
`...thinking-default.predictions.jsonl`.

`offline --reuse-hybrid RUN` (Phase 4A, H13 amendment of 2026-10-28: the
Gemini run on eval-03) first copies the hybrid run's CONFIRM / ESCALATE answers
into the file, marked `reused_from: "hybrid"`, and then calls the model only
for the other records. The hybrid run must have the same input SHA-256, prompt
hash, backend, model, thinking and answer-shaping options, else exit 2.
Exit codes: 0 done, 2 configuration error (including a Gemini model that
accepts no thinking setting), 3 stopped by the provider (402 or 429 after
retries; rerun the same command to resume), 130 interrupted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import random
import sys
from collections import Counter
from pathlib import Path

from ptyxiaki.detect.llm import fewshot
from ptyxiaki.detect.llm.backends import BackendConfigError, BackendStop
from ptyxiaki.detect.llm.backends.gemini import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_RPM,
    DEFAULT_THINKING,
    THINKING_MODES,
    GeminiBackend,
    MissingApiKey,
)
from ptyxiaki.detect.llm.backends.ollama import (
    DEFAULT_KEEP_ALIVE,
    DEFAULT_NUM_CTX,
    DEFAULT_NUM_PREDICT,
    DEFAULT_URL,
    OllamaBackend,
)
from ptyxiaki.detect.llm.detector import LlmDetector
from ptyxiaki.detect.llm.fewshot import (
    DEFAULT_SEED,
    calibration_files,
    load_calibration_records,
)
from ptyxiaki.detect.llm.offline import (
    InputError,
    PredictionsFile,
    ResumeMismatch,
    capture_name,
    code_commit,
    default_output,
    file_sha256,
    is_transient,
    load_input,
    run_offline,
)
from ptyxiaki.detect.llm.prompt import DEFAULT_PROMPT_VERSION, PromptBuilder, check_frozen_for_evaluation
from ptyxiaki.detect.llm.worker import percentile
from ptyxiaki.eval.rule_baseline import evaluation_filter

logger = logging.getLogger("ptyxiaki.detect.llm")


def add_ollama_arguments(parser: argparse.ArgumentParser, prefix: str = "") -> None:
    """The Ollama options, shared with the live runner (`--detector llm`)."""
    parser.add_argument(f"--{prefix}ollama-url", default=DEFAULT_URL, help=f"Ollama base URL (default: {DEFAULT_URL})")
    parser.add_argument(f"--{prefix}num-ctx", type=int, default=DEFAULT_NUM_CTX,
                        help=f"Ollama context window, sent explicitly (default: {DEFAULT_NUM_CTX})")
    parser.add_argument(f"--{prefix}keep-alive", default=DEFAULT_KEEP_ALIVE,
                        help=f"how long Ollama keeps the model loaded (default: {DEFAULT_KEEP_ALIVE})")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--backend", choices=("ollama", "gemini"), required=True)
    parser.add_argument("--model", required=True, help="model name/ID, recorded with every decision")
    add_ollama_arguments(parser)
    parser.add_argument("--rpm", type=float, default=DEFAULT_RPM,
                        help=f"Gemini: client-side requests per minute (default: {DEFAULT_RPM})")
    parser.add_argument("--max-output-tokens", type=int, default=DEFAULT_MAX_OUTPUT_TOKENS,
                        help=f"Gemini: output budget, thoughts included (default: {DEFAULT_MAX_OUTPUT_TOKENS})")
    parser.add_argument("--thinking", choices=THINKING_MODES, default=DEFAULT_THINKING,
                        help="Gemini: 'lowest' asks for the lowest thinking setting and stops if none is accepted; "
                             "'default' leaves the model's own thinking on (optional ablation only)")
    parser.add_argument("--prompt-version", default=DEFAULT_PROMPT_VERSION)
    parser.add_argument("-o", "--out", help="predictions JSONL (default: under experiments/llm/)")
    parser.add_argument("--verbose", action="store_true")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.detect.llm", description="Phase 3A LLM detector.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_offline = sub.add_parser("offline", help="decide every record of a capture, resumably")
    p_offline.add_argument("input", help="eval-0N.parquet (canonical) or a JSONL of records")
    p_offline.add_argument("--limit", type=int, help="write at most this many new rows")
    p_offline.add_argument("--reuse-hybrid", metavar="RUN",
                           help="start from this hybrid run's CONFIRM / ESCALATE answers (Phase 4A, H13)")
    _add_common(p_offline)
    p_smoke = sub.add_parser("smoke", help="latency / parse_ok smoke test on calibration records")
    p_smoke.add_argument("--n", type=int, default=50)
    p_smoke.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p_smoke.add_argument("--sample", help="send exactly these records (one 'source:line' per line); "
                                          "--n and --seed are then ignored")
    p_smoke.add_argument("--exclude-sample", action="append", default=[],
                         help="leave the records of this sample file out of the seeded draw (repeatable)")
    _add_common(p_smoke)
    return parser.parse_args(argv)


def build_backend(args: argparse.Namespace):
    if args.backend == "ollama":
        return OllamaBackend(args.model, url=args.ollama_url, keep_alive=args.keep_alive, num_ctx=args.num_ctx,
                             num_predict=DEFAULT_NUM_PREDICT)
    return GeminiBackend(args.model, rpm=args.rpm, max_output_tokens=args.max_output_tokens, thinking=args.thinking)


def smoke_records(n: int, seed: int, skip_sources, exclude: set[tuple[str, int]],
                  calibration_root: Path | None = None) -> tuple[list[dict], list[dict]]:
    """`n` calibration records (seeded), excluding few-shot examples and skipped sources.

    Only the current-extractor sets (`fewshot.CALIBRATION_SETS`) are drawn from.
    Returns (records, extras); each extra names the record's source file and line.
    """
    calibration_root = Path(calibration_root) if calibration_root is not None else fewshot.CALIBRATION_ROOT
    pool: list[tuple[str, int, dict]] = []
    for path in calibration_files(calibration_root):
        source = path.relative_to(calibration_root).as_posix()
        for line, record in load_calibration_records(path, calibration_root):
            if (source, line) in exclude or record.get("src_ip") in skip_sources:
                continue
            pool.append((source, line, record))
    chosen = random.Random(seed).sample(pool, min(n, len(pool)))
    return [record for _, _, record in chosen], [{"smoke_source": f"{source}:{line}"} for source, line, _ in chosen]


def read_sample(path: str | Path) -> list[tuple[str, int]]:
    """The (source, line) entries of a sample file; blank lines and '#' comments are skipped."""
    entries: list[tuple[str, int]] = []
    for text in Path(path).read_text(encoding="utf-8").splitlines():
        text = text.strip()
        if not text or text.startswith("#"):
            continue
        source, sep, line = text.rpartition(":")
        if not sep or not line.isdigit():
            raise ValueError(f"{path}: bad sample entry {text!r}, expected 'source:line'")
        entries.append((source, int(line)))
    if len(set(entries)) != len(entries):
        raise ValueError(f"{path}: duplicate sample entries")
    return entries


def sample_records(entries: list[tuple[str, int]], skip_sources, exclude: set[tuple[str, int]],
                   calibration_root: Path | None = None) -> tuple[list[dict], list[dict]]:
    """The records a sample file lists, in its order; same rules as `smoke_records`.

    A listed record that is a few-shot example of this prompt, or comes from a
    skipped source, is refused rather than dropped: the sample would no longer
    be the one other runs used.
    """
    calibration_root = Path(calibration_root) if calibration_root is not None else fewshot.CALIBRATION_ROOT
    if any(source.split("/", 1)[0] not in fewshot.CALIBRATION_SETS for source, _ in entries):
        raise ValueError(f"sample entries must come from {', '.join(fewshot.CALIBRATION_SETS)}")
    files: dict[str, dict[int, dict]] = {}
    records: list[dict] = []
    for source, line in entries:
        if source not in files:
            files[source] = dict(load_calibration_records(calibration_root / source, calibration_root))
        record = files[source].get(line)
        if record is None:
            raise ValueError(f"sample entry {source}:{line}: no such record")
        if (source, line) in exclude:
            raise ValueError(f"sample entry {source}:{line} is a few-shot example of this prompt")
        if record.get("src_ip") in skip_sources:
            raise ValueError(f"sample entry {source}:{line} is from a skipped source")
        records.append(record)
    return records, [{"smoke_source": f"{source}:{line}"} for source, line in entries]


def _print_summary(stats: Counter, rows: list[dict], load_ms: float | None) -> None:
    transient = [row for row in rows if is_transient(row)]
    called = [row for row in rows if not row.get("skipped_filtered") and not is_transient(row)]
    latencies = [row["latency_ms"] for row in called if row.get("latency_ms") is not None]
    ok = sum(1 for row in called if row.get("parse_ok"))
    print("--- LLM run summary ---", file=sys.stderr)
    print(f"load_ms: {'n/a' if load_ms is None else f'{load_ms:.0f}'}", file=sys.stderr)
    for name, value in sorted(stats.items()):
        print(f"{name}: {value}", file=sys.stderr)
    if called:
        print(f"parse_ok_rate: {ok / len(called):.3f} ({ok}/{len(called)})", file=sys.stderr)
    for q in (50, 95):
        value = percentile(latencies, q)
        print(f"latency_p{q}_ms: {'n/a' if value is None else f'{value:.0f}'}", file=sys.stderr)
    labels = Counter(row["label_pred"] for row in called)
    print("labels: " + ", ".join(f"{k} {v}" for k, v in sorted(labels.items())), file=sys.stderr)
    errors = Counter((row.get("error") or "").split(":")[0] for row in called if row.get("error"))
    if errors:
        print("errors: " + ", ".join(f"{k} {v}" for k, v in sorted(errors.items())), file=sys.stderr)
    if transient:
        print(f"WARNING: {len(transient)} transient errors (5xx / timeout / network): not decided, not scored; "
              "rerun the same command to retry them", file=sys.stderr)
    if rows and "smoke_source" in rows[0]:
        by_source: dict[str, Counter] = {}
        for row in called:
            by_source.setdefault(row["smoke_source"].split(":")[0], Counter())[row["label_pred"]] += 1
        for source, counts in sorted(by_source.items()):
            print(f"  {source}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s", force=True)
    try:
        backend = build_backend(args)
        builder = PromptBuilder(args.prompt_version)
        if args.command == "offline":
            check_frozen_for_evaluation(args.input, builder.prompt_hash)
    except (MissingApiKey, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Only the whitelist is skipped; the protected hosts go to the model and their
    # alerts through the same filter as the rules' (D10, amended 2026-10-18).
    detector = LlmDetector(backend, builder, evaluation_filter().whitelist)

    extras = None
    try:
        if args.command == "offline":
            records = load_input(args.input)
            capture = capture_name(args.input)
            input_name = Path(args.input).name
            input_sha = file_sha256(args.input)
        else:
            exclude = {(example.source, example.line) for example in builder.examples}
            if args.sample:
                records, extras = sample_records(read_sample(args.sample), detector.skip_sources, exclude)
                input_name = f"calibration smoke sample {Path(args.sample).name}"
            else:
                drop = {entry for path in args.exclude_sample for entry in read_sample(path)}
                records, extras = smoke_records(args.n, args.seed, detector.skip_sources, exclude | drop)
                input_name = f"calibration smoke n={args.n} seed={args.seed}"
                if args.exclude_sample:
                    input_name += " excluding " + ", ".join(Path(path).name for path in args.exclude_sample)
            capture = "smoke"
            input_sha = hashlib.sha256(json.dumps(extras).encode("utf-8")).hexdigest()
    except (InputError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Warm up before the header is written: Ollama loads the model, and Gemini
    # settles its thinking setting, which the header records in `options`.
    try:
        load_ms = backend.warmup()
    except (RuntimeError, BackendConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BackendStop as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 3
    if backend.name == "gemini":
        logger.info("Gemini thinking setting accepted: %s", backend.options()["thinking_config"])

    try:
        thinking = args.thinking if backend.name == "gemini" else None
        variant = "thinking-default" if thinking == "default" else None
        out_path = Path(args.out) if args.out else default_output(capture, backend.name, backend.model,
                                                                  variant=variant)
        header = {
            "input": input_name,
            "input_sha256": input_sha,
            "code_commit": code_commit(),
            "prompt_version": builder.version,
            "prompt_hash": builder.prompt_hash,
            "backend": backend.name,
            "model": backend.model,
            "thinking": thinking,
            "options": backend.options(),
        }
        reusable = None
        if getattr(args, "reuse_hybrid", None):
            from ptyxiaki.detect.hybrid.reuse import (
                hybrid_llm_rows,
                read_hybrid_run,
                reuse_problems,
            )

            hybrid_header, hybrid_rows = read_hybrid_run(args.reuse_hybrid)
            reusable = hybrid_llm_rows(hybrid_rows)
            problems = reuse_problems(hybrid_header, reusable, header)
            if problems:
                raise ValueError(f"cannot reuse {args.reuse_hybrid}: " + "; ".join(problems))
            # A new file keeps it in its header. A resume keeps the old header, so every run that
            # reuses also names the hybrid run in its own run line, with the rows it copied (#3).
            header["reused_from"] = {"path": Path(args.reuse_hybrid).as_posix(),
                                     "sha256": file_sha256(args.reuse_hybrid)}
        out = PredictionsFile(out_path, header)
    except (ResumeMismatch, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    run_fields = {"code_commit": header["code_commit"], "load_ms": load_ms}
    pending: list[dict] = []
    if reusable is not None:
        from ptyxiaki.detect.hybrid.reuse import reuse_pending

        pending = reuse_pending(out, reusable, records)
        run_fields["reused_from"] = {**header["reused_from"], "rows": len(pending)}

    logger.info("%s: %d records, %d already decided; prompt %s %s; -> %s", capture, len(records),
                len(out.done), builder.version, builder.prompt_hash[:12], out_path)
    rows: list[dict] = []
    stats: Counter = Counter()
    try:
        if reusable is None:
            out.start_run(**run_fields)
        else:
            from ptyxiaki.detect.hybrid.reuse import reuse_into

            # The run line (it says `rows: len(pending)`) and the copy after it are one step: if
            # anything stops it (Ctrl+C, a full disk), the file is cut back to before the run line,
            # so no run line claims rows the file lacks. A resume copies them again, at no cost.
            before_run = out.mark()
            try:
                out.start_run(**run_fields)
                reused = reuse_into(out, pending, records)
            except OSError as exc:
                out.rollback(before_run)
                _print_summary(stats, rows, load_ms)
                print(f"error: copying the hybrid run's answers failed: {exc}. Nothing of this run is kept; "
                      "rerun the same command to resume.", file=sys.stderr)
                return 2
            except BaseException:
                out.rollback(before_run)
                raise
            logger.info("reused %d answers of the hybrid run %s", reused, args.reuse_hybrid)
            if reused:
                stats["reused_from_hybrid"] = reused
        run_offline(records, detector, out, limit=getattr(args, "limit", None), extras=extras,
                    on_row=rows.append, stats=stats)
    except BackendConfigError as exc:
        _print_summary(stats, rows, load_ms)
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BackendStop as exc:
        _print_summary(stats, rows, load_ms)
        print(f"stopped: {exc}. Rows so far are saved; rerun the same command to resume.", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        _print_summary(stats, rows, load_ms)
        return 130
    finally:
        out.close()
    _print_summary(stats, rows, load_ms)
    print(f"wrote -> {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
