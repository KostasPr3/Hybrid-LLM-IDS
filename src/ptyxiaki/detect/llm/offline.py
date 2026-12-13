"""Offline runs: the evaluation-input loader (D9) and the predictions file (D12).

Input is `data/evaluation/eval-0N.parquet` (canonical) or a JSONL. For a known
evaluation capture the loader checks the row count and that the key set
`(ts, window_end, src_ip)` equals the labelled JSONL next to it, so the LLM is
scored on exactly the windows the rules were. The `label` column is read with
the record but only the scorer uses it; the prompt builder reads `features`
only (tested).

Every run writes `experiments/llm/<capture>.<backend>.<model>.predictions.jsonl`:
a header line (input file and its SHA-256, code commit, prompt version and
hash, backend, model, options), one `run` line per start (commit, model load
time), then one line per record. Runs resume: keys already decided in the file
are skipped, and a file whose header names another input, prompt, backend,
model, thinking mode or answer-shaping option is refused instead of being
mixed. A last line cut by a killed run is dropped with a warning on resume,
and its record is decided again.

A record whose call failed transiently (5xx, timeout, network error after the
backend's retries) gets a `transient_error` row with `label_pred` null. It is
not scored and not counted as decided: the next run retries it and appends a
new row, and the latest row of a key is the one that counts (`latest_rows`).
The report says how many keys are still transient (D12, amended 2026-10-18).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.detect.llm.detector import Decision, LlmDetector
from ptyxiaki.detect.llm.fewshot import REPO_ROOT
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.parquet import read_parquet

#: Row counts of the evaluation captures: Phase 2D eval-01/02, Phase 4A eval-03 and Phase 5D eval-04
#: (data/evaluation/README.md; eval-04 added by the 5D amendment of 2026-11-30).
EXPECTED_ROWS = {"eval-01": 1021, "eval-02": 1015, "eval-03": 1125, "eval-04": 10394}

DEFAULT_OUTPUT_DIR = REPO_ROOT / "experiments" / "llm"

logger = logging.getLogger(__name__)


class InputError(ValueError):
    """The offline input does not match what the evaluation protocol expects."""


class ResumeMismatch(ValueError):
    """An existing predictions file belongs to a different run configuration."""


def record_key(record: dict) -> tuple:
    return (record.get("ts"), record.get("window_end"), record.get("src_ip"))


def capture_name(path: str | Path) -> str:
    """`eval-01` for `data/evaluation/eval-01.parquet` or `eval-01.labelled.jsonl`."""
    return Path(path).name.split(".", 1)[0]


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_records(path: str | Path) -> list[dict]:
    path = Path(path)
    if path.suffix == ".parquet":
        return read_parquet(str(path))
    if path.suffix == ".jsonl":
        return read_jsonl(str(path))
    raise InputError(f"input must be .parquet or .jsonl: {path}")


def load_input(path: str | Path) -> list[dict]:
    """Read the offline input and run the D9 checks for a known evaluation capture."""
    path = Path(path)
    records = read_records(path)
    keys = [record_key(record) for record in records]
    if len(set(keys)) != len(keys):
        raise InputError(f"{path.name}: duplicate (ts, window_end, src_ip) keys")
    name = capture_name(path)
    if name in EXPECTED_ROWS:
        if len(records) != EXPECTED_ROWS[name]:
            raise InputError(f"{path.name}: {len(records)} rows, expected {EXPECTED_ROWS[name]}")
        labelled = path.parent / f"{name}.labelled.jsonl"
        if not labelled.exists():
            raise InputError(f"{path.name}: labelled JSONL {labelled.name} not found next to it")
        if labelled.resolve() != path.resolve():
            reference = {record_key(record) for record in read_jsonl(str(labelled))}
            if reference != set(keys):
                raise InputError(f"{path.name}: key set differs from {labelled.name}")
    return records


def code_commit(repo: Path = REPO_ROOT) -> str:
    """HEAD's commit, with `+dirty` when the tree has changes; `unknown` without git."""
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True,
                              timeout=10, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo,
                               capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return head + ("+dirty" if dirty else "")


def safe_name(text: str) -> str:
    """A filename-safe form of a model name (`gemma3:4b` -> `gemma3-4b`)."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-") or "model"


def default_output(capture: str, backend: str, model: str, directory: Path = DEFAULT_OUTPUT_DIR,
                   variant: str | None = None) -> Path:
    """`<capture>.<backend>.<model>[.<variant>].predictions.jsonl` (variant: e.g. `thinking-default`)."""
    suffix = f".{safe_name(variant)}" if variant else ""
    return directory / f"{capture}.{backend}.{safe_name(model)}{suffix}.predictions.jsonl"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PredictionsLines:
    """A predictions file's parsed lines, and where a last line cut by a killed run starts.

    `cut_at` is the byte offset of a last line that is not complete JSON (None
    if there is none); `needs_newline` is true when the complete last line has
    no newline yet. Only the last line may be cut: a bad line before it is
    still an error (ValueError), as in `read_jsonl`.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        data = self.path.read_bytes()
        self.lines: list[dict] = []
        self.cut_at: int | None = None
        self.needs_newline = bool(data.strip()) and not data.endswith(b"\n")
        offset = 0
        chunks = data.split(b"\n")
        last = max((i for i, chunk in enumerate(chunks) if chunk.strip()), default=-1)
        for number, chunk in enumerate(chunks):
            if chunk.strip():
                try:
                    self.lines.append(json.loads(chunk))
                except ValueError as exc:
                    if number != last:
                        raise ValueError(f"{self.path} line {number + 1}: not JSON: {exc}") from exc
                    self.cut_at, self.needs_newline = offset, False
            offset += len(chunk) + 1

    def warn_cut(self) -> None:
        if self.cut_at is not None:
            logger.warning("%s: the last line is cut (a run killed mid-write); it is ignored and its record "
                           "is decided again on resume", self.path.name)

    def split(self) -> tuple[dict, list[dict], list[dict]]:
        return split_predictions(self.lines)


def read_predictions(path: str | Path) -> tuple[dict, list[dict], list[dict]]:
    """A predictions file as (header, run lines, prediction rows). A cut last line is ignored, with a warning."""
    lines = PredictionsLines(path)
    lines.warn_cut()
    return lines.split()


def split_predictions(lines: Iterable[dict]) -> tuple[dict, list[dict], list[dict]]:
    """Parsed predictions lines as (header, run lines, prediction rows)."""
    header: dict = {}
    runs: list[dict] = []
    rows: list[dict] = []
    for line in lines:
        if line.get("header") is True:
            header = line
        elif line.get("run") is True:
            runs.append(line)
        else:
            rows.append(line)
    return header, runs, rows


def latest_rows(rows: Sequence[dict]) -> list[dict]:
    """One row per key: the last one written (a retried transient row is superseded)."""
    latest: dict[tuple, dict] = {}
    for row in rows:
        latest[record_key(row)] = row
    return list(latest.values())


def is_transient(row: dict) -> bool:
    """A row to retry, not score: a `transient_error` row, or an older Ollama fail-open row with no counts.

    Since 2026-10-19 the Ollama backend marks an answer without `eval_count` or
    `done_reason` as transient. Rows written before that are fail-open BENIGN
    with those usage fields null; they are read as transient too, so a resume
    retries them and no report scores them.
    """
    if row.get("transient_error") is True:
        return True
    usage = row.get("usage") or {}
    return (row.get("backend") == "ollama" and row.get("parse_ok") is False and "eval_count" in usage
            and (usage.get("eval_count") is None or usage.get("done_reason") is None))


#: Header fields that must match for a resume to append to an existing file.
RESUME_FIELDS = ("input_sha256", "prompt_hash", "backend", "model", "thinking")

#: Backend options that shape the answer; they must match too. `thinking_config` is the Gemini
#: thinking setting the probe settled on (the requested mode, `thinking`, is a header field
#: above). The URL, rate limit and retries do not change an answer, so a resume may change them.
RESUME_OPTIONS = ("num_ctx", "num_predict", "max_output_tokens", "seed", "temperature", "thinking_config")


class PredictionsFile:
    """Append-only predictions JSONL, flushed per line so an interrupted run resumes.

    Written with LF line ends on every OS (as git stores it), so the SHA-256 of
    a Windows working copy is the committed file's. The 3B files were written
    in text mode and hashed as CRLF copies.
    """

    def __init__(self, path: str | Path, header: dict, resume_fields: Sequence[str] = RESUME_FIELDS) -> None:
        """`resume_fields`: the header fields a resume must find unchanged (the hybrid adds its zones)."""
        self.path = Path(path)
        self.done: set[tuple] = set()
        lines = PredictionsLines(self.path) if self.path.exists() and self.path.stat().st_size > 0 else None
        if lines is not None and not lines.lines:
            # Nothing but a cut line (a run killed while writing its header): nothing to resume.
            lines.warn_cut()
            lines = None
        if lines is not None:
            existing, _, rows = lines.split()
            # Every check runs before the file is touched: a refused file stays as it was.
            for field in resume_fields:
                if existing.get(field) != header.get(field):
                    raise ResumeMismatch(
                        f"{self.path.name}: {field} is {existing.get(field)!r} in the file, "
                        f"{header.get(field)!r} now; use another -o"
                    )
            old_options, new_options = existing.get("options") or {}, header.get("options") or {}
            for option in RESUME_OPTIONS:
                if old_options.get(option) != new_options.get(option):
                    raise ResumeMismatch(
                        f"{self.path.name}: option {option} is {old_options.get(option)!r} in the file, "
                        f"{new_options.get(option)!r} now; use another -o"
                    )
            self.done = {record_key(row) for row in latest_rows(rows) if not is_transient(row)}
            if lines.cut_at is not None:
                lines.warn_cut()
                with open(self.path, "r+b") as handle:
                    handle.truncate(lines.cut_at)
            elif lines.needs_newline:
                with open(self.path, "ab") as handle:
                    handle.write(b"\n")
            self._handle = open(self.path, "a", encoding="utf-8", newline="\n")
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = open(self.path, "w", encoding="utf-8", newline="\n")
            self._write({"header": True, "created": _now(), **header})

    def _write(self, line: dict) -> None:
        self._handle.write(json.dumps(line) + "\n")
        self._handle.flush()

    def start_run(self, **fields) -> None:
        self._write({"run": True, "started": _now(), **fields})

    def write(self, row: dict) -> None:
        self._write(row)
        if not is_transient(row):
            self.done.add(record_key(row))

    def mark(self) -> tuple[int, frozenset]:
        """Where the file ends now, for `rollback`: its size and the keys decided so far."""
        self._handle.flush()
        return self.path.stat().st_size, frozenset(self.done)

    def rollback(self, mark: tuple[int, frozenset]) -> None:
        """Cut the file back to `mark`, as if nothing had been written since (lines and decided keys)."""
        size, done = mark
        try:
            # After a write error (a full disk) close() flushes the stuck bytes again and fails again;
            # the handle is closed all the same, and those bytes are past `size` anyway.
            self._handle.close()
        except OSError:
            pass
        with open(self.path, "r+b") as handle:
            handle.truncate(size)
        # Held open like the one in __init__, until close().
        self._handle = open(self.path, "a", encoding="utf-8", newline="\n")  # noqa: SIM115
        self.done = set(done)

    def close(self) -> None:
        self._handle.close()


def prediction_row(record: dict, decision: Decision, detector: LlmDetector, extra: dict | None = None) -> dict:
    """One predictions-file line for one record (D12). A transient failure has no label."""
    transient = decision.transient_error
    return {
        "ts": record.get("ts"),
        "window_end": record.get("window_end"),
        "src_ip": record.get("src_ip"),
        "label_pred": None if transient else decision.label_pred,
        "confidence": None if transient else decision.confidence,
        "reason": decision.reason,
        "reason_truncated": decision.reason_truncated,
        "parse_ok": None if transient else decision.parse_ok,
        "transient_error": transient,
        "error": decision.error,
        "skipped_filtered": decision.skipped_filtered,
        "latency_ms": decision.latency_ms,
        "prompt_hash": decision.prompt_hash,
        "model": detector.backend.model,
        "backend": detector.backend.name,
        "options": detector.backend.options(),
        "raw_sha256": decision.raw_sha256,
        "usage": decision.usage,
        **(extra or {}),
    }


def run_offline(
    records: Iterable[dict],
    detector: LlmDetector,
    out: PredictionsFile,
    limit: int | None = None,
    extras: Sequence[dict] | None = None,
    on_row: Callable[[dict], None] | None = None,
    stats: Counter | None = None,
) -> Counter:
    """Decide every record not yet in `out`; return the run's counters.

    `limit` caps the rows written by this run. `BackendStop` propagates after
    the rows so far are on disk, so the caller can stop cleanly and resume.
    Pass `stats` to keep the counters when it does: they are updated in place.
    """
    stats = Counter() if stats is None else stats
    for index, record in enumerate(records):
        if record_key(record) in out.done:
            stats["already_done"] += 1
            continue
        if limit is not None and stats["written"] >= limit:
            break
        decision = detector.decide(record)
        row = prediction_row(record, decision, detector, extras[index] if extras else None)
        out.write(row)
        stats["written"] += 1
        if decision.skipped_filtered:
            stats["skipped_filtered"] += 1
        elif decision.transient_error:
            stats["transient_errors"] += 1
        else:
            stats["decided"] += 1
            if not decision.parse_ok:
                stats["parse_failures"] += 1
        if on_row is not None:
            on_row(row)
    return stats


def check_predictions_input(labelled_path: str | Path, records: Sequence[dict], header: dict,
                            rows: Sequence[dict]) -> str | None:
    """Why a predictions file does not belong to this labelled capture, or None if it does.

    The header's input must be this capture (same name, and its SHA-256 must be
    the labelled file's or that of the input file named in the header, next to
    it, e.g. the Parquet export), and every prediction key must be one of the
    capture's records. A run that is not finished yet still passes.
    """
    labelled_path = Path(labelled_path)
    input_name, input_sha = header.get("input"), header.get("input_sha256")
    if not input_name or not input_sha:
        return "the predictions header has no input / input_sha256"
    if capture_name(input_name) != capture_name(labelled_path):
        return f"the predictions were made on {input_name}, not on capture {capture_name(labelled_path)}"
    candidates = [labelled_path, labelled_path.parent / Path(input_name).name]
    if not any(path.exists() and file_sha256(path) == input_sha for path in candidates):
        return (f"input SHA-256 {input_sha[:12]} of the predictions header matches neither "
                f"{labelled_path.name} nor {Path(input_name).name} next to it")
    record_keys = {record_key(record) for record in records}
    extra = [record_key(row) for row in rows if record_key(row) not in record_keys]
    if extra:
        return f"{len(extra)} prediction keys are not in {labelled_path.name}, e.g. {extra[0]}"
    return None
