"""Phase 3B spec E2: is an LLM predictions file a complete run, fit to be reported?

A run is complete only if:

- every record of the capture has a row (eval-01: 1021, eval-02: 1015),
  `skipped_filtered` rows included, and no row names a record outside it;
- the final file has `transient_error == 0` and no Gemini `http_400` row
  (3A known issue K3);
- the header has the frozen `prompt_hash`, its input SHA-256 is the labelled
  file's or the input file's next to it (the Parquet export), and every row
  carries the header's prompt hash, model and answer-shaping options, i.e. no
  resume changed them;
- the file is committed, with its header, and has no uncommitted change.

`check_run` returns the problems as plain sentences; an empty list means the
run passes. `compare` refuses any file with a problem (exit 2), and
`python -m ptyxiaki.eval check-run` prints the same check for one file.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ptyxiaki.detect.llm.offline import (
    RESUME_OPTIONS,
    check_predictions_input,
    is_transient,
    latest_rows,
    read_predictions,
    record_key,
)
from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH


@dataclass
class RunCheck:
    """The E2 verdict on one predictions file, with the counts it is based on."""

    path: Path
    header: dict
    runs: list[dict]
    rows: list[dict]  # every row written, superseded transient rows included
    latest: list[dict]  # one row per key, the one that counts
    counts: dict[str, int]
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def git_committed(path: str | Path) -> str | None:
    """Why `path` is not committed as it is on disk, or None if it is (spec E2, last point)."""
    path = Path(path).resolve()
    try:
        tracked = subprocess.run(["git", "ls-files", "--error-unmatch", path.name], check=False, cwd=path.parent,
                                 capture_output=True, text=True, timeout=30)
        if tracked.returncode != 0:
            return "the file is not committed (git does not track it)"
        changed = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", path.name], check=False, cwd=path.parent,
                                 capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"cannot ask git whether the file is committed: {exc}"
    if changed.returncode != 0:
        return "the file has changes that are not committed"
    return None


def check_run(path: str | Path, labelled_path: str | Path, records: Sequence[dict],
              require_committed: bool = True) -> RunCheck:
    """The E2 check of one predictions file against its labelled capture."""
    path = Path(path)
    header, runs, rows = read_predictions(path)
    latest = latest_rows(rows)
    transient = [row for row in latest if is_transient(row)]
    done = [row for row in latest if not is_transient(row)]
    counts = {
        "records": len(records),
        "rows": len(latest),
        "decided": sum(1 for row in done if not row.get("skipped_filtered")),
        "skipped_filtered": sum(1 for row in done if row.get("skipped_filtered")),
        "parse_failures": sum(1 for row in done if not row.get("skipped_filtered") and row.get("parse_ok") is False),
        "transient_error": len(transient),
        "http_400": sum(1 for row in latest if row.get("error") == "http_400"),
        "runs": len(runs),
    }
    check = RunCheck(path, header, runs, rows, latest, counts)
    problems = check.problems

    if not header:
        problems.append("no header line")
        return check
    if header.get("prompt_hash") != FROZEN_PROMPT_HASH:
        problems.append(f"header prompt_hash {str(header.get('prompt_hash'))[:12]} is not the frozen "
                        f"{FROZEN_PROMPT_HASH[:12]}")
    wrong_input = check_predictions_input(labelled_path, records, header, latest)
    if wrong_input:
        problems.append(wrong_input)

    record_keys = {record_key(record) for record in records}
    row_keys = {record_key(row) for row in latest}
    missing = len(record_keys - row_keys)
    if missing:
        problems.append(f"{missing} of {len(records)} records have no row")
    if counts["transient_error"]:
        problems.append(f"transient_error {counts['transient_error']} (must be 0; resume the run)")
    if counts["http_400"]:
        problems.append(f"http_400 {counts['http_400']} (must be 0; 3A known issue K3)")

    options = header.get("options") or {}
    for name in ("prompt_hash", "model", "backend"):
        differ = sum(1 for row in rows if row.get(name) != header.get(name))
        if differ:
            problems.append(f"{differ} rows have another {name} than the header")
    for option in RESUME_OPTIONS:
        differ = sum(1 for row in rows if (row.get("options") or {}).get(option) != options.get(option))
        if differ:
            problems.append(f"{differ} rows have another option {option} than the header")

    if require_committed:
        uncommitted = git_committed(path)
        if uncommitted:
            problems.append(uncommitted)
    return check
