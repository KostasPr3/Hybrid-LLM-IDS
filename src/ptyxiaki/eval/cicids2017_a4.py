"""Phase 5C acceptance A4: the runs of C10 on the test part, in conditions T and R, and the C11 summary.

    python -m ptyxiaki.eval.cicids2017_a4 freeze-check
    python -m ptyxiaki.eval.cicids2017_a4 rules    --condition T|R
    python -m ptyxiaki.eval.cicids2017_a4 ml       --condition T|R            # Random Forest and XGBoost
    python -m ptyxiaki.eval.cicids2017_a4 suricata --variant default|T|R     # eve alerts -> test windows
    python -m ptyxiaki.eval.cicids2017_a4 hybrid   --condition T|R            # gemma3:4b, resumable, cap 3,000
    python -m ptyxiaki.eval.cicids2017_a4 summary                             # experiments/evaluation-5c-...

Inputs: the scored windows (BENIGN and the in-scope attacks; OUT_OF_SCOPE is never scored, C5) of the `test`
part of `labelled-amended/<day>.labelled.jsonl` for Tuesday, Wednesday and Friday (Monday is calibration only).

Freeze (C9): every file A4 uses is listed with its SHA-256 in `experiments/cicids2017/freeze.json`, whose own
SHA-256 is `FROZEN_FREEZE_SHA256`. Every command first checks the list and every file in it
(`check_freeze`) and refuses to run if one hash differs, as 5A does for its models.

Condition T is the lab exactly as frozen: the rules' defaults, `config/hybrid-zones.json`, the 5A models
(`experiments/ml/`, checked by `ml_baseline.FROZEN_MODEL_SHA256` too), `experiments/suricata/local.rules`.
Condition R is the A3 calibration: `config/sites/cicids2017-r-thresholds.json`,
`config/sites/cicids2017-hybrid-zones.json`, the models in `models-r/` on the data drive,
`experiments/cicids2017/local.rules`. Both use prompt v2 and the site profile `cicids2017` for the
evaluation filter (protected hosts, whitelist) and the hybrid's trusted set.

One run per detector (C9): an output that exists is never overwritten; a run writes `<name>.partial` and
renames it at the end. A run that fails for a technical reason is moved aside by hand, recorded in
`STATUS.md`, and run again. The hybrid is the exception: it resumes (`hybrid` again continues from the last
saved decision, and the 3,000-call cap counts the calls made before the interruption). A continuation is
logged as a `run` line with `continuation: true`; it is not a second run.

Hybrid file: one row per window the router sends anywhere but CLEAR_BENIGN. A CLEAR_BENIGN window has no
alert and no LLM call, and the router is a pure function of the record, so it is not written (the
470,000-window file would not fit in memory on resume); the summary routes every window again and checks
that the rows written are exactly the non-CLEAR_BENIGN windows. If the cap is reached, the windows the LLM
would still have decided get rows with `uncovered: true` and the 4A fallback (a CONFIRM keeps the rule's
alert, an ESCALATE is BENIGN), and are reported.

A Suricata day that could not be completed for a technical reason (added 2026-11-24): after three attempts the
run is quarantined and `a4/suricata/<variant>/<day>.incomplete.json` written. `suricata --incomplete-day <day>`
then maps the other days and names that day in the output header; the summary leaves every row of that variant
that covers the day empty, with a note (per-day table, section "Runs not completed"). The eve alerts are read in
batches (`SURICATA_BATCH`) so that a day with millions of alerts fits in memory; the output is the same.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import statistics
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.eval import BENIGN, CLASSES
from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.cicids2017_a2 import DEFAULT_DATA_DIR, GROUND_TRUTH, OUT_DIR, SITE
from ptyxiaki.eval.cicids2017_amend import AMENDED_DIR, amended_labelled
from ptyxiaki.eval.label import Episode, load_manifest, load_parts
from ptyxiaki.eval.metrics import compute_metrics, wilson_interval
from ptyxiaki.eval.rule_baseline import evaluation_filter
from ptyxiaki.eval.site import REPO_ROOT, load_site
from ptyxiaki.eval.timeutil import parse_iso

logger = logging.getLogger("cicids2017_a4")

TEST_DAYS = ("tuesday", "wednesday", "friday")
TEST = "test"
SCORED = ("BENIGN", "SSH_BRUTEFORCE", "HTTP_FLOOD", "PORT_SCAN")
CONDITIONS = ("T", "R")
FREEZE_FILE = OUT_DIR / "freeze.json"
#: The SHA-256 of `experiments/cicids2017/freeze.json`, set at the tag `prereg-cicids2017` (C9).
FROZEN_FREEZE_SHA256 = "395ae807a429802d16adb9946ac6c45889e4573972286342ff78d61e2974cf7f"
SUMMARY = REPO_ROOT / "experiments" / "evaluation-5c-cicids2017-summary.md"
A4_DIR = "a4"
LLM_CAP = 3000
OLLAMA_MODEL = "gemma3:4b"
OLLAMA_DIGEST_PREFIX = "68ceab7e468a"
ML_TIMED_SAMPLE = 2000
DATA_PREFIX = "data:"  # a freeze path on the data drive, relative to --data-dir


class FreezeError(SystemExit):
    """A file A4 uses is not the one frozen at the tag (C9)."""


class OutputExists(SystemExit):
    """One run per detector (C9): its output already exists."""


# --- the freeze list ----------------------------------------------------------------------------------------

def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 22), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve(path: str, data_dir: str | Path) -> Path:
    return Path(data_dir) / path[len(DATA_PREFIX):] if path.startswith(DATA_PREFIX) else REPO_ROOT / path


def load_freeze(freeze_file: str | Path = FREEZE_FILE, expected: str | None = None) -> dict:
    """The freeze list, after checking its own SHA-256."""
    expected = FROZEN_FREEZE_SHA256 if expected is None else expected
    data = Path(freeze_file).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise FreezeError(f"error: {Path(freeze_file).name} is {digest[:12]}, not the frozen {expected[:12]} (C9)")
    return json.loads(data)


def check_freeze(data_dir: str | Path, freeze_file: str | Path = FREEZE_FILE, expected: str | None = None,
                 only: Iterable[str] | None = None) -> dict:
    """Check the freeze list and every file in it (or only the names in `only`); raise FreezeError on a mismatch."""
    freeze = load_freeze(freeze_file, expected)
    wanted = set(only) if only is not None else None
    problems = []
    for name, entry in freeze["files"].items():
        if wanted is not None and name not in wanted:
            continue
        path = resolve(entry["path"], data_dir)
        if not path.is_file():
            problems.append(f"{name}: {path} is missing")
            continue
        digest = sha256_file(path)
        if digest != entry["sha256"]:
            problems.append(f"{name}: {path} is {digest[:12]}, frozen {entry['sha256'][:12]}")
    if problems:
        raise FreezeError("error: the A4 inputs are not the frozen ones (C9):\n  " + "\n  ".join(problems))
    return freeze


def freeze_entries(data_dir: str | Path) -> dict[str, str]:
    """name -> path of every file in the freeze list (written once, at the tag)."""
    entries = {
        "site": "config/sites/cicids2017.json",
        "r_thresholds": "config/sites/cicids2017-r-thresholds.json",
        "r_zones": "config/sites/cicids2017-hybrid-zones.json",
        "t_zones": "config/hybrid-zones.json",
        "r_local_rules": "experiments/cicids2017/local.rules",
        "t_local_rules": "experiments/suricata/local.rules",
        "r_rf": f"{DATA_PREFIX}models-r/rf.pkl",
        "r_xgb": f"{DATA_PREFIX}models-r/xgb.pkl",
        "r_models_json": f"{DATA_PREFIX}models-r/models.json",
        "t_rf": "experiments/ml/rf.pkl",
        "t_xgb": "experiments/ml/xgb.pkl",
        "t_models_json": "experiments/ml/models.json",
        "calibration_data": "experiments/cicids2017/calibration-data.json",
    }
    for day in ("monday", *TEST_DAYS):
        entries[f"manifest_{day}"] = (AMENDED_DIR / f"{day}.manifest.jsonl").relative_to(REPO_ROOT).as_posix()
    for day in TEST_DAYS:
        entries[f"labelled_{day}"] = f"{DATA_PREFIX}labelled-amended/{day}.labelled.jsonl"
    return entries


# --- inputs -------------------------------------------------------------------------------------------------

def iter_test(data_dir: str | Path) -> Iterator[tuple[str, dict]]:
    """(day, record) for every scored record of the test part, in day and file order."""
    for day in TEST_DAYS:
        for record in cic.iter_jsonl(amended_labelled(data_dir, day)):
            if record.get("part") == TEST and record.get("label") in SCORED:
                yield day, record


def key_of(record: dict) -> tuple:
    return (record.get("ts"), record.get("window_end"), record.get("src_ip"))


def site_filter():
    site = load_site(SITE)
    return site, evaluation_filter(whitelist=site.whitelist, protected_hosts=site.protected_hosts)


def r_thresholds(data_dir: str | Path) -> dict:
    return json.loads((REPO_ROOT / freeze_entries(data_dir)["r_thresholds"]).read_text(encoding="utf-8"))["thresholds"]


def condition_rules(condition: str, data_dir: str | Path):
    return load_rules(r_thresholds(data_dir) if condition == "R" else None)


def out_dir(data_dir: str | Path) -> Path:
    return Path(data_dir) / A4_DIR


def output_path(data_dir: str | Path, name: str) -> Path:
    return out_dir(data_dir) / name


def refuse_existing(path: Path) -> None:
    if path.exists():
        raise OutputExists(f"error: {path} exists: each detector runs once (C9); the summary reads it")


def code_commit() -> str:
    from ptyxiaki.detect.llm.offline import code_commit as commit

    return commit()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class AlertsWriter:
    """Header line, then one alert per line (with its `day`); `.partial` until `close(ok=True)`."""

    def __init__(self, path: Path, header: dict) -> None:
        refuse_existing(path)
        self.path = path
        self.partial = path.with_name(path.name + ".partial")
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.partial, "w", encoding="utf-8", newline="\n")  # noqa: SIM115 (held until close)
        self.header = {"header": True, "created": _now(), **header}
        self._handle.write(json.dumps(self.header) + "\n")

    def write(self, day: str, alerts: Iterable[dict]) -> int:
        n = 0
        for alert in alerts:
            self._handle.write(json.dumps({"day": day, **alert}) + "\n")
            n += 1
        return n

    def close(self, footer: dict) -> None:
        self._handle.write(json.dumps({"footer": True, "finished": _now(), **footer}) + "\n")
        self._handle.close()
        self.partial.rename(self.path)


def read_alerts(path: str | Path) -> tuple[dict, list[dict], dict]:
    header, alerts, footer = {}, [], {}
    for line in cic.iter_jsonl(path):
        if line.get("header") is True:
            header = line
        elif line.get("footer") is True:
            footer = line
        else:
            alerts.append(line)
    return header, alerts, footer


def _ms_stats(values: list[float]) -> dict:
    if not values:
        return {}
    ordered = sorted(values)
    return {"n": len(ordered), "mean": statistics.fmean(ordered), "p50": ordered[len(ordered) // 2],
            "p95": ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]}


# --- rules --------------------------------------------------------------------------------------------------

def cmd_rules(args: argparse.Namespace) -> int:
    freeze = check_freeze(args.data_dir)
    site, alert_filter = site_filter()
    rules = condition_rules(args.condition, args.data_dir)
    engine = RuleEngine(rules, window_seconds=2.0)
    path = output_path(args.data_dir, f"{args.condition}.rules.alerts.jsonl")
    writer = AlertsWriter(path, {"detector": "rules", "condition": args.condition,
                                 "freeze_sha256": FROZEN_FREEZE_SHA256, "code_commit": code_commit(),
                                 "thresholds": {rule.name: rule.thresholds for rule in rules}, "site": site.name})
    timings: list[float] = []
    records = alerts = 0
    for day, record in iter_test(args.data_dir):
        start = time.perf_counter()
        kept = alert_filter.apply(engine.evaluate(record))
        timings.append((time.perf_counter() - start) * 1000)
        alerts += writer.write(day, (asdict(alert) for alert in kept))
        records += 1
    writer.close({"records": records, "alerts": alerts, "ms": _ms_stats(timings)})
    print(f"{path}: {records:,} records, {alerts:,} alerts", file=sys.stderr)
    del freeze
    return 0


# --- Random Forest and XGBoost --------------------------------------------------------------------------------

def load_condition_model(condition: str, name: str, data_dir: str | Path, freeze: dict) -> ml.TrainedModel:
    from ptyxiaki.eval.ml_eval03 import check_versions
    from ptyxiaki.eval.ml_report import versions

    prefix = "t" if condition == "T" else "r"
    meta = json.loads(resolve(freeze["files"][f"{prefix}_models_json"]["path"], data_dir).read_text(encoding="utf-8"))
    check_versions(meta["versions"], versions())
    path = resolve(freeze["files"][f"{prefix}_{name}"]["path"], data_dir)
    # T: the 5A guard (FROZEN_MODEL_SHA256) as in ml-report; R: the freeze list's hash.
    frozen = None if condition == "T" else {name: freeze["files"][f"r_{name}"]["sha256"]}
    return ml.load_model(name, path, "cicids2017-test", frozen)


def _ml_flush(model: ml.TrainedModel, name: str, batch: list[tuple[str, dict]], writer: AlertsWriter,
              alert_filter) -> int:
    """Predict one batch of windows (M7: alert for the most probable class, then the evaluation filter)."""
    rows = ml.prediction_rows(model, [record for _, record in batch])
    n = 0
    for (day, record), row in zip(batch, rows, strict=True):
        alert = ml.alert_for(record, row["label_pred"], row["confidence"], name)
        if alert is not None:
            n += writer.write(day, (asdict(a) for a in alert_filter.apply([alert])))
    return n


def cmd_ml(args: argparse.Namespace) -> int:
    freeze = check_freeze(args.data_dir)
    site, alert_filter = site_filter()
    for name in ml.MODEL_NAMES:
        path = output_path(args.data_dir, f"{args.condition}.{name}.alerts.jsonl")
        refuse_existing(path)
    for name in ml.MODEL_NAMES:
        model = load_condition_model(args.condition, name, args.data_dir, freeze)
        path = output_path(args.data_dir, f"{args.condition}.{name}.alerts.jsonl")
        writer = AlertsWriter(path, {"detector": name, "condition": args.condition, "model_sha256": model.sha256,
                                     "freeze_sha256": FROZEN_FREEZE_SHA256, "code_commit": code_commit(),
                                     "site": site.name})
        records = alerts = 0
        timed: list[float] = []
        batch: list[tuple[str, dict]] = []

        start = time.perf_counter()
        for day, record in iter_test(args.data_dir):
            if len(timed) < ML_TIMED_SAMPLE:
                # M10: the per-window cost, on the first windows, predicted one at a time as live would.
                timed.append(ml.prediction_rows(model, [record], timed=True)[0]["ms"])
            batch.append((day, record))
            records += 1
            if len(batch) == 20_000:
                alerts += _ml_flush(model, name, batch, writer, alert_filter)
                batch = []
        if batch:
            alerts += _ml_flush(model, name, batch, writer, alert_filter)
        writer.close({"records": records, "alerts": alerts, "seconds": round(time.perf_counter() - start, 1),
                      "ms_single_window": _ms_stats(timed)})
        print(f"{path}: {records:,} records, {alerts:,} alerts", file=sys.stderr)
    return 0


# --- Suricata -------------------------------------------------------------------------------------------------

SURICATA_VARIANTS = {"default": "ET Open", "T": "ET Open + experiments/suricata/local.rules",
                     "R": "ET Open + experiments/cicids2017/local.rules"}


def eve_path(data_dir: str | Path, variant: str, day: str) -> Path:
    return out_dir(data_dir) / "suricata" / variant / f"{day}.eve-alerts.json.gz"


#: eve alerts mapped at a time (a Wednesday has ~2.3 million; all at once would not fit in the host's memory)
SURICATA_BATCH = 200_000


def incomplete_marker(data_dir: str | Path, variant: str, day: str) -> Path:
    """Written when a Suricata run is quarantined after its last attempt: why the day has no result."""
    return out_dir(data_dir) / "suricata" / variant / f"{day}.incomplete.json"


def slim_event(event: dict) -> dict:
    """The fields of an eve alert that `suricata.map_alerts` reads; the rest is dropped to save memory."""
    info = event.get("alert") or {}
    return {"timestamp": event.get("timestamp"), "src_ip": event.get("src_ip"), "dest_ip": event.get("dest_ip"),
            "alert": {"signature": sys.intern(str(info.get("signature", ""))),
                      "category": sys.intern(str(info.get("category", ""))),
                      "signature_id": info.get("signature_id")}}


def map_day(records: list[dict], lines: Iterable[str], alert_filter, writer: AlertsWriter, day: str,
            totals: Counter, windows_by_key: dict, batch: int = SURICATA_BATCH) -> None:
    """Map one day's eve lines to its test windows, `batch` alerts at a time, and write the kept alerts.

    Each alert is mapped on its own and the filter sees the alerts in file order, so the batch size never
    changes the output."""
    from ptyxiaki.eval.suricata import filter_alerts, is_engine_event, map_alerts

    events: list[dict] = []

    def flush() -> None:
        if not events:
            return
        mapped = map_alerts(records, events, exclude_engine_events=True)
        totals["not_on_a_scored_test_window"] += mapped.unmatched
        totals["mapped"] += len(mapped.alerts)
        for key, keys in mapped.windows.items():
            windows_by_key.setdefault(key, set()).update(keys)
        totals["kept"] += writer.write(day, filter_alerts(mapped.alerts, alert_filter))
        events.clear()

    for line in lines:
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get("event_type") != "alert":
            continue
        info = event.get("alert") or {}
        signature = str(info.get("signature", ""))
        totals["eve_alerts"] += 1
        if is_engine_event(signature):
            totals["engine_events"] += 1
            continue
        events.append(slim_event(event))
        if len(events) >= batch:
            flush()
    flush()


def cmd_suricata(args: argparse.Namespace) -> int:
    """Map one variant's eve alerts (one gzipped file per day, alert lines only) to the test windows (E5)."""
    import gzip

    from ptyxiaki.eval.suricata import signature_class

    check_freeze(args.data_dir)
    site, alert_filter = site_filter()
    path = output_path(args.data_dir, f"suricata-{args.variant}.alerts.jsonl")
    incomplete: dict[str, dict] = {}
    for day in sorted(set(getattr(args, "incomplete_day", None) or ()), key=TEST_DAYS.index):
        marker = incomplete_marker(args.data_dir, args.variant, day)
        if (marker.parent / f"{day}.run.json").exists():
            raise SystemExit(f"error: {args.variant} {day} has a finished run ({day}.run.json); it is not incomplete")
        if not marker.is_file():
            raise SystemExit(f"error: --incomplete-day {day} needs {marker} (written when the run is quarantined)")
        incomplete[day] = json.loads(marker.read_text(encoding="utf-8"))
    days = [day for day in TEST_DAYS if day not in incomplete]
    if not days:
        raise SystemExit(f"error: no day of Suricata {args.variant} finished")
    sources = {day: eve_path(args.data_dir, args.variant, day) for day in days}
    missing = [str(p) for p in sources.values() if not p.is_file()]
    if missing:
        raise SystemExit("error: no eve alerts for " + ", ".join(missing))
    header = {"detector": "suricata", "variant": args.variant,
              "rules": SURICATA_VARIANTS[args.variant], "freeze_sha256": FROZEN_FREEZE_SHA256,
              "code_commit": code_commit(), "site": site.name,
              "eve": {day: {"path": str(p), "sha256": sha256_file(p)} for day, p in sources.items()}}
    if incomplete:
        header["incomplete_days"] = incomplete
    writer = AlertsWriter(path, header)
    records_by_day: dict[str, list[dict]] = defaultdict(list)
    for day, record in iter_test(args.data_dir):
        records_by_day[day].append({"ts": record.get("ts"), "window_end": record.get("window_end"),
                                    "src_ip": record.get("src_ip"), "src_macs": record.get("src_macs")})
    totals: Counter = Counter()
    windows_by_key: dict = {}
    for day in days:
        with gzip.open(sources[day], "rt", encoding="utf-8") as handle:
            map_day(records_by_day[day], handle, alert_filter, writer, day, totals, windows_by_key)
    signatures: Counter = Counter()
    for (sig, category, _cls), windows in windows_by_key.items():
        signatures[(sig, category, signature_class(sig, category))] += len(windows)
    writer.close({"counts": dict(totals),
                  "signatures_by_windows": [[s, c, k, n] for (s, c, k), n in signatures.most_common(40)]})
    print(f"{path}: {dict(totals)}", file=sys.stderr)
    return 0


# --- the hybrid -----------------------------------------------------------------------------------------------

def ollama_check(url: str) -> str:
    """Ollama answers at `url` and serves gemma3:4b as 68ceab7e468a; returns the full digest."""
    with urllib.request.urlopen(url.rstrip("/") + "/api/tags", timeout=10) as response:
        tags = json.loads(response.read())
    for model in tags.get("models", []):
        if model.get("name") == OLLAMA_MODEL:
            digest = str(model.get("digest", ""))
            if not digest.startswith(OLLAMA_DIGEST_PREFIX):
                raise SystemExit(f"error: {OLLAMA_MODEL} is {digest[:12]}, not {OLLAMA_DIGEST_PREFIX}")
            return digest
    raise SystemExit(f"error: Ollama at {url} has no {OLLAMA_MODEL}")


def prior_llm_calls(rows: Iterable[dict]) -> int:
    """LLM calls already made in a hybrid file: every row with an LLM row (transient retries included)."""
    return sum(1 for row in rows if row.get("llm") is not None and not row.get("uncovered"))


def hybrid_path(data_dir: str | Path, condition: str) -> Path:
    return output_path(data_dir, f"{condition}.hybrid.ollama.gemma3-4b.predictions.jsonl")


def cmd_hybrid(args: argparse.Namespace) -> int:
    from ptyxiaki.detect.hybrid.offline import RESUME_FIELDS
    from ptyxiaki.detect.hybrid.router import CLEAR_BENIGN, Router, hybrid_alerts
    from ptyxiaki.detect.hybrid.synthesis import _label, hybrid_row
    from ptyxiaki.detect.hybrid.zones import load_zones
    from ptyxiaki.detect.llm.__main__ import _add_common, build_backend
    from ptyxiaki.detect.llm.backends import BackendStop
    from ptyxiaki.detect.llm.detector import LlmDetector
    from ptyxiaki.detect.llm.offline import (
        PredictionsFile,
        prediction_row,
        read_predictions,
    )
    from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH, PromptBuilder

    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        force=True)
    freeze = check_freeze(args.data_dir)
    site, _ = site_filter()
    llm_parser = argparse.ArgumentParser()
    _add_common(llm_parser)
    llm_args = llm_parser.parse_args(["--backend", "ollama", "--model", OLLAMA_MODEL])
    digest = ollama_check(llm_args.ollama_url)
    backend = build_backend(llm_args)
    builder = PromptBuilder(llm_args.prompt_version)
    if builder.prompt_hash != FROZEN_PROMPT_HASH:
        raise SystemExit(f"error: prompt {builder.prompt_hash[:12]} is not the frozen v2 {FROZEN_PROMPT_HASH[:12]}")
    zones = load_zones(resolve(freeze["files"]["t_zones" if args.condition == "T" else "r_zones"]["path"],
                               args.data_dir))
    rules = condition_rules(args.condition, args.data_dir)
    router = Router(zones, rules, trusted=site.protected_hosts | site.whitelist)
    engine = RuleEngine(rules, window_seconds=2.0)
    detector = LlmDetector(backend, builder, site.whitelist)
    inputs = {day: freeze["files"][f"labelled_{day}"]["sha256"] for day in TEST_DAYS}
    header = {"detector": "hybrid", "mode": "run", "condition": args.condition,
              "input": "cicids2017 test part (scored windows): " + ", ".join(TEST_DAYS),
              "input_sha256": hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest(),
              "inputs": inputs, "freeze_sha256": FROZEN_FREEZE_SHA256, "zones": freeze["files"][
                  "t_zones" if args.condition == "T" else "r_zones"]["path"], "zones_sha256": zones.sha256,
              "code_commit": code_commit(), "prompt_version": builder.version, "prompt_hash": builder.prompt_hash,
              "backend": backend.name, "model": backend.model, "model_digest": digest, "thinking": None,
              "options": backend.options(), "llm_cap": LLM_CAP,
              "rows": "every window not routed CLEAR_BENIGN (module docstring)"}
    path = hybrid_path(args.data_dir, args.condition)
    if (path.parent / f"{path.name}.done").exists():
        raise OutputExists(f"error: the {args.condition} hybrid run finished ({path.name}.done): it runs once (C9)")
    prior = 0
    if path.exists():
        _, _, old_rows = read_predictions(path)
        prior = prior_llm_calls(old_rows)
        del old_rows
    out = PredictionsFile(path, header, resume_fields=(*RESUME_FIELDS, "condition", "freeze_sha256", "llm_cap"))
    try:
        load_ms = backend.warmup()
    except BackendStop as exc:
        out.close()
        print(f"stopped: {exc}", file=sys.stderr)
        return 3
    continuation = prior > 0 or bool(out.done)
    out.start_run(code_commit=header["code_commit"], load_ms=load_ms, continuation=continuation,
                  prior_llm_calls=prior, decided_rows_before=len(out.done),
                  note=("continuation after a technical interruption; not a second run" if continuation else None))
    if continuation:
        logger.info("CONTINUATION of the %s hybrid run (not a second run): %d rows decided, %d LLM calls before",
                    args.condition, len(out.done), prior)
    run_fields = {"skipped_filtered": False, "prompt_hash": detector.prompt_hash, "model": detector.backend.model,
                  "backend": detector.backend.name, "options": detector.backend.options()}
    stats: Counter = Counter(prior_llm_calls=prior)
    calls = prior
    code = 0
    try:
        for day, record in iter_test(args.data_dir):
            rule_alerts = engine.evaluate(record)
            route = router.route(record, rule_alerts)
            stats[f"routed_{route.route.lower()}"] += 1
            if route.route == CLEAR_BENIGN:
                continue
            if key_of(record) in out.done:
                stats["already_done"] += 1
                continue
            if not route.to_llm:
                row = {**hybrid_row(record, route, rule_alerts, None), **run_fields,
                       "transient_error": False, "error": None, "parse_ok": None}
            elif calls >= LLM_CAP:
                row = hybrid_row(record, route, rule_alerts, None)
                alerts = [asdict(a) for a in hybrid_alerts(route, rule_alerts, None, undecided=True)]
                label, confidence = _label(record, alerts)
                row.update(run_fields, alerts=alerts, label_pred=label, confidence=confidence, uncovered=True,
                           transient_error=False, error="llm_cap_reached", parse_ok=None)
                stats["uncovered"] += 1
            else:
                decision = detector.decide(record)
                calls += 1
                stats["llm_calls"] += 1
                llm_row = prediction_row(record, decision, detector)
                if decision.transient_error:
                    stats["transient_errors"] += 1
                    row = {**hybrid_row(record, route, rule_alerts, None), "label_pred": None, "confidence": None,
                           "alerts": []}
                else:
                    row = hybrid_row(record, route, rule_alerts, llm_row)
                    if not decision.parse_ok:
                        stats["parse_failures"] += 1
                row.update(run_fields, llm=llm_row, transient_error=decision.transient_error, error=decision.error,
                           parse_ok=None if decision.transient_error else decision.parse_ok)
                if calls % 50 == 0:
                    logger.info("%s: %d LLM calls (cap %d), day %s, %s", args.condition, calls, LLM_CAP, day,
                                record.get("ts"))
            row["day"] = day
            out.write(row)
            stats["written"] += 1
    except BackendStop as exc:
        print(f"stopped: {exc}. Rows so far are saved; rerun the same command to continue.", file=sys.stderr)
        code = 3
    except KeyboardInterrupt:
        code = 130
    finally:
        out.close()
        stats["llm_calls_total"] = calls
        print("--- hybrid run summary ---", file=sys.stderr)
        for name, value in sorted(stats.items()):
            print(f"{name}: {value}", file=sys.stderr)
    if stats["transient_errors"]:
        print(f"WARNING: {stats['transient_errors']} transient errors: run the same command to retry them",
              file=sys.stderr)
    if code == 0 and stats["transient_errors"] == 0:
        (path.parent / f"{path.name}.done").write_text(json.dumps({"finished": _now(), **stats}) + "\n",
                                                       encoding="utf-8")
    return code


# --- the summary (C11) -----------------------------------------------------------------------------------------

@dataclass
class Window:
    day: str
    label: str
    empty: bool
    group: str
    ts: float
    end: float


@dataclass
class Detector:
    name: str
    condition: str  # "T", "R" or "both"
    preds: dict = field(default_factory=dict)  # key -> predicted class (absent: BENIGN)
    info: dict = field(default_factory=dict)


_RANK = {name: index for index, name in enumerate(CLASSES)}


def best_predictions(alerts: Iterable[dict]) -> dict:
    """key -> class, by the rule of `metrics.predictions_from_alerts` (highest confidence, then class order)."""
    best: dict[tuple, tuple] = {}
    for alert in alerts:
        k = key_of(alert)
        attack_type = alert.get("attack_type", BENIGN)
        candidate = (float(alert.get("confidence", 0.0)), -_RANK.get(attack_type, len(CLASSES)), attack_type)
        if k not in best or candidate > best[k]:
            best[k] = candidate
    return {k: v[2] for k, v in best.items()}


def load_windows(data_dir: str | Path) -> dict[tuple, Window]:
    site = load_site(SITE)
    windows = {}
    for day, record in iter_test(data_dir):
        windows[key_of(record)] = Window(day, record["label"], cic.window_is_empty(record),
                                         cic.source_group(record.get("src_ip"), site),
                                         parse_iso(record["ts"]), parse_iso(record["window_end"]))
    return windows


def episodes_of_test(data_dir: str | Path) -> list[tuple[str, str, Episode, float, float]]:
    """(day, name, episode, start, end) for every in-scope episode clipped to each test part line it overlaps."""
    out = []
    for day in TEST_DAYS:
        manifest = AMENDED_DIR / f"{day}.manifest.jsonl"
        parts = [p for p in load_parts(str(manifest)) if p.name == TEST]
        names = [json.loads(line).get("name", "") for line in manifest.read_text(encoding="utf-8").splitlines()
                 if line.strip() and "attack_type" in json.loads(line)]
        for name, episode in zip(names, load_manifest(str(manifest)), strict=True):
            if episode.attack_type not in SCORED or episode.attack_type == BENIGN:
                continue
            for part in parts:
                lo, hi = max(episode.t_start, part.t_start), min(episode.t_end, part.t_end)
                if lo < hi:
                    out.append((day, name, episode, lo, hi))
    return out


def binary(windows: dict, preds: dict, keep=lambda w: True) -> dict:
    tp = fn = fp = tn = 0
    for k, w in windows.items():
        if not keep(w):
            continue
        fired = preds.get(k, BENIGN) != BENIGN
        if w.label == BENIGN:
            fp += fired
            tn += not fired
        else:
            tp += fired
            fn += not fired
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    if precision is None or recall is None:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": precision, "recall": recall, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else None, "recall_ci": wilson_interval(tp, tp + fn),
            "fpr_ci": wilson_interval(fp, fp + tn)}


def multiclass(windows: dict, preds: dict, keep=lambda w: True):
    y_true, y_pred = [], []
    for k, w in windows.items():
        if keep(w):
            y_true.append(w.label)
            y_pred.append(preds.get(k, BENIGN))
    return compute_metrics(y_true, y_pred, CLASSES), y_true, y_pred


def _p(value) -> str:
    return "–" if value is None else f"{value:.3f}"


def _ci(pair) -> str:
    return "–" if pair is None else f"[{pair[0]:.3f}, {pair[1]:.3f}]"


def _table(header: list[str], rows: list[list]) -> list[str]:
    return (["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
            + ["| " + " | ".join(str(c) for c in row) + " |" for row in rows])


def load_detectors(data_dir: str | Path) -> list[Detector]:
    from ptyxiaki.detect.hybrid.synthesis import h1_alerts
    from ptyxiaki.detect.llm.offline import latest_rows, read_predictions

    _, alert_filter = site_filter()
    from ptyxiaki.eval.suricata import filter_alerts

    found = []
    for condition in CONDITIONS:
        for name, label in (("rules", "rules"), ("rf", "Random Forest"), ("xgb", "XGBoost")):
            path = output_path(data_dir, f"{condition}.{name}.alerts.jsonl")
            if path.exists():
                header, alerts, footer = read_alerts(path)
                found.append(Detector(label, condition, best_predictions(alerts),
                                      {"path": path, "sha256": sha256_file(path), "header": header, "footer": footer}))
    for variant, label, condition in (("default", "Suricata (ET Open)", "both"),
                                      ("T", "Suricata (ET Open + local.rules)", "T"),
                                      ("R", "Suricata (ET Open + local.rules)", "R")):
        path = output_path(data_dir, f"suricata-{variant}.alerts.jsonl")
        if path.exists():
            header, alerts, footer = read_alerts(path)
            found.append(Detector(label, condition, best_predictions(alerts),
                                  {"path": path, "sha256": sha256_file(path), "header": header, "footer": footer}))
    for condition in CONDITIONS:
        path = hybrid_path(data_dir, condition)
        if path.exists():
            header, runs, rows = read_predictions(path)
            rows = latest_rows(rows)
            h1b = filter_alerts([a for row in rows for a in row.get("alerts") or []], alert_filter)
            h1 = filter_alerts([a for row in rows for a in h1_alerts(row)], alert_filter)
            info = {"path": path, "sha256": sha256_file(path), "header": header, "runs": runs, "rows": rows,
                    "done": (path.parent / f"{path.name}.done").exists()}
            found.append(Detector("hybrid gemma3:4b (H1b)", condition, best_predictions(h1b), info))
            found.append(Detector("hybrid gemma3:4b (H1, ablation)", condition, best_predictions(h1), {"ablation": True}))
    return found


def hybrid_file_check(data_dir: str | Path, condition: str, rows: list[dict], freeze: dict) -> dict:
    """Route every test window again: the file must hold exactly the non-CLEAR_BENIGN windows, each with the
    route the router gives now (the router is a pure function of the record, 4A)."""
    from ptyxiaki.detect.hybrid.router import CLEAR_BENIGN, Router
    from ptyxiaki.detect.hybrid.zones import load_zones

    site = load_site(SITE)
    zones = load_zones(resolve(freeze["files"]["t_zones" if condition == "T" else "r_zones"]["path"], data_dir))
    rules = condition_rules(condition, data_dir)
    router = Router(zones, rules, trusted=site.protected_hosts | site.whitelist)
    engine = RuleEngine(rules, window_seconds=2.0)
    by_key = {key_of(row): row for row in rows}
    routes: Counter = Counter()
    missing = wrong = 0
    expected = set()
    for _, record in iter_test(data_dir):
        route = router.route(record, engine.evaluate(record))
        routes[route.route] += 1
        if route.route == CLEAR_BENIGN:
            continue
        k = key_of(record)
        expected.add(k)
        row = by_key.get(k)
        if row is None:
            missing += 1
        elif row.get("route") != route.route or row.get("transient_error"):
            wrong += 1
    extra = len(set(by_key) - expected)
    return {"routes": dict(sorted(routes.items())), "missing": missing, "wrong_route_or_transient": wrong,
            "extra_rows": extra, "ok": missing == wrong == extra == 0}


INCOMPLETE_MARK = "‡"
NOT_COMPLETED = "not completed for a technical reason"


def missing_days(d: Detector) -> list[str]:
    """The test days a detector's output does not cover (a Suricata day quarantined after its last attempt)."""
    return [day for day in TEST_DAYS if day in ((d.info.get("header") or {}).get("incomplete_days") or {})]


def expected_outputs(data_dir: str | Path) -> list[tuple[str, str, Path]]:
    """(detector, condition, file) of every A4 run C10 asks for."""
    out = []
    for condition in CONDITIONS:
        for name, label in (("rules", "rules"), ("rf", "Random Forest"), ("xgb", "XGBoost")):
            out.append((label, condition, output_path(data_dir, f"{condition}.{name}.alerts.jsonl")))
    for variant, condition in (("default", "both"), ("T", "T"), ("R", "R")):
        out.append((f"Suricata {variant}", condition, output_path(data_dir, f"suricata-{variant}.alerts.jsonl")))
    for condition in CONDITIONS:
        out.append(("hybrid gemma3:4b", condition, hybrid_path(data_dir, condition)))
    return out


def per_day_section(windows: dict, ordered: list[Detector]) -> list[str]:
    """T1 for each test day on its own; the day a detector does not cover is an empty row with a note."""
    out = ["## T1 per day (attack vs BENIGN)", "",
           "Each test day on its own." + (
               f" A row marked {INCOMPLETE_MARK} is a day whose run was {NOT_COMPLETED} (section \"Runs not "
               "completed\"): it is left empty." if any(missing_days(d) for d in ordered) else ""), ""]
    rows = []
    for day in TEST_DAYS:
        for d in ordered:
            if day in missing_days(d):
                rows.append([day, f"{d.name} {INCOMPLETE_MARK}", d.condition, "–", "–", "–", "–", "–", "–", "–",
                             NOT_COMPLETED])
                continue
            b = binary(windows, d.preds, lambda w, day=day: w.day == day)
            rows.append([day, d.name, d.condition, _p(b["precision"]), f"{_p(b['recall'])} {_ci(b['recall_ci'])}",
                         _p(b["f1"]), f"{_p(b['fpr'])} {_ci(b['fpr_ci'])}", f"{b['tp']:,}", f"{b['fn']:,}",
                         f"{b['fp']:,}", ""])
    out += _table(["day", "detector", "cond.", "precision", "recall [95% CI]", "F1", "FPR [95% CI]", "TP", "FN", "FP",
                   "note"], rows)
    out.append("")
    return out


def not_completed_section(data_dir: str | Path, detectors: list[Detector]) -> list[str]:
    """Every A4 run with no result, or with a day missing, and why."""
    rows = []
    for d in detectors:
        for day, why in ((d.info.get("header") or {}).get("incomplete_days") or {}).items():
            rows.append([d.name, d.condition, day, NOT_COMPLETED,
                         f"{why.get('attempts', '?')} attempt(s); {why.get('reason', '')}".strip()])
    for label, condition, path in expected_outputs(data_dir):
        if not path.exists():
            rows.append([label, condition, "all", "no output", f"`{path.name}` does not exist"])
    if not rows:
        return []
    out = ["## Runs not completed", "",
           (f"The rows of these runs are left empty above ({INCOMPLETE_MARK}) or are missing; nothing was put in "
            "their place. A Suricata day is quarantined after three attempts (STATUS.md, partial-...-DO-NOT-USE "
            "folders)."), ""]
    out += _table(["detector", "cond.", "day", "status", "details"], rows)
    out.append("")
    return out


def render_summary(data_dir: str | Path, freeze: dict) -> str:
    windows = load_windows(data_dir)
    detectors = load_detectors(data_dir)
    counts = Counter((w.day, w.label) for w in windows.values())
    label_counts = Counter(w.label for w in windows.values())
    empty_counts = Counter(w.label for w in windows.values() if w.empty)
    lines = ["# Phase 5C A4: CIC-IDS2017 test part, conditions T and R", "",
             (f"Generated {_now()} by `python -m ptyxiaki.eval.cicids2017_a4 summary`. Spec "
              "`docs/specs/phase-5c-cicids2017.md` (C7-C11, amendments of 2026-11-22 and 2026-11-22 (b)); "
              "tag `prereg-cicids2017`. Freeze list `experiments/cicids2017/freeze.json`, SHA-256 "
              f"`{FROZEN_FREEZE_SHA256}`, checked before every run and before this summary."), "",
             ("Scored windows of the test part (OUT_OF_SCOPE never scored): "
              + ", ".join(f"{k} {v:,}" for k, v in sorted(label_counts.items())) + ". Per day: "
              + "; ".join(f"{day} " + ", ".join(f"{lab} {counts[(day, lab)]:,}" for lab in SCORED if counts[(day, lab)])
                          for day in TEST_DAYS) + "."), "",
             ("T = the lab exactly as frozen (rule defaults, `config/hybrid-zones.json`, the 5A models, the lab "
              "`local.rules`); R = recalibrated on the calibration part (A3). The prompt is v2 in both; the LLM gets "
              "no CIC-specific knowledge. Suricata ET Open without local rules is the same run in both conditions. "
              "Every detector is scored through the same evaluation filter with the `cicids2017` site profile "
              "(protected hosts 192.168.10.3, .50, .51; no whitelist). Intervals are Wilson 95%."), ""]
    if not detectors:
        return "\n".join(lines + ["No run yet.", ""])
    main = [d for d in detectors if not d.info.get("ablation")]
    ordered = sorted(detectors, key=lambda d: (d.name, d.condition))
    incomplete_note = (f"{INCOMPLETE_MARK} Empty: the run of " + "; ".join(
        f"{d.name} {d.condition} on {', '.join(missing_days(d))}" for d in ordered if missing_days(d))
        + f" was {NOT_COMPLETED} (section \"Runs not completed\"); the days it covers are in \"T1 per day\".")

    def section(title: str, keep, note: str) -> list[str]:
        out = [f"## {title}", "", note, ""]
        rows = []
        for d in ordered:
            if missing_days(d):
                rows.append([f"{d.name} {INCOMPLETE_MARK}", d.condition, *["–"] * 7])
                continue
            b = binary(windows, d.preds, keep)
            rows.append([d.name, d.condition, _p(b["precision"]), f"{_p(b['recall'])} {_ci(b['recall_ci'])}",
                         _p(b["f1"]), f"{_p(b['fpr'])} {_ci(b['fpr_ci'])}", f"{b['tp']:,}", f"{b['fn']:,}",
                         f"{b['fp']:,}"])
        out += ["### T1: binary (attack vs BENIGN)", ""]
        out += _table(["detector", "cond.", "precision", "recall [95% CI]", "F1", "FPR [95% CI]", "TP", "FN", "FP"],
                      rows)
        out += ["", "### T2: per class (recall [95% CI] / precision)", ""]
        rows = []
        for d in ordered:
            if missing_days(d):
                rows.append([f"{d.name} {INCOMPLETE_MARK}", d.condition, "–", "–", "–", "–"])
                continue
            m, y_true, y_pred = multiclass(windows, d.preds, keep)
            cells = []
            for cls in ("SSH_BRUTEFORCE", "HTTP_FLOOD", "PORT_SCAN"):
                support = m.support[cls]
                hits = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t == cls and p == cls)
                cells.append(f"{_p(m.recall[cls])} {_ci(wilson_interval(hits, support))} / {_p(m.precision[cls])}"
                             if support else "–")
            other = sum(1 for p in y_pred if p not in CLASSES)
            rows.append([d.name, d.condition, *cells, f"{other:,}"])
        out += _table(["detector", "cond.", "SSH_BRUTEFORCE", "HTTP_FLOOD", "PORT_SCAN",
                       "windows called ATTACK_OTHER (Suricata)"], rows)
        out.append("")
        if any(missing_days(d) for d in ordered):
            out += [incomplete_note, ""]
        return out

    lines += section("Main tables (labels as they are)", lambda w: True,
                     "Every scored test window, labels as labelled (C6 main).")
    lines += per_day_section(windows, ordered)
    lines += ["## T3: FPR per source group", ""]
    groups = sorted({w.group for w in windows.values()})
    rows = []
    for d in ordered:
        if missing_days(d):
            rows.append([f"{d.name} {INCOMPLETE_MARK}", d.condition, *["–"] * len(groups)])
            continue
        cells = []
        for g in groups:
            b = binary(windows, d.preds, lambda w, g=g: w.group == g)
            cells.append(f"{_p(b['fpr'])} ({b['fp']:,}/{b['fp'] + b['tn']:,})" if b["fp"] + b["tn"] else "–")
        rows.append([d.name, d.condition, *cells])
    lines += _table(["detector", "cond.", *groups], rows)
    lines.append("")

    lines += ["## T4: episodes (test part), time to first detection", "",
              ("Each in-scope episode of the amended manifests, clipped to the test part lines it overlaps (SSH-Patator "
               "and DDoS LOIT: their second half; the port-scan runs 2, 4, 6, 9; GoldenEye). Windows: test windows of "
               "the episode's source and class that overlap it. TTD = the first window_end predicted as the class, "
               "minus the clipped start (traffic time); cells are `TTD s (detected/windows)`, `missed` if none."), ""]
    episodes = episodes_of_test(data_dir)
    offset_hours = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))["offset_hours"] if episodes else 0
    by_src: dict[tuple, list[tuple]] = defaultdict(list)
    for k, w in windows.items():
        if w.label != BENIGN:
            by_src[(k[2], w.label)].append((w.ts, w.end, k))
    rows = []
    for day, name, ep, lo, hi in episodes:
        members = [k for ts, end, k in by_src.get((ep.src_ip, ep.attack_type), []) if ts < hi and end > lo]
        if not members:
            continue
        cells = []
        for d in main:
            if day in missing_days(d):
                cells.append(f"– ({INCOMPLETE_MARK})")
                continue
            hits = [windows[k].end for k in members if d.preds.get(k) == ep.attack_type]
            cells.append(f"{min(hits) - lo:.0f} ({len(hits)}/{len(members)})" if hits else f"missed (0/{len(members)})")
        rows.append([day, name or ep.attack_type, ep.attack_type, time.strftime("%H:%M:%S", time.gmtime(lo + offset_hours * 3600)),
                     f"{hi - lo:.0f}", len(members), *cells])
    lines += _table(["day", "episode", "class", "start (local)", "length s", "windows",
                     *[f"{d.name} {d.condition}" for d in main]], rows)
    lines.append("")

    lines += section(("C6 sensitivity (pre-registered, amendment decision 6): without the attack windows that "
                      "`window_is_empty` marks"), lambda w: not w.empty,
                     ("Left out: " + ", ".join(f"{k} {v:,}" for k, v in sorted(empty_counts.items()))
                      + " test windows (an attack label with none of that attack's traffic in the window). BENIGN "
                      "windows unchanged, so FPR is the same as in the main table."))

    lines += ["## Cost per window", ""]
    rows = []
    for d in main:
        footer, _header = d.info.get("footer") or {}, d.info.get("header") or {}
        if d.name == "rules":
            ms = footer.get("ms") or {}
            rows.append([d.name, d.condition, (f"{ms.get('mean', 0):.3f} ms mean, p95 {ms.get('p95', 0):.3f} ms "
                                              f"(engine + filter, {ms.get('n', 0):,} windows)")])
        elif d.name in ("Random Forest", "XGBoost"):
            ms = footer.get("ms_single_window") or {}
            rows.append([d.name, d.condition, (f"{ms.get('mean', 0):.2f} ms mean, p95 {ms.get('p95', 0):.2f} ms "
                                              f"(one window at a time, first {ms.get('n', 0):,} windows); batch run "
                                              f"{footer.get('seconds', 0):,} s for {footer.get('records', 0):,}")])
        elif d.name.startswith("Suricata"):
            variant = (d.info.get("header") or {}).get("variant")
            seconds = packets = 0
            vms = set()
            for day in TEST_DAYS:
                base = out_dir(data_dir) / "suricata" / str(variant)
                try:
                    vms.add(json.loads((base / f"{day}.run.json").read_text(encoding="utf-8")).get(
                        "defender_vm", "4 vCPU / 3072 MB"))
                except (OSError, ValueError):
                    pass
                try:
                    start = parse_iso((base / f"{day}.started.txt").read_text().strip())
                    end = parse_iso((base / f"{day}.ended.txt").read_text().strip())
                    seconds += end - start
                    summary = json.loads((base / f"{day}.run.json").read_text(encoding="utf-8"))["summary"]
                    packets += int(summary.split(" packets")[0].rsplit(" ", 1)[-1])
                except (OSError, ValueError, KeyError, IndexError, TypeError):
                    pass
            rows.append([d.name, d.condition,
                         ((f"{INCOMPLETE_MARK} {', '.join(missing_days(d))} {NOT_COMPLETED}; " if missing_days(d) else "")
                          + f"offline on the {'three ' if not missing_days(d) else ''}whole PCAPs (every window, not "
                          f"only the test part): {packets:,} "
                          f"packets in {seconds / 60:.0f} min of wall time on the Defender ({', '.join(sorted(vms))}, "
                          f"rules loaded once per day, chunks streamed from the host), "
                          + ("" if missing_days(d) else
                             f"{1000 * seconds / len(windows):.2f} ms per scored test window as an upper bound"))])
        elif d.name.startswith("hybrid"):
            llm = [row for row in d.info["rows"] if row.get("llm") is not None and not row.get("transient_error")]
            lat = _ms_stats([float(row["llm"]["latency_ms"]) for row in llm if row["llm"].get("latency_ms")])
            routes = Counter(row.get("route") for row in d.info["rows"])
            rows.append([d.name, d.condition,
                         (f"{len(llm):,} LLM calls for {len(windows):,} windows ({100 * len(llm) / len(windows):.2f}%); "
                         f"latency mean {lat.get('mean', 0) / 1000:.1f} s, p95 {lat.get('p95', 0) / 1000:.1f} s; "
                         f"routes written {dict(sorted(routes.items()))}; uncovered "
                         f"{sum(1 for row in d.info['rows'] if row.get('uncovered')):,}; "
                         f"parse failures {sum(1 for row in llm if row.get('parse_ok') is False):,}")])
    lines += _table(["detector", "cond.", "cost"], rows)
    lines.append("")

    lines += not_completed_section(data_dir, detectors)
    lines += ["## Runs and files", ""]
    rows = []
    for d in main:
        extra = ""
        if d.name.startswith("hybrid"):
            runs = d.info["runs"]
            check = hybrid_file_check(data_dir, d.condition, d.info["rows"], freeze)
            extra = (f"{len(runs)} run line(s), continuations {sum(1 for r in runs if r.get('continuation'))}; "
                     f"finished {'yes' if d.info['done'] else 'NO'}; re-routing check "
                     f"{'passes' if check['ok'] else 'FAILS'} {json.dumps(check)}")
        elif d.name.startswith("Suricata"):
            extra = json.dumps((d.info.get("footer") or {}).get("counts", {}))
            if missing_days(d):
                extra = f"{INCOMPLETE_MARK} {', '.join(missing_days(d))} {NOT_COMPLETED}; " + extra
        rows.append([d.name, d.condition, f"`{Path(d.info['path']).name}`", f"`{d.info['sha256']}`", extra])
    lines += _table(["detector", "cond.", "file (data drive, `a4/`)", "SHA-256", "notes"], rows)
    lines += ["", "Frozen inputs (`freeze.json`):", ""]
    lines += _table(["name", "path", "SHA-256"], [[n, f"`{e['path']}`", f"`{e['sha256']}`"]
                                                   for n, e in freeze["files"].items()])
    lines += _table(["value", "frozen"], [[n, f"`{v}`"] for n, v in freeze.get("values", {}).items()]) \
        if freeze.get("values") else []
    lines.append("")
    return "\n".join(lines) + "\n"


def cmd_summary(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.rescore:
        raise OutputExists(f"error: {out} exists; --rescore rebuilds it from the saved runs")
    freeze = check_freeze(args.data_dir)
    text = render_summary(args.data_dir, freeze)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out}", file=sys.stderr)
    return 0


FREEZE_VALUES = {
    "prompt_hash_v2": "ecb3d765b24626c5f18737cb13fd3b2560b03f6608b513e521c9eb5761de1be1",
    "ollama_gemma3_4b_digest": "68ceab7e468a31c988b44d5a4984a0e21f58c4f7158c6ce29c1804babac38df7",
    "suricata": "8.0.3 on the Defender, as in 3B/4A",
    "et_open_rules_sha256": "abf634328488c2e107020c237012aecd7e80f696250a06011376a1a2736d692a",
    "pcap_sha256_tuesday": "080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57",
    "pcap_sha256_wednesday": "cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186",
    "pcap_sha256_friday": "beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0",
    "llm_cap_per_condition": str(LLM_CAP),
}


def cmd_freeze_write(args: argparse.Namespace) -> int:
    """Write the freeze list once, before the tag; refuses to overwrite it."""
    refuse_existing(FREEZE_FILE)
    files = {name: {"path": path, "sha256": sha256_file(resolve(path, args.data_dir))}
             for name, path in freeze_entries(args.data_dir).items()}
    document = {"version": 1, "phase": "5C", "tag": "prereg-cicids2017", "written": _now(),
                "note": ("Every file and value A4 uses (C9). `data:` paths are on the data drive "
                         "(E:/ptyxiaki-data/cicids2017). The manifests hold the part lines (C8)."),
                "files": files, "values": FREEZE_VALUES}
    FREEZE_FILE.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {FREEZE_FILE}, SHA-256 {sha256_file(FREEZE_FILE)}", file=sys.stderr)
    return 0


def cmd_freeze_check(args: argparse.Namespace) -> int:
    freeze = check_freeze(args.data_dir)
    print(f"freeze list {FROZEN_FREEZE_SHA256[:12]}: {len(freeze['files'])} files match", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval.cicids2017_a4")
    sub = parser.add_subparsers(dest="step", required=True)
    commands = {"freeze-write": cmd_freeze_write, "freeze-check": cmd_freeze_check, "rules": cmd_rules, "ml": cmd_ml, "suricata": cmd_suricata,
                "hybrid": cmd_hybrid, "summary": cmd_summary}
    for name, func in commands.items():
        step = sub.add_parser(name)
        step.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
        if name in ("rules", "ml", "hybrid"):
            step.add_argument("--condition", choices=CONDITIONS, required=True)
        if name == "suricata":
            step.add_argument("--variant", choices=tuple(SURICATA_VARIANTS), required=True)
            step.add_argument("--incomplete-day", action="append", choices=TEST_DAYS,
                              help="a day quarantined after its last attempt (needs <day>.incomplete.json)")
        if name == "summary":
            step.add_argument("--out", default=str(SUMMARY))
            step.add_argument("--rescore", action="store_true")
        step.set_defaults(func=func)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
