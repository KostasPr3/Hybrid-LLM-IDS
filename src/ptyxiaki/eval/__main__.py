"""Phase 2D evaluation CLIs, grouped under `python -m ptyxiaki.eval`.

    python -m ptyxiaki.eval label   RECORDS.jsonl MANIFEST.jsonl [-o OUT] [--parquet OUT.parquet]
    python -m ptyxiaki.eval parquet LABELLED.jsonl -o OUT.parquet
    python -m ptyxiaki.eval report  LABELLED.jsonl [-o REPORT.md] [--manifest M.jsonl] [--predictions P.jsonl]
    python -m ptyxiaki.eval check-run PREDICTIONS.jsonl [--labelled LABELLED.jsonl]
    python -m ptyxiaki.eval compare [-o experiments/evaluation-3b-summary.md]
    python -m ptyxiaki.eval compare-hybrid [-o experiments/evaluation-4a-dev-summary.md]
    python -m ptyxiaki.eval compare-eval03 [-o experiments/evaluation-4a-eval03-summary.md]
    python -m ptyxiaki.eval ml-dev [-o experiments/evaluation-5a-ml-dev.md]
    python -m ptyxiaki.eval ml-train [--out-dir experiments/ml] [--overwrite]
    python -m ptyxiaki.eval ml-report [-o experiments/evaluation-5a-ml-summary.md] [--rescore]
    python -m ptyxiaki.eval t8 --hybrid-log H.jsonl --mitigation-log M.jsonl --manifest MAN.jsonl [--run-log RUN.txt]
    python -m ptyxiaki.eval cicids-a2 scan|truth|label|report [--data-dir D] [--day DAY]

`label` fills each record's `label` from the manifest and prints the label
histogram to stderr (spec R4). `parquet` exports a labelled JSONL to Parquet
(R8). `report` runs the rule baseline over a labelled capture and prints the
confusion matrix, per-class P/R/F1 and FPR by source as Markdown (R7); the
numbers go into `experiments/evaluation-rules-2d-<date>.md`. With the capture's
manifest (found next to the labelled file, or `--manifest`), it adds the
"Episodes" table: time to first detection per episode (3A spec D11). With
`--predictions` it scores an LLM predictions file (3A spec D12) instead of the
rules, through the same evaluation filter.

`check-run` is the Phase 3B E2 check of one LLM predictions file (complete,
no transient or http_400 rows, frozen prompt, same options throughout,
committed); exit 1 if it fails. `compare` builds the 3B comparison tables
T1-T5 (spec E4) for the rules, the LLM runs and Suricata, and refuses any LLM
run that fails E2 (exit 2). `compare-hybrid` is Phase 4A A3: the hybrid on
eval-01/02 as the development set, with the H8 check (`eval.hybrid_compare`).
`compare-eval03` is Phase 4A A6: the eval-03 summary (`eval.eval03_summary`).
`ml-dev` is Phase 5A A2: the ML baseline's leave-one-capture-out check on
eval-01/02 (`eval.ml_report`); `ml-train` trains the two final models on
eval-01 + eval-02 and writes them with their hashes (spec M8); `ml-report` is
Phase 5A A4: the one eval-03 run of the frozen models and its summary
(`eval.ml_eval03`).
`t8` is Phase 4A T8: the live hybrid of A7 from its logs (`eval.t8`).
`cicids-a2` is Phase 5C A2 (`eval.cicids2017_a2`): the CIC-IDS2017 PCAP scan, the ground truth and
manifests, the labels and the A2 note. `report --site NAME` uses a network profile (`eval.site`,
`config/sites/NAME.json`) for the filter's protected hosts and whitelist; without it, the lab.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections import Counter

from ptyxiaki.eval.episodes import episode_metrics, episodes_markdown
from ptyxiaki.eval.jsonlio import read_jsonl, write_jsonl
from ptyxiaki.eval.label import (
    label_histogram,
    label_records,
    load_manifest,
    load_parts,
)
from ptyxiaki.eval.metrics import (
    compute_metrics,
    false_positive_rate,
    predictions_from_alerts,
)
from ptyxiaki.eval.parquet import write_parquet
from ptyxiaki.eval.rule_baseline import evaluation_filter, run_rules


def _default_out(path: str, old: str, new: str) -> str:
    return path[: -len(old)] + new if path.endswith(old) else path + new


def cmd_label(args: argparse.Namespace) -> int:
    records = read_jsonl(args.records)
    episodes = load_manifest(args.manifest)
    parts = load_parts(args.manifest)
    labelled = label_records(records, episodes, parts)
    out = args.out or _default_out(args.records, ".jsonl", ".labelled.jsonl")
    write_jsonl(labelled, out)
    histogram = label_histogram(labelled)
    print(f"wrote {len(labelled)} records -> {out}", file=sys.stderr)
    print("label histogram:", file=sys.stderr)
    for label, count in sorted(histogram.items(), key=lambda item: (-item[1], str(item[0]))):
        print(f"  {label}: {count}", file=sys.stderr)
    if parts:
        print("part histogram:", file=sys.stderr)
        for part, count in sorted(Counter(record["part"] for record in labelled).items(), key=lambda kv: str(kv[0])):
            print(f"  {part}: {count}", file=sys.stderr)
    if args.parquet is not None:
        parquet_out = args.parquet or _default_out(out, ".jsonl", ".parquet")
        rows = write_parquet(labelled, parquet_out)
        print(f"wrote {rows} rows -> {parquet_out}", file=sys.stderr)
    return 0


def cmd_parquet(args: argparse.Namespace) -> int:
    records = read_jsonl(args.records)
    out = args.out or _default_out(args.records, ".jsonl", ".parquet")
    rows = write_parquet(records, out)
    print(f"wrote {rows} rows -> {out}", file=sys.stderr)
    return 0


def _source_group(src_ip: object, victim: str, client: str) -> str:
    if src_ip == client:
        return f"client {client}"
    if src_ip == victim:
        return f"victim {victim} (replies)"
    return f"other ({src_ip})"


def _fmt(value) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _manifest_path(args: argparse.Namespace) -> str | None:
    if args.manifest:
        return args.manifest
    guess = _default_out(args.labelled, ".labelled.jsonl", ".manifest.jsonl")
    return guess if guess != args.labelled and os.path.exists(guess) else None


def cmd_report(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.site import SiteError, load_site

    try:
        site = load_site(args.site)
    except SiteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sets = {"whitelist": site.whitelist, "protected_hosts": site.protected_hosts}
    records = read_jsonl(args.labelled)
    header: dict = {}
    if args.predictions:
        # Imported here, so the rule report does not depend on the LLM package.
        from ptyxiaki.detect.llm.detector import prediction_alerts
        from ptyxiaki.detect.llm.offline import (
            check_predictions_input,
            is_transient,
            latest_rows,
            read_predictions,
            record_key,
        )

        header, _, all_rows = read_predictions(args.predictions)
        rows = latest_rows(all_rows)
        problem = check_predictions_input(args.labelled, records, header, rows)
        if problem:
            print(f"error: {os.path.basename(args.predictions)} does not belong to "
                  f"{os.path.basename(args.labelled)}: {problem}", file=sys.stderr)
            return 2
        alerts = prediction_alerts(records, rows, evaluation_filter(**sets))
    else:
        rows = []
        alerts = run_rules(records, **sets)
    y_true, y_pred, multi = predictions_from_alerts(records, alerts)
    metrics = compute_metrics(y_true, y_pred, multi_alert_windows=multi)

    lines: list[str] = []
    if args.predictions:
        lines.append("# LLM evaluation (Phase 3, filtered like the rule baseline)")
        lines.append("")
        lines.append(f"Predictions: `{os.path.basename(args.predictions)}` | backend: {header.get('backend', '?')} | "
                     f"model: {header.get('model', '?')} | prompt_hash: `{header.get('prompt_hash', '?')}`")
        skipped = sum(1 for row in rows if row.get("skipped_filtered"))
        transient = sum(1 for row in rows if is_transient(row))
        failed = sum(1 for row in rows if not is_transient(row) and row.get("parse_ok") is False)
        predicted_keys = {record_key(row) for row in rows}
        missing = sum(1 for record in records if record_key(record) not in predicted_keys)
        lines.append("")
        lines.append(f"Records with a prediction: {len(rows)} | skipped (whitelisted source, never sent): {skipped} | "
                     f"parse failures (fail-open BENIGN): {failed} | transient errors (not decided): {transient}"
                     + (f" | no row yet: {missing}" if missing else ""))
        if transient or missing:
            lines.append("")
            lines.append(f"**Incomplete run: {transient + missing} records have no decision and count as BENIGN "
                         "below. Rerun the offline command to retry them before using these numbers.**")
    else:
        lines.append("# Rule-baseline evaluation (Phase 2D, R7)")
    lines.append("")
    lines.append(f"Records: {len(records)} | alerts raised: {len(alerts)} | "
                 f"windows with >1 alert: {metrics.multi_alert_windows} | accuracy: {_fmt(metrics.accuracy)}")
    lines.append("")
    if args.predictions:
        raw_alerts = prediction_alerts(records, rows, None)
        raw_true, raw_pred, _ = predictions_from_alerts(records, raw_alerts)
        raw = compute_metrics(raw_true, raw_pred)
        lines.append(f"Unfiltered (decisions before the alert filter): accuracy {_fmt(raw.accuracy)}, "
                     f"FPR {_fmt(raw.fpr)} ({raw.n_benign_fired}/{raw.n_benign}). Whitelisted sources were never "
                     "sent to the model, so their unfiltered decisions do not exist and count as BENIGN here.")
        lines.append("")
    lines.append("## Per-class precision / recall / F1")
    lines.append("")
    lines.append("| class | support | precision | recall | F1 |")
    lines.append("|---|---|---|---|---|")
    for name in metrics.classes:
        lines.append(f"| {name} | {metrics.support[name]} | {_fmt(metrics.precision[name])} | "
                     f"{_fmt(metrics.recall[name])} | {_fmt(metrics.f1[name])} |")
    lines.append("")
    lines.append("## Confusion matrix (rows = true, cols = predicted)")
    lines.append("")
    lines.append("| true \\ pred | " + " | ".join(metrics.classes) + " |")
    lines.append("|" + "---|" * (len(metrics.classes) + 1))
    for i, name in enumerate(metrics.classes):
        lines.append(f"| {name} | " + " | ".join(str(v) for v in metrics.confusion[i]) + " |")
    lines.append("")
    lines.append("## False-positive rate")
    lines.append("")
    lines.append(f"Overall FPR (benign windows that fired / all benign windows): "
                 f"{_fmt(metrics.fpr)} ({metrics.n_benign_fired}/{metrics.n_benign}).")
    lines.append("")
    lines.append("By source:")
    lines.append("")
    lines.append("| source | benign windows | fired | FPR |")
    lines.append("|---|---|---|---|")
    groups: dict[str, list[int]] = {}
    for index, record in enumerate(records):
        group = _source_group(record.get("src_ip"), args.victim, args.client)
        groups.setdefault(group, []).append(index)
    for group, indices in sorted(groups.items()):
        gt = [y_true[i] for i in indices]
        gp = [y_pred[i] for i in indices]
        n_benign = sum(1 for label in gt if label == "BENIGN")
        fired = sum(1 for t, p in zip(gt, gp) if t == "BENIGN" and p != "BENIGN")
        lines.append(f"| {group} | {n_benign} | {fired} | {_fmt(false_positive_rate(gt, gp))} |")
    lines.append("")
    if metrics.n_benign_fired:
        lines.append("## Benign windows that fired (threshold evidence, D7)")
        lines.append("")
        lines.append("| ts | src_ip | rule | attack_type | confidence |")
        lines.append("|---|---|---|---|---|")
        fired_keys = {
            (a.get("ts"), a.get("window_end"), a.get("src_ip")): a
            for a in alerts
        }
        for index, record in enumerate(records):
            if y_true[index] == "BENIGN" and y_pred[index] != "BENIGN":
                key = (record.get("ts"), record.get("window_end"), record.get("src_ip"))
                alert = fired_keys.get(key, {})
                lines.append(f"| {record.get('ts')} | {record.get('src_ip')} | {alert.get('rule', '?')} | "
                             f"{y_pred[index]} | {_fmt(alert.get('confidence'))} |")
        lines.append("")

    manifest = _manifest_path(args)
    if manifest:
        results = episode_metrics(load_manifest(manifest), records, y_pred)
        lines.extend(episodes_markdown(results))
    else:
        lines.append("_No manifest found: Episodes table skipped (pass --manifest)._")
        lines.append("")

    text = "\n".join(lines)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print(f"wrote report -> {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_check_run(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.completeness import check_run

    labelled = args.labelled or os.path.join(
        "data", "evaluation", os.path.basename(args.predictions).split(".", 1)[0] + ".labelled.jsonl")
    if not os.path.exists(labelled):
        print(f"error: labelled capture {labelled} not found (pass --labelled)", file=sys.stderr)
        return 2
    check = check_run(args.predictions, labelled, read_jsonl(labelled),
                      require_committed=not args.allow_uncommitted)
    print(json.dumps({"file": os.path.basename(args.predictions), **check.counts,
                      "e2": "pass" if check.ok else "FAIL"}))
    for problem in check.problems:
        print(f"  E2: {problem}", file=sys.stderr)
    return 0 if check.ok else 1


def _llm_spec(text: str) -> tuple[str, str]:
    name, sep, template = text.partition("=")
    if not sep or not name or "{capture}" not in template:
        raise argparse.ArgumentTypeError("expected NAME=PATH with {capture} in PATH")
    return name, template


def _suricata_spec(exclude_engine_events: bool):
    from ptyxiaki.eval.compare import SuricataRun

    def parse(text: str) -> SuricataRun:
        name, template = _llm_spec(text)
        return SuricataRun(name, template, exclude_engine_events)

    return parse


def cmd_compare(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.compare import (
        DEFAULT_CAPTURES,
        DEFAULT_LLM,
        DEFAULT_SENSITIVITY,
        DEFAULT_SURICATA,
        CompareError,
        build_report,
        write_report,
    )

    # The filter logs every protected/whitelisted alert it drops at WARNING; in a batch
    # comparison those are counted in the tables, so thousands of lines would only hide errors.
    # The post-hoc sensitivity analysis belongs to the default inputs; with other inputs only on request.
    if args.no_sensitivity:
        sensitivity = None
    elif args.sensitivity:
        sensitivity = tuple(args.sensitivity)
    else:
        sensitivity = DEFAULT_SENSITIVITY if not args.capture and not args.llm else None
    filter_logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = filter_logger.level
    filter_logger.setLevel(logging.ERROR)
    try:
        report = build_report(args.capture or DEFAULT_CAPTURES, args.llm or DEFAULT_LLM,
                              () if args.no_suricata else (args.suricata or DEFAULT_SURICATA),
                              args.victim, args.client, args.attacker,
                              require_committed=not args.allow_uncommitted, progress_log=args.progress_log,
                              sensitivity=sensitivity)
    except (CompareError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        filter_logger.setLevel(level)
    write_report(report, args.out)
    print(f"wrote comparison -> {args.out}", file=sys.stderr)
    return 0


def cmd_compare_hybrid(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.compare import CompareError
    from ptyxiaki.eval.hybrid_compare import build_dev_report, write_dev_report

    filter_logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = filter_logger.level
    filter_logger.setLevel(logging.ERROR)
    try:
        dev = build_dev_report(require_committed=not args.allow_uncommitted)
    except (CompareError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        filter_logger.setLevel(level)
    write_dev_report(dev, args.out)
    print(f"wrote hybrid development summary -> {args.out}", file=sys.stderr)
    return 0


def cmd_compare_eval03(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.compare import CompareError
    from ptyxiaki.eval.eval03_summary import build_eval03_report, write_eval03_report

    filter_logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = filter_logger.level
    filter_logger.setLevel(logging.ERROR)
    try:
        report = build_eval03_report(require_committed=not args.allow_uncommitted)
    except (CompareError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        filter_logger.setLevel(level)
    write_eval03_report(report, args.out)
    print(f"wrote eval-03 summary -> {args.out}", file=sys.stderr)
    return 0


def cmd_compare_eval04(args: argparse.Namespace) -> int:
    from ptyxiaki.eval import ml_baseline as ml
    from ptyxiaki.eval.compare import CompareError
    from ptyxiaki.eval.eval04_summary import build_eval04_report, write_eval04_report

    filter_logger = logging.getLogger("ptyxiaki.detect.rules.filters")
    level = filter_logger.level
    filter_logger.setLevel(logging.ERROR)
    try:
        report = build_eval04_report(require_committed=not args.allow_uncommitted)
    except (CompareError, ml.MlError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        filter_logger.setLevel(level)
    write_eval04_report(report, args.out)
    print(f"wrote eval-04 summary -> {args.out}", file=sys.stderr)
    return 0


def cmd_ml_dev(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.ml_report import write_dev_report

    write_dev_report(args.out)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


def cmd_ml_train(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.ml_baseline import MlError
    from ptyxiaki.eval.ml_report import train_final

    try:
        manifest = train_final(args.out_dir, overwrite=args.overwrite)
    except MlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for name, model in manifest["models"].items():
        print(f"{name}: {model['path']} sha256 {model['sha256']} ({model['bytes']} bytes, "
              f"{model['train_seconds']} s)", file=sys.stderr)
    return 0


def cmd_ml_report(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.ml_baseline import MlError
    from ptyxiaki.eval.ml_eval03 import write_summary

    try:
        write_summary(args.out, rescore=args.rescore)
    except MlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval", description="Phase 2D evaluation tools.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_label = sub.add_parser("label", help="fill record labels from a manifest")
    p_label.add_argument("records")
    p_label.add_argument("manifest")
    p_label.add_argument("-o", "--out", help="output JSONL (default: RECORDS with .labelled.jsonl)")
    p_label.add_argument("--parquet", nargs="?", const="", default=None,
                         help="also export Parquet (optional path; default: the output with .parquet)")
    p_label.set_defaults(func=cmd_label)

    p_parquet = sub.add_parser("parquet", help="export a labelled JSONL to Parquet")
    p_parquet.add_argument("records")
    p_parquet.add_argument("-o", "--out", help="output Parquet (default: RECORDS with .parquet)")
    p_parquet.set_defaults(func=cmd_parquet)

    p_report = sub.add_parser("report", help="rule-baseline confusion matrix / P-R-F1 / FPR")
    p_report.add_argument("labelled")
    p_report.add_argument("-o", "--out", help="write Markdown here (default: stdout)")
    p_report.add_argument("--victim", default="192.168.56.20")
    p_report.add_argument("--client", default="192.168.56.40")
    p_report.add_argument("--manifest", help="episode manifest (default: LABELLED with .manifest.jsonl, if it exists)")
    p_report.add_argument("--predictions", help="score this LLM predictions JSONL instead of the rules")
    p_report.add_argument("--site", default=None,
                          help="network profile (config/sites/NAME.json or a path) for the filter's protected "
                               "hosts and whitelist; default: the lab (Phase 5C spec C3)")
    p_report.set_defaults(func=cmd_report)

    p_check = sub.add_parser("check-run", help="Phase 3B E2 check of one LLM predictions file")
    p_check.add_argument("predictions")
    p_check.add_argument("--labelled", help="labelled capture (default: data/evaluation/<capture>.labelled.jsonl)")
    p_check.add_argument("--allow-uncommitted", action="store_true", help="skip the 'committed' part of E2")
    p_check.set_defaults(func=cmd_check_run)

    p_compare = sub.add_parser("compare", help="Phase 3B comparison tables T1-T5 (spec E4)")
    p_compare.add_argument("--capture", action="append",
                           help="labelled capture, repeatable (default: eval-01 and eval-02 under data/evaluation/)")
    p_compare.add_argument("--llm", action="append", type=_llm_spec, metavar="NAME=PATH",
                           help="LLM predictions, repeatable, {capture} in PATH (default: the three 3B runs)")
    p_compare.add_argument("--suricata", action="append", type=_suricata_spec(False), metavar="NAME=PATH",
                           help="Suricata row counting every alert, repeatable, eve.json or eve-alerts.json.gz with "
                                "{capture} in PATH (default: the three rows of DEFAULT_SURICATA)")
    p_compare.add_argument("--suricata-no-engine", action="append", type=_suricata_spec(True), dest="suricata",
                           metavar="NAME=PATH", help="as --suricata, engine/decoder events (\"SURICATA ...\") excluded")
    p_compare.add_argument("--no-suricata", action="store_true", help="leave Suricata out")
    p_compare.add_argument("-o", "--out", default="experiments/evaluation-3b-summary.md")
    p_compare.add_argument("--victim", default="192.168.56.20")
    p_compare.add_argument("--client", default="192.168.56.40")
    p_compare.add_argument("--attacker", default="192.168.56.10")
    p_compare.add_argument("--progress-log", default="experiments/llm/eval/logs/progress.txt",
                           help="run_llm_eval.sh progress log, for the wall-clock column of T5")
    p_compare.add_argument("--allow-uncommitted", action="store_true",
                           help="accept LLM runs that are not committed; the output is marked DRAFT")
    p_compare.add_argument("--sensitivity", nargs=3, metavar=("NAME", "PREDICTIONS", "SUBSET"),
                           help="post-hoc re-run of NAME's parse failures, {capture} in both paths "
                                "(default with the default inputs: the Gemini maxtok2048 re-run)")
    p_compare.add_argument("--no-sensitivity", action="store_true", help="leave the sensitivity analysis out")
    p_compare.set_defaults(func=cmd_compare)

    p_hybrid = sub.add_parser("compare-hybrid", help="Phase 4A A3: the hybrid on eval-01/02 (development set) and H8")
    p_hybrid.add_argument("-o", "--out", default="experiments/evaluation-4a-dev-summary.md")
    p_hybrid.add_argument("--allow-uncommitted", action="store_true",
                          help="accept uncommitted predictions files (a draft; not for the thesis)")
    p_hybrid.set_defaults(func=cmd_compare_hybrid)

    p_eval03 = sub.add_parser("compare-eval03", help="Phase 4A A6: the eval-03 summary (T1-T7, H8, determinism)")
    p_eval03.add_argument("-o", "--out", default="experiments/evaluation-4a-eval03-summary.md")
    p_eval03.add_argument("--allow-uncommitted", action="store_true",
                          help="accept uncommitted predictions files (a draft; not for the thesis)")
    p_eval03.set_defaults(func=cmd_compare_eval03)

    p_eval04 = sub.add_parser("compare-eval04", help="Phase 5D A5: the eval-04 summary (T1-T6, E1-E5)")
    p_eval04.add_argument("-o", "--out", default="experiments/evaluation-5d-eval04-summary.md")
    p_eval04.add_argument("--allow-uncommitted", action="store_true",
                          help="accept uncommitted predictions files (a draft; not for the thesis)")
    p_eval04.set_defaults(func=cmd_compare_eval04)

    p_ml_dev = sub.add_parser("ml-dev", help="Phase 5A A2: ML baseline, leave-one-capture-out on eval-01/02")
    p_ml_dev.add_argument("-o", "--out", default="experiments/evaluation-5a-ml-dev.md")
    p_ml_dev.set_defaults(func=cmd_ml_dev)

    p_ml_train = sub.add_parser("ml-train", help="Phase 5A M8: train the final models on eval-01 + eval-02")
    p_ml_train.add_argument("--out-dir", default="experiments/ml")
    p_ml_train.add_argument("--overwrite", action="store_true",
                            help="replace existing model files (after the freeze they are the frozen models)")
    p_ml_train.set_defaults(func=cmd_ml_train)

    p_ml_report = sub.add_parser("ml-report", help="Phase 5A A4: the one eval-03 run of the frozen ML models")
    p_ml_report.add_argument("-o", "--out", default="experiments/evaluation-5a-ml-summary.md")
    p_ml_report.add_argument("--rescore", action="store_true",
                             help="rebuild the summary from the committed predictions files, without predicting")
    p_ml_report.set_defaults(func=cmd_ml_report)

    from ptyxiaki.eval import t8 as t8_module

    p_t8 = sub.add_parser("t8", help="Phase 4A T8: the live hybrid (A7) from its hybrid and mitigation logs")
    t8_module.add_arguments(p_t8)
    p_t8.set_defaults(func=t8_module.run)

    from ptyxiaki.eval import cicids2017_a2

    p_cic = sub.add_parser("cicids-a2", help="Phase 5C A2: CIC-IDS2017 scan, ground truth, labels and the A2 note")
    cicids2017_a2.add_arguments(p_cic)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
