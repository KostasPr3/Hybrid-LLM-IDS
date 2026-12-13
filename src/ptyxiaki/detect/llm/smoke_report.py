"""Summary of a smoke predictions file (A3/A5, prompt iterations).

    python scripts/eval/smoke_report.py experiments/llm/smoke.ollama.gemma3-4b.predictions.jsonl
    python scripts/eval/smoke_report.py FILE --scale 1950     # Gemini: cost of 1950 such records

Prints Markdown: load and latency (the first call of each run apart from the
warm ones), `parse_ok`, truncations, token counts (and Ollama's
`prompt_eval_count` against `num_ctx`), the Gemini cost at the prices given,
and a sanity matrix of "true" label x prediction, raw and after the D10
filter.

The calibration records carry no per-window label, so the "true" label is a
heuristic: the attacker .10 gets the label of its run (`RUN_LABELS`), the
Victim .20 and every record of a benign run get BENIGN. Windows before the
attack starts or after it ends are therefore counted wrongly. The matrix is a
sanity check of a prompt on calibration data, never a metric.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from ptyxiaki.detect.llm import BENIGN, LABELS
from ptyxiaki.detect.llm.detector import decision_alert
from ptyxiaki.detect.llm.offline import is_transient, latest_rows, read_predictions
from ptyxiaki.detect.llm.worker import percentile
from ptyxiaki.eval.jsonlio import read_jsonl
from ptyxiaki.eval.rule_baseline import evaluation_filter

#: The label of each calibration run's attacker windows (file stem).
RUN_LABELS = {
    "baseline": BENIGN,
    "port_scan": "PORT_SCAN",
    "syn_flood": "SYN_FLOOD",
    "udp_flood": "UDP_FLOOD",
    "icmp_flood": "ICMP_FLOOD",
    "benign_web_light": BENIGN,
    "benign_web_busy": BENIGN,
    "benign_ssh": BENIGN,
    "http_flood_20": "HTTP_FLOOD",
    "http_flood_50": "HTTP_FLOOD",
    "http_flood_200": "HTTP_FLOOD",
    "ssh_bruteforce_t1": "SSH_BRUTEFORCE",
    "ssh_bruteforce_t4": "SSH_BRUTEFORCE",
    "syn_flood_22": "SYN_FLOOD",
    "syn_flood_80": "SYN_FLOOD",
}

ATTACKER = "192.168.56.10"
VICTIM = "192.168.56.20"
VICTIM_TRUE = "BENIGN (.20)"
PARSE_FAIL = "PARSE_FAIL"

#: Gemini 3.8 Flash Standard prices, USD per 1M tokens, introductory until 2026-12-31
#: (ai.google.dev/gemini-api/docs/pricing, read 2026-10-19); they double on 2027-01-01.
#: Output includes thought tokens.
PRICE_INPUT = 0.75
PRICE_OUTPUT = 3.75
PRICE_CACHED = 0.075


def true_label(row: dict) -> str:
    """The heuristic "true" label of a smoke row (module docstring)."""
    source = row.get("smoke_source", "")
    stem = source.rsplit(":", 1)[0].rsplit("/", 1)[-1].removesuffix(".jsonl")
    if stem not in RUN_LABELS:
        raise ValueError(f"no run label for smoke source {source!r}")
    if row.get("src_ip") == VICTIM:
        return VICTIM_TRUE
    return RUN_LABELS[stem] if row.get("src_ip") == ATTACKER else BENIGN


def predicted(row: dict) -> str:
    return row["label_pred"] if row.get("parse_ok") else PARSE_FAIL


def after_filter(rows: Sequence[dict]) -> tuple[list[str], Counter]:
    """Each row's prediction after the D10 evaluation filter (a dropped alert reads BENIGN), and its stats."""
    alert_filter = evaluation_filter()
    out: list[str] = []
    for row in rows:
        label = predicted(row)
        if label in (BENIGN, PARSE_FAIL):
            out.append(label)
            continue
        alert = decision_alert(row, label, row.get("confidence") or 0.0, row.get("reason") or "")
        out.append(label if alert_filter.apply([alert]) else BENIGN)
    return out, alert_filter.stats


def split_first_calls(lines: list[dict]) -> tuple[list[dict], list[dict]]:
    """The predictions file's rows split into (first decided row after each `run` line, the others)."""
    first: list[dict] = []
    rest: list[dict] = []
    waiting = False
    for line in lines:
        if line.get("header") is True:
            continue
        if line.get("run") is True:
            waiting = True
        elif waiting and not line.get("skipped_filtered"):
            first.append(line)
            waiting = False
        else:
            rest.append(line)
    return first, rest


def _stat(values: list[float]) -> str:
    if not values:
        return "n/a"
    ordered = sorted(values)
    return f"min {ordered[0]:g}, median {ordered[len(ordered) // 2]:g}, max {ordered[-1]:g}, sum {sum(ordered):g}"


def matrix(trues: list[str], preds: list[str]) -> list[str]:
    """A Markdown table of true label x prediction."""
    order = [*LABELS, PARSE_FAIL]
    rows = [label for label in (*LABELS[:1], VICTIM_TRUE, *LABELS[1:]) if label in trues]
    columns = [label for label in order if label in preds]
    counts = Counter(zip(trues, preds, strict=True))
    lines = ["| true \\ pred | " + " | ".join(columns) + " |", "|---" * (len(columns) + 1) + "|"]
    for true in rows:
        cells = [str(counts[(true, pred)]) if counts[(true, pred)] else "." for pred in columns]
        lines.append(f"| {true} | " + " | ".join(cells) + " |")
    return lines


def report(path: str | Path, scale: int | None = None, prices: tuple[float, float, float] | None = None) -> str:
    header, runs, rows_all = read_predictions(path)
    first, rest = split_first_calls(list(read_jsonl(str(path))))

    rows = [row for row in latest_rows(rows_all) if not row.get("skipped_filtered")]
    decided = [row for row in rows if not is_transient(row)]
    options = header.get("options", {})
    out = [f"### {Path(path).name}", ""]
    out.append(f"- model `{header.get('model')}` ({header.get('backend')}), prompt `{header.get('prompt_version')}` "
               f"`{str(header.get('prompt_hash', ''))[:12]}`, code `{str(header.get('code_commit', ''))[:7]}`")
    out.append(f"- input: {header.get('input')}; options: `{options}`")
    loads = [run.get("load_ms") for run in runs]
    out.append("- load_ms (warm-up) per run: " + ", ".join("n/a" if v is None else f"{v:.0f}" for v in loads))

    warm = [row["latency_ms"] for row in rest
            if not is_transient(row) and not row.get("skipped_filtered") and row.get("latency_ms") is not None]
    for row in first:
        load = row.get("usage", {}).get("load_ms")
        out.append(f"- first call: latency {row['latency_ms']:.0f} ms"
                   + ("" if load is None else f", of which Ollama load_ms {load:.0f}"))
    p50, p95 = percentile(warm, 50), percentile(warm, 95)
    out.append(f"- warm latency (n={len(warm)}): p50 {p50:.0f} ms, p95 {p95:.0f} ms" if warm
               else "- warm latency: n/a")
    ok = sum(1 for row in decided if row.get("parse_ok"))
    errors = Counter((row.get("error") or "").split(":")[0] for row in decided if row.get("error"))
    out.append(f"- parse_ok {ok}/{len(decided)}" + (f" ({ok / len(decided):.3f})" if decided else "")
               + f"; errors: {dict(errors) or 'none'}; transient: {len(rows) - len(decided)}")
    out.append(f"- reason_truncated: {sum(1 for row in decided if row.get('reason_truncated'))}")

    usage = [row.get("usage") or {} for row in decided]
    if header.get("backend") == "ollama":
        prompt_tokens = [u["prompt_eval_count"] for u in usage if isinstance(u.get("prompt_eval_count"), int)]
        out.append(f"- prompt_eval_count: {_stat(prompt_tokens)}")
        num_ctx = options.get("num_ctx")
        if prompt_tokens and num_ctx:
            out.append(f"- prompt_eval_count / num_ctx: max {max(prompt_tokens)}/{num_ctx} "
                       f"= {max(prompt_tokens) / num_ctx:.1%}")
        out.append(f"- eval_count: {_stat([u['eval_count'] for u in usage if isinstance(u.get('eval_count'), int)])}"
                   f" (num_predict {options.get('num_predict')})")
    else:
        sent = Counter(str((row.get("options") or {}).get("thinking_config")) for row in decided)
        out.append(f"- thinking_config: header `{options.get('thinking_config')}`, rows {dict(sent)}")
        out.extend(_gemini_lines(usage, len(decided), scale, prices or (PRICE_INPUT, PRICE_OUTPUT, PRICE_CACHED)))

    trues = [true_label(row) for row in decided]
    raw = [predicted(row) for row in decided]
    filtered, stats = after_filter(decided)
    false_alerts = [(true, pred) for true, pred in zip(trues, filtered, strict=True)
                    if true in (BENIGN, VICTIM_TRUE) and pred not in (BENIGN, PARSE_FAIL)]
    out.append(f"- after the D10 filter: {len(false_alerts)} alerts on BENIGN windows "
               f"({sum(1 for true, _ in false_alerts if true == VICTIM_TRUE)} from the Victim .20); "
               f"dropped as protected-host replies {stats['alerts_protected']}, below the confidence floor "
               f"{stats['alerts_suppressed']}")
    out += ["", "Sanity matrix, raw predictions (heuristic true label, not a metric):", "", *matrix(trues, raw)]
    out += ["", "After the D10 filter (a dropped alert reads BENIGN):", "", *matrix(trues, filtered), ""]
    return "\n".join(out)


def _gemini_lines(usage: list[dict], n: int, scale: int | None, prices: tuple[float, float, float]) -> list[str]:
    price_in, price_out, price_cached = prices

    def total(key: str) -> int:
        return sum(u.get(key) or 0 for u in usage)

    prompt, cached = total("promptTokenCount"), total("cachedContentTokenCount")
    candidates, thoughts = total("candidatesTokenCount"), total("thoughtsTokenCount")
    cost = ((prompt - cached) * price_in + cached * price_cached + (candidates + thoughts) * price_out) / 1e6
    lines = [
        f"- promptTokenCount: {_stat([u['promptTokenCount'] for u in usage if u.get('promptTokenCount')])}",
        f"- candidatesTokenCount: {_stat([u['candidatesTokenCount'] for u in usage if u.get('candidatesTokenCount')])}",
        (f"- thoughtsTokenCount: {thoughts} (reported in {sum(1 for u in usage if u.get('thoughtsTokenCount'))}"
         f"/{n} rows)"),
        (f"- cachedContentTokenCount: {cached} (reported in "
         f"{sum(1 for u in usage if u.get('cachedContentTokenCount'))}/{n} rows)"),
        (f"- finishReason: {dict(Counter(u.get('finishReason') for u in usage))}; modelVersion: "
         f"{dict(Counter(u.get('modelVersion') for u in usage))}"),
        (f"- cost at ${price_in}/{price_out}/{price_cached} per 1M input/output/cached tokens: "
         f"${cost:.4f} for {n} records (${cost / n:.5f} each)") if n else "- cost: n/a",
    ]
    if scale and n:
        per_record_prompt = prompt / n
        all_cached = (per_record_prompt * price_cached + (candidates + thoughts) / n * price_out) / 1e6
        lines.append(f"- {scale} records: ${cost / n * scale:.2f} as measured; ${all_cached * scale:.2f} if the "
                     "whole prompt were a cache hit (a lower bound)")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="smoke_report", description=__doc__.split("\n\n")[0])
    parser.add_argument("predictions", nargs="+", help="smoke predictions JSONL file(s)")
    parser.add_argument("--scale", type=int, help="Gemini: also give the cost of this many records")
    parser.add_argument("--price-input", type=float, default=PRICE_INPUT, help="USD per 1M input tokens")
    parser.add_argument("--price-output", type=float, default=PRICE_OUTPUT,
                        help="USD per 1M output tokens (thoughts included)")
    parser.add_argument("--price-cached", type=float, default=PRICE_CACHED, help="USD per 1M cached input tokens")
    args = parser.parse_args(argv)
    # The filter logs every protected-host drop at WARNING; the report counts them instead.
    logging.basicConfig(stream=sys.stderr, level=logging.ERROR)
    try:
        for path in args.predictions:
            print(report(path, args.scale, (args.price_input, args.price_output, args.price_cached)))
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
