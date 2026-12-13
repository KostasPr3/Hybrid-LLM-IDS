"""Phase 5C acceptance A3: calibration of condition R on the calibration part only (spec C7, C8, amendment).

    python -m ptyxiaki.eval.cicids2017_calibrate measure [--data-dir D]     # rule metrics -> calibration-data.json
    python -m ptyxiaki.eval.cicids2017_calibrate train   [--data-dir D]     # RF and XGBoost of condition R
    python -m ptyxiaki.eval.cicids2017_calibrate report  [--data-dir D]     # experiments/cicids2017/calibration.md

Reads only the records whose `part` is `calibration` in `labelled-amended/` (the amended manifests); the
test part is never opened for anything but its record count. OUT_OF_SCOPE windows are left out, as in scoring.

- Rules (method of 2A.2 / 2C.1): per rule, the highest benign value (windows the evaluation filter lets
  alert: not a protected host, not whitelisted) against the lowest attack value of the rule's class. Where
  there is a gap, the proposal is its midpoint (for an integer metric, the integer above it that keeps the
  benign maximum below the threshold). Where there is none, or no attack window of the rule's class, the
  amendment of 2026-11-22 (b) sets R = the larger of the lab value and just over the benign maximum
  (`open_rule_threshold`); the report still lists the other options with their cost.
- Random Forest and XGBoost: `ml_baseline.make_model` (the 5A hyperparameters, unchanged), fitted on the
  calibration windows, without the attack windows that C6 marks empty (`cicids2017.window_is_empty`;
  amendment (b): wrong labels). The calibration part has only BENIGN, SSH_BRUTEFORCE, HTTP_FLOOD and PORT_SCAN, so the
  model is fitted on those and wrapped (`PaddedModel`) to give the seven `CLASSES` columns, the absent classes
  at probability 0. The model files stay on the data drive (C2); their SHA-256 is in the report.
- Hybrid zones (4A method): threshold = the rule's R threshold, confirm_max = 1.25 x threshold rounded up,
  escalate_min from 0.7 x threshold, with the windows each candidate bound puts in the zone.
- Suricata `local.rules`: the 3B E5b translation of each rule threshold (rate R/s over 2 s -> count 2R).
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import io
import json
import math
import pickle
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from ptyxiaki.detect.rules.base import record_window_seconds
from ptyxiaki.eval import CLASSES
from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.cicids2017_a2 import DEFAULT_DATA_DIR, OUT_DIR, PCAPS, SITE
from ptyxiaki.eval.cicids2017_amend import amended_labelled
from ptyxiaki.eval.padded_model import PaddedModel
from ptyxiaki.eval.site import load_site

CALIBRATION = "calibration"
SCORED = ("BENIGN", "SSH_BRUTEFORCE", "HTTP_FLOOD", "PORT_SCAN")
DATA_JSON = OUT_DIR / "calibration-data.json"
NOTE = OUT_DIR / "calibration.md"
MODEL_DIR_NAME = "models-r"
LOCAL_RULES = OUT_DIR / "local.rules"
TOP_BENIGN = 8
# The first loadable full-set training (C6-empty attack windows included), superseded by amendment (b); its files
# are in models-r-superseded-2026-11-22/ on the data drive. Errors on its own training windows (report of 205abc7).
PREVIOUS_R_MODELS = {
    "rf": {"sha256": "e1056da7c5141a4e68c9b407bd00e29df2492165402e029ef683a4e63e43d971",
           "errors": [["BENIGN", "PORT_SCAN", 7713], ["PORT_SCAN", "BENIGN", 1]]},
    "xgb": {"sha256": "dc3d13c6e68124f0b2551371aaeea7d6925e15d5e357549f240fba308cf26016",
            "errors": [["BENIGN", "PORT_SCAN", 8848]]},
}


# --- rule metrics -----------------------------------------------------------------------------------------

def _features(record: dict) -> dict:
    return record.get("features") or {}


def _rate(record: dict, value: float) -> float:
    seconds = record_window_seconds(record)
    return value / seconds if seconds > 0 else 0.0


@dataclass(frozen=True)
class RuleMetric:
    rule: str
    key: str  # the threshold key in the rule's DEFAULT_THRESHOLDS
    lab: float
    attack_type: str
    integer: bool
    description: str

    def value(self, record: dict) -> float:
        f = _features(record)
        if self.rule == "ssh_bruteforce":
            return float((f.get("recent_completed_conns_per_port") or {}).get("22", 0))
        if self.rule == "http_flood":
            return _rate(record, f.get("http_requests", 0))
        if self.rule == "port_scan":
            return float(f.get("unique_ports", 0))
        if self.rule == "syn_flood":
            return float(f.get("syn_count", 0))
        if self.rule == "udp_flood":
            return _rate(record, (f.get("protocol_counts") or {}).get("udp", 0))
        if self.rule == "icmp_flood":
            return _rate(record, (f.get("protocol_counts") or {}).get("icmp", 0))
        raise ValueError(self.rule)


RULES = (
    RuleMetric("ssh_bruteforce", "min_attempts", 9, "SSH_BRUTEFORCE", True,
               'recent_completed_conns_per_port["22"] (completed connections to 22 in the 60 s horizon)'),
    RuleMetric("http_flood", "min_http_rate", 78.0, "HTTP_FLOOD", False, "http_requests / window_seconds"),
    RuleMetric("port_scan", "min_unique_ports", 20, "PORT_SCAN", True, "unique_ports"),
    RuleMetric("syn_flood", "min_syn", 200, "SYN_FLOOD", True,
               "syn_count (and SYN/ACK >= 5, SYN per port >= 5, unchanged)"),
    RuleMetric("udp_flood", "min_udp_rate", 200.0, "UDP_FLOOD", False, "protocol_counts.udp / window_seconds"),
    RuleMetric("icmp_flood", "min_icmp_rate", 100.0, "ICMP_FLOOD", False, "protocol_counts.icmp / window_seconds"),
)


def iter_calibration(data_dir: str | Path):
    """(day, record) for every scored record of the calibration part."""
    for day in PCAPS:
        for record in cic.iter_jsonl(amended_labelled(data_dir, day)):
            if record.get("part") == CALIBRATION and record.get("label") in SCORED:
                yield day, record


def measure(data_dir: str | Path) -> dict:
    """Per rule: the value of every attack window of its class, and the benign values as a histogram."""
    site = load_site(SITE)
    silent = site.protected_hosts | site.whitelist
    benign: dict[str, Counter] = {m.rule: Counter() for m in RULES}
    benign_silent: dict[str, Counter] = {m.rule: Counter() for m in RULES}
    attack: dict[str, list] = defaultdict(list)
    top: dict[str, list] = {m.rule: [] for m in RULES}  # the highest benign windows that can alert, for the reader
    counts: Counter = Counter()
    for day, record in iter_calibration(data_dir):
        label = record["label"]
        counts[(day, label)] += 1
        for m in RULES:
            v = round(m.value(record), 3)
            if label == "BENIGN":
                quiet = record.get("src_ip") in silent
                (benign_silent if quiet else benign)[m.rule][v] += 1
                if not quiet and v > 0:
                    heapq.heappush(top[m.rule], (v, day, record["ts"], record.get("src_ip")))
                    if len(top[m.rule]) > TOP_BENIGN:
                        heapq.heappop(top[m.rule])
            elif label == m.attack_type:
                attack[m.rule].append([v, cic.window_is_empty(record), day, record["ts"]])
    return {"counts": [[d, lab, n] for (d, lab), n in sorted(counts.items())],
            "benign": {r: sorted(c.items()) for r, c in benign.items()},
            "benign_silent": {r: sorted(c.items()) for r, c in benign_silent.items()},
            "benign_top": {r: sorted(t, reverse=True) for r, t in top.items()},
            "attack": dict(attack)}


# --- thresholds -------------------------------------------------------------------------------------------

def gap_threshold(benign_max: float, attack_min: float, integer: bool) -> float | None:
    """The midpoint of the gap (benign_max, attack_min], or None without a gap. A rule fires at value >= t, so t
    must be > benign_max and <= attack_min."""
    if attack_min <= benign_max:
        return None
    mid = (benign_max + attack_min) / 2
    if integer:
        t = max(math.ceil(mid), math.floor(benign_max) + 1)
        return float(min(t, attack_min))
    return round(mid, 1)


def just_over_benign_max(benign_max: float, integer: bool) -> float:
    return float(math.floor(benign_max) + 1) if integer else round(benign_max + 0.1, 1)


def open_rule_threshold(row: dict) -> tuple[float, str]:
    """Amendment 2026-11-22 (b): a rule with no gap, or with no attack window of its class, takes the larger of
    the lab value and just over the benign maximum of the calibration part. Returns (threshold, which one)."""
    over = just_over_benign_max(row["benign_max"], row["integer"])
    if row["lab"] >= over:
        return float(row["lab"]), "lab value (condition T)"
    return over, "just over the benign maximum"


def _count_at_least(hist: list, t: float) -> int:
    return sum(n for v, n in hist if v >= t)


def rule_table(data: dict) -> list[dict]:
    out = []
    for m in RULES:
        hist = data["benign"][m.rule]
        bmax = max((v for v, _ in hist), default=0.0)
        values = sorted(v for v, *_ in data["attack"].get(m.rule, []))
        nonempty = sorted(v for v, empty, *_ in data["attack"].get(m.rule, []) if not empty)
        amin = values[0] if values else None
        amin_nonempty = nonempty[0] if nonempty else None
        row = {"rule": m.rule, "key": m.key, "lab": m.lab, "metric": m.description, "integer": m.integer,
               "benign_windows": sum(n for _, n in hist), "benign_max": bmax,
               "benign_at_or_over_lab": _count_at_least(hist, m.lab),
               "attack_windows": len(values), "attack_min": amin, "attack_min_c6_nonempty": amin_nonempty,
               "attack_under_lab": sum(1 for v in values if v < m.lab)}
        if values:
            row["attack_quantiles"] = {q: values[min(len(values) - 1, int(q / 100 * len(values)))]
                                       for q in (5, 10, 25, 50)}
            row["gap"] = amin > bmax
            row["proposal"] = gap_threshold(bmax, amin, m.integer)
            row["gap_c6_nonempty"] = amin_nonempty is not None and amin_nonempty > bmax
            if not row["gap"]:
                # Options for the user, not a choice: no false positive on calibration, or every attack window,
                # or every attack window with attack traffic (C6), or the lab value; each with its cost.
                cands = {"just over the benign maximum": just_over_benign_max(bmax, m.integer),
                         "lab value (condition T)": m.lab}
                if amin_nonempty is not None:
                    cands["lowest C6-non-empty attack window"] = amin_nonempty
                cands["lowest attack window"] = amin
                row["options"] = [{"name": k, "threshold": t, "benign_alerts": _count_at_least(hist, t),
                                   "attack_caught": sum(1 for v in values if v >= t),
                                   "attack_caught_c6_nonempty": sum(1 for v in nonempty if v >= t)}
                                  for k, t in cands.items()]
        else:
            # No attack window of the class: only the false-positive side can be measured.
            over = just_over_benign_max(bmax, m.integer)
            row["options"] = [{"name": "lab value (condition T)", "threshold": m.lab,
                               "benign_alerts": _count_at_least(hist, m.lab), "attack_caught": 0,
                               "attack_caught_c6_nonempty": 0},
                              {"name": "just over the benign maximum", "threshold": over,
                               "benign_alerts": _count_at_least(hist, over), "attack_caught": 0,
                               "attack_caught_c6_nonempty": 0}]
        out.append(row)
    return out


# --- zones (4A) ------------------------------------------------------------------------------------------

ZONE_RULES = ("ssh_bruteforce", "http_flood")


def zone_table(data: dict, rule: str, threshold: float, integer: bool) -> dict:
    hist = data["benign"][rule]
    values = [v for v, *_ in data["attack"].get(rule, [])]
    confirm_max = math.ceil(1.25 * threshold)
    rows = []
    for factor in (0.5, 0.6, 0.7, 0.8):
        lo = math.ceil(factor * threshold) if integer else round(factor * threshold, 1)
        rows.append({"escalate_min": lo, "factor": factor,
                     "benign_in_escalate": sum(n for v, n in hist if lo <= v < threshold),
                     "attack_in_escalate": sum(1 for v in values if lo <= v < threshold)})
    return {"rule": rule, "threshold": threshold, "confirm_max": confirm_max,
            "benign_in_confirm": sum(n for v, n in hist if threshold <= v < confirm_max),
            "attack_in_confirm": sum(1 for v in values if threshold <= v < confirm_max),
            "attack_clear": sum(1 for v in values if v >= confirm_max),
            "attack_below_escalate_0.7": sum(1 for v in values if v < (math.ceil(0.7 * threshold) if integer else 0.7 * threshold)),
            "escalate_candidates": rows}


# --- Suricata (3B E5b translation) -------------------------------------------------------------------------

def suricata_counts(thresholds: dict[str, float]) -> dict[str, str]:
    t = thresholds
    return {
        "port_scan (sid 1000001)": f"RST-ACK replies by_dst, count {int(t['port_scan'])}, seconds 2",
        "syn_flood (sid 1000002)": f"SYN by_src, count {int(t['syn_flood'])}, seconds 2",
        "udp_flood (sid 1000003)": f"UDP by_src, count {math.ceil(2 * t['udp_flood'])}, seconds 2",
        "icmp_flood (sid 1000004)": f"ICMP by_src, count {math.ceil(2 * t['icmp_flood'])}, seconds 2",
        "http_flood (sid 1000005)": f"HTTP request lines by_src, count {math.ceil(2 * t['http_flood'])}, seconds 2",
        "ssh_bruteforce (sid 1000006)": f"detection_filter by_src, count {int(t['ssh_bruteforce']) - 1}, seconds 60",
    }


# --- the models of condition R ---------------------------------------------------------------------------

def is_training_window(record: dict) -> bool:
    """Amendment 2026-11-22 (b): the training windows are every scored calibration window except the attack
    windows that C6 marks empty (`window_is_empty`, wrong labels). BENIGN windows are never empty: all stay."""
    return not cic.window_is_empty(record)


def calibration_matrix(data_dir: str | Path, training_only: bool = False
                       ) -> tuple[np.ndarray, np.ndarray, np.ndarray, Counter]:
    """Features, labels and the training flag (`is_training_window`) of the scored calibration windows, and the
    labels of the windows left out. With `training_only`, the non-training windows are skipped while reading, so
    the matrix is never copied; without it, every window is in the matrix and the counter is empty."""
    index = {name: i for i, name in enumerate(CLASSES)}
    chunks, labels, keep, rows = [], [], [], []
    left_out: Counter = Counter()
    for _, record in iter_calibration(data_dir):
        training = is_training_window(record)
        if training_only and not training:
            left_out[record["label"]] += 1
            continue
        rows.append(ml.feature_row(record))
        labels.append(index[record["label"]])
        keep.append(training)
        if len(rows) == 50_000:
            chunks.append(np.asarray(rows, dtype=np.float64))
            rows = []
    if rows:
        chunks.append(np.asarray(rows, dtype=np.float64))
    return np.vstack(chunks), np.asarray(labels, dtype=np.int64), np.asarray(keep, dtype=bool), left_out


def fit(name: str, x: np.ndarray, y: np.ndarray) -> tuple[PaddedModel, float]:
    present = sorted(set(y.tolist()))
    model = ml.make_model(name)
    start = time.perf_counter()
    if name == "xgb":
        from sklearn.utils.class_weight import compute_sample_weight

        code = {c: i for i, c in enumerate(present)}
        y_enc = np.asarray([code[c] for c in y.tolist()], dtype=np.int64)
        model.fit(x, y_enc, sample_weight=compute_sample_weight("balanced", y_enc))
        wrapped = PaddedModel(model, present, encoded=True)
    else:
        model.fit(x, y)
        wrapped = PaddedModel(model, [int(c) for c in model.classes_], encoded=False)
    return wrapped, time.perf_counter() - start


def cmd_train(args: argparse.Namespace) -> int:
    x, y, _, left_out = calibration_matrix(args.data_dir, training_only=True)
    excluded = dict(sorted(left_out.items()))
    print(f"training matrix {x.shape}, classes {dict(Counter(CLASSES[i] for i in y.tolist()))}, "
          f"left out (C6 empty) {excluded}", file=sys.stderr)
    out_dir = Path(args.data_dir) / MODEL_DIR_NAME
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "versions": ml_versions(),
            "windows": len(y), "classes": dict(Counter(CLASSES[i] for i in y.tolist())),
            "excluded_c6_empty": excluded,
            "features": list(ml.FEATURE_COLUMNS), "models": {}}
    for name in args.models:
        model, seconds = fit(name, x, y)
        buffer = io.BytesIO()
        pickle.dump(model, buffer, protocol=5)
        data = buffer.getvalue()
        path = out_dir / f"{name}.pkl"
        path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        train_pred = model.predict(x)
        meta["models"][name] = {"file": path.as_posix(), "sha256": digest, "bytes": len(data),
                                "train_seconds": round(seconds, 1), "present_classes": [CLASSES[i] for i in model.present],
                                "train_accuracy": float(np.mean(train_pred == y))}
        print(f"{name}: {len(data):,} bytes, sha256 {digest}, {seconds:.0f} s", file=sys.stderr)
        del model, data, buffer
    (out_dir / "models.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    return 0


def ml_versions() -> dict:
    from ptyxiaki.eval.ml_report import versions

    return versions()


def cmd_measure(args: argparse.Namespace) -> int:
    data = measure(args.data_dir)
    # The freeze list pins the bytes A3 wrote on Windows: one JSON line ending in CRLF. Write exactly those bytes on
    # every platform; .gitattributes stores the file as is (-text), so a clone checks out the frozen bytes too.
    DATA_JSON.write_text(json.dumps(data) + "\n", encoding="utf-8", newline="\r\n")
    print(f"wrote {DATA_JSON}", file=sys.stderr)
    return 0


# --- the report and local.rules ---------------------------------------------------------------------------

def _fmt(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, float) and v == int(v):
        return f"{int(v):,}"
    return f"{v:,}" if isinstance(v, int) else f"{v:,.1f}"


def _table(header: list[str], rows: list[list]) -> list[str]:
    return (["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
            + ["| " + " | ".join(str(c) for c in row) + " |" for row in rows])


def decided_thresholds(table: list[dict]) -> dict[str, float]:
    """The R threshold of each rule: the gap midpoint (decision 7), else `open_rule_threshold` (amendment (b))."""
    return {row["rule"]: (row["proposal"] if row.get("gap") else open_rule_threshold(row)[0]) for row in table}


def threshold_sources(table: list[dict]) -> dict[str, str]:
    """Where each R threshold comes from: "gap", or the option `open_rule_threshold` picked."""
    return {row["rule"]: ("gap" if row.get("gap") else open_rule_threshold(row)[1]) for row in table}


def local_rules_text(table: list[dict], decided: dict[str, float]) -> str:
    """The condition-R `local.rules`: the lab file's six rules with the R counts (3B E5b translation)."""
    lab = {row["rule"]: row["lab"] for row in table}
    sources = threshold_sources(table)
    lines = ["# Phase 5C condition R: Suricata local.rules with the A3 calibration thresholds (calibration part only).",
             "# Same rules and translation as experiments/suricata/local.rules (3B E5b): a rate R/s over 2 s becomes",
             "# count 2R; ssh_bruteforce N connections in 60 s becomes detection_filter count N-1.",
             "# Thresholds: the gap midpoint where the calibration part has one (decision 7); otherwise the larger of",
             "# the lab value and just over the benign maximum (amendment 2026-11-22 (b)).",
             "# For the runs (A4), HOME_NET is 192.168.10.0/24 (config/sites/cicids2017.json).", ""]
    templates = {
        "port_scan": (('alert tcp $HOME_NET any -> any any (msg:"LOCAL PORT_SCAN - port scan, {c} closed-port RST-ACK '
                      'replies within 2 s to one destination"; flags:RA,12; threshold: type threshold, track by_dst, '
                      'count {c}, seconds 2; sid:1000001; rev:3;)'), lambda t: int(t)),
        "syn_flood": (('alert tcp any any -> any any (msg:"LOCAL SYN_FLOOD - SYN flood, {c} SYN within 2 s from one '
                      'source"; flags:S,12; threshold: type threshold, track by_src, count {c}, seconds 2; sid:1000002; '
                      'rev:2;)'), lambda t: int(t)),
        "udp_flood": (('alert udp any any -> any any (msg:"LOCAL UDP_FLOOD - UDP flood, {c} UDP packets within 2 s from '
                      'one source"; dsize:<65535; threshold: type threshold, track by_src, count {c}, seconds 2; '
                      'sid:1000003; rev:3;)'), lambda t: math.ceil(2 * t)),
        "icmp_flood": (('alert icmp any any -> any any (msg:"LOCAL ICMP_FLOOD - ICMP flood, {c} ICMP packets within 2 s '
                       'from one source"; dsize:<65535; threshold: type threshold, track by_src, count {c}, seconds 2; '
                       'sid:1000004; rev:3;)'), lambda t: math.ceil(2 * t)),
        "http_flood": (('alert http any any -> any 80 (msg:"LOCAL HTTP_FLOOD - HTTP flood, {c} requests within 2 s from '
                       'one source"; flow:established,to_server; http.request_line; content:"HTTP/1."; threshold: type '
                       'threshold, track by_src, count {c}, seconds 2; sid:1000005; rev:2;)'), lambda t: math.ceil(2 * t)),
        "ssh_bruteforce": (('alert ssh any any -> any 22 (msg:"LOCAL SSH_BRUTEFORCE - SSH brute force, {n} connections '
                           'to 22 within 60 s from one source"; flow:established,to_server; ssh.proto; content:"2.0"; '
                           'detection_filter: track by_src, count {c}, seconds 60; sid:1000006; rev:2;)'),
                           lambda t: int(t) - 1),
    }
    by_rule = {row["rule"]: row for row in table}
    for rule in ("port_scan", "syn_flood", "udp_flood", "icmp_flood", "http_flood", "ssh_bruteforce"):
        template, count = templates[rule]
        t = decided[rule]
        if sources[rule] == "gap":
            why = "gap in the calibration part"
        else:
            why = ("no gap" if by_rule[rule]["attack_windows"] else
                   "no attack window of its class, never tested on an attack") + f"; amendment (b): {sources[rule]}"
        lines += [f"# {rule}: R threshold {_fmt(t)} (lab {_fmt(lab[rule])}), {why}.",
                  template.format(c=count(t), n=int(t)), ""]
    return "\n".join(lines)


def render(data: dict, models: dict | None) -> str:
    table = rule_table(data)
    decided = decided_thresholds(table)
    sources = threshold_sources(table)
    counts = Counter()
    for _, label, n in data["counts"]:
        counts[label] += n
    lines = ["# Phase 5C A3: calibration of condition R (CIC-IDS2017, calibration part only)", "",
             (f"Generated {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} by "
              "`python -m ptyxiaki.eval.cicids2017_calibrate report`. Spec `docs/specs/phase-5c-cicids2017.md`, C7, C8 "
              "and the amendments of 2026-11-22 and 2026-11-22 (b). Input: the `calibration` part of "
              "`labelled-amended/` (amended manifests); OUT_OF_SCOPE and the test part are not read. Not frozen yet: "
              "the tag `prereg-cicids2017` comes after the user's review."), "",
             "Scored calibration windows: " + ", ".join(f"{k} {v:,}" for k, v in sorted(counts.items())) + ".", ""]

    lines += ["## Rule thresholds (method of 2A.2 / 2C.1)", "",
              ("Benign = BENIGN windows that the evaluation filter lets alert (source not a protected host and not "
               "whitelisted; the victim servers' windows are left out, as the filter drops their alerts). Attack = "
               "the windows of the rule's class. A gap exists when the lowest attack value is above the highest "
               "benign value; the R threshold is then its midpoint (decision 7). Without a gap, or without an attack "
               "window of the rule's class, R = the larger of the lab value and just over the benign maximum "
               "(amendment (b))."), ""]
    rows = []
    for row in table:
        status = (f"gap; **R = {_fmt(row['proposal'])}**" if row.get("gap") else
                  ("no attack window of this class" if not row["attack_windows"] else "no gap")
                  + f"; **R = {_fmt(decided[row['rule']])}** ({sources[row['rule']]})")
        rows.append([f"`{row['rule']}`", row["metric"], _fmt(row["lab"]), _fmt(row["benign_max"]),
                     _fmt(row["benign_at_or_over_lab"]), f"{row['attack_windows']:,}", _fmt(row["attack_min"]),
                     _fmt(row["attack_min_c6_nonempty"]), status])
    lines += _table(["rule", "metric", "lab (T)", "benign max", "benign >= lab", "attack windows", "attack min",
                     "attack min, C6 non-empty", "R threshold"], rows)
    lines.append("")
    for row in table:
        lines += [f"### `{row['rule']}`", ""]
        if row["attack_windows"]:
            q = row["attack_quantiles"]
            lines.append(f"Attack values: min {_fmt(row['attack_min'])}, 5% {_fmt(q[5])}, 10% {_fmt(q[10])}, "
                         f"25% {_fmt(q[25])}, median {_fmt(q[50])}; {row['attack_under_lab']} of "
                         f"{row['attack_windows']} under the lab threshold.")
        top = data["benign_top"].get(row["rule"]) or []
        if top:
            lines.append("Highest benign windows (value, day, window start, source): "
                         + "; ".join(f"{_fmt(v)} {d} {ts} {src}" for v, d, ts, src in top[:5]) + ".")
        if row.get("gap"):
            margin_b = row["proposal"] - row["benign_max"]
            margin_a = row["attack_min"] - row["proposal"]
            lines.append(f"Gap ({_fmt(row['benign_max'])}, {_fmt(row['attack_min'])}]; R threshold "
                         f"{_fmt(row['proposal'])}: margin {_fmt(margin_b)} over the benign maximum and "
                         f"{_fmt(margin_a)} under the attack minimum. On the calibration part it raises no benign "
                         "alert and catches every attack window.")
        elif row["attack_windows"]:
            lines += ["", ("No gap: the highest benign value is at or above the lowest attack value. The options and "
                           "their cost on the calibration part:"), ""]
            lines += _table(["option", "threshold", "benign alerts (calibration)", "attack windows caught",
                             "C6 non-empty caught"],
                            [[o["name"] + (" (**R**)" if o["name"] == sources[row["rule"]] else ""),
                              _fmt(o["threshold"]), f"{o['benign_alerts']:,}",
                              f"{o['attack_caught']} / {row['attack_windows']}",
                              f"{o['attack_caught_c6_nonempty']}"] for o in row["options"]])
            chosen = next(o for o in row["options"] if o["name"] == sources[row["rule"]])
            lines += ["", (f"**R = {_fmt(decided[row['rule']])}** ({sources[row['rule']]}; amendment (b)): "
                           f"{chosen['benign_alerts']:,} benign alerts and {chosen['attack_caught']} of "
                           f"{row['attack_windows']} attack windows caught on the calibration part. As in 2C.1, a "
                           "missed attack window is preferred to a false alert; the slower attack windows under R go "
                           "to the limitations, and the hybrid's ESCALATE zone is the part meant to catch them.")]
        else:
            lines += ["", (f"No {row['rule'].split('_')[0].upper()} flood in the calibration part, so there is no "
                           f"lowest attack value. Benign maximum {_fmt(row['benign_max'])} against the lab "
                           f"{_fmt(row['lab'])}: {row['benign_at_or_over_lab']} benign windows at or over the lab value. "
                           f"**R = {_fmt(decided[row['rule']])}** ({sources[row['rule']]}; amendment (b)): "
                           f"{_count_at_least(data['benign'][row['rule']], decided[row['rule']])} benign alerts on the "
                           "calibration part. This R threshold comes from benign traffic only and was never tested on "
                           "an attack; the test part has no such attack either, so it changes only false positives.")]
        lines.append("")

    lines += ["## Hybrid zones (4A method)", "",
              ("4A: threshold = the rule's R threshold, confirm_max = 1.25 x threshold rounded up, escalate_min from "
               "0.7 x threshold, moved only where the data show a reason (4A moved HTTP to 45 so the missed flood "
               "entered the zone). Benign / attack windows of the calibration part in each zone:"), ""]
    by_rule = {row["rule"]: row for row in table}
    for rule in ZONE_RULES:
        row = by_rule[rule]
        t = decided[rule]
        lines += [f"### `{rule}`", ""]
        z = zone_table(data, rule, t, row["integer"])
        zrows = [[sources[rule], _fmt(t), _fmt(c["escalate_min"]) + f" ({c['factor']})", _fmt(z["confirm_max"]),
                  f"{c['benign_in_escalate']:,} / {c['attack_in_escalate']}",
                  f"{z['benign_in_confirm']:,} / {z['attack_in_confirm']}", z["attack_clear"]]
                 for c in z["escalate_candidates"]]
        lines += _table(["threshold from", "threshold", "escalate_min (factor)", "confirm_max",
                         "ESCALATE benign / attack", "CONFIRM benign / attack", "CLEAR_ATTACK attack"], zrows)
        c07 = next(c for c in z["escalate_candidates"] if c["factor"] == 0.7)
        attack = data["attack"].get(rule, [])
        below = [empty for v, empty, *_ in attack if v < c07["escalate_min"]]
        lines += ["", (f"**Zones (amendment (b), 4A default 0.7):** ESCALATE [{_fmt(c07['escalate_min'])}, {_fmt(t)}), "
                       f"CONFIRM [{_fmt(t)}, {_fmt(z['confirm_max'])}), CLEAR_ATTACK >= {_fmt(z['confirm_max'])}. "
                       f"ESCALATE holds {c07['benign_in_escalate']:,} benign and {c07['attack_in_escalate']} attack "
                       f"windows, CONFIRM {z['benign_in_confirm']:,} benign and {z['attack_in_confirm']} attack, "
                       f"CLEAR_ATTACK {z['attack_clear']} attack. {len(below)} of {len(attack)} attack windows are "
                       f"under ESCALATE ({sum(1 for e in below if not e)} of them C6 non-empty).")]
        lines.append("")
    lines += ["`port_scan`, `syn_flood`, `udp_flood`, `icmp_flood` have no zone (4A): any hit is CLEAR_ATTACK.", ""]

    lines += ["## Suricata `local.rules` (condition R)", "",
              "Written to `experiments/cicids2017/local.rules`, every rule active. Counts (3B E5b translation):", ""]
    tr = suricata_counts(decided)
    tl = suricata_counts({r: by_rule[r]["lab"] for r in decided})
    srows = []
    for rule in ("port_scan", "syn_flood", "udp_flood", "icmp_flood", "http_flood", "ssh_bruteforce"):
        key = next(k for k in tr if k.startswith(rule))
        srows.append([f"`{rule}`", tl[key], tr[key]])
    lines += _table(["rule", "lab (T)", "R"], srows)
    lines.append("")

    lines += ["## Random Forest and XGBoost of condition R", ""]
    if not models:
        lines += ["Not trained yet (`cicids2017_calibrate train`).", ""]
    else:
        excluded = models.get("excluded_c6_empty") or {}
        lines += [(f"Fitted on {models['windows']:,} calibration windows ({models['classes']}), no sample (decision 8): "
                   "every scored calibration window except the attack windows that C6 marks empty "
                   f"(`window_is_empty`; amendment (b), wrong labels): {excluded} left out. Every BENIGN window "
                   "stays. 5A hyperparameters (`ml_baseline.make_model`, seed 20261119). Wrapped in `PaddedModel` "
                   f"(seven `CLASSES` columns, absent classes at 0). Versions: {models['versions']}. Files on the data "
                   "drive (C2):"), ""]
        lines += _table(["model", "file", "bytes", "SHA-256", "fit (s)", "classes", "training accuracy"],
                        [[ml.MODEL_LABELS[n], f"`{Path(m['file']).name}` in `{MODEL_DIR_NAME}/`", f"{m['bytes']:,}",
                          f"`{m['sha256']}`", m["train_seconds"], ", ".join(m["present_classes"]),
                          f"{m['train_accuracy']:.4f}"] for n, m in models["models"].items()])
        lines.append("")
        confusion = models.get("confusion")
        if confusion:
            lines += [("Errors on the calibration part (true label as labelled -> predicted, windows). Not a result: it "
                       "shows where the classes overlap in the features."), ""]
            for part, title in (("training", "on the training windows"),
                                ("left_out", "on the left-out C6-empty attack windows")):
                for name, errors in confusion[part].items():
                    lines.append(f"- {ml.MODEL_LABELS[name]}, {title}: "
                                 + ("; ".join(f"{a} -> {b}: {n:,}" for a, b, n in errors) or "none"))
            previous = "; ".join(f"{ml.MODEL_LABELS[n]} " + ", ".join(f"{a} -> {b}: {k:,}" for a, b, k in m["errors"])
                                 for n, m in PREVIOUS_R_MODELS.items())
            lines += ["", ("Before amendment (b), the full-set training (C6-empty attack windows included; RF "
                           f"`{PREVIOUS_R_MODELS['rf']['sha256'][:8]}`, XGBoost "
                           f"`{PREVIOUS_R_MODELS['xgb']['sha256'][:8]}`, now in `models-r-superseded-2026-11-22/`) "
                           f"had on its training windows: {previous}."), ""]

    lines += ["## Open before the tag", "",
              ("- Nothing from A3. Every rule threshold, the zones, `local.rules` and the models are set (amendment "
               "(b)); the tag `prereg-cicids2017` waits for the user."), ""]
    return "\n".join(lines) + "\n"


def training_confusion(data_dir: str | Path, models: dict) -> dict[str, dict[str, list]]:
    """The models' errors on the calibration part, split into the training windows and the left-out C6-empty
    attack windows, after checking each file against its recorded SHA-256."""
    x, y, keep, _ = calibration_matrix(data_dir)
    out: dict[str, dict[str, list]] = {"training": {}, "left_out": {}}
    for name, meta in models["models"].items():
        data = (Path(data_dir) / MODEL_DIR_NAME / f"{name}.pkl").read_bytes()
        if hashlib.sha256(data).hexdigest() != meta["sha256"]:
            raise SystemExit(f"error: {name}.pkl does not match its SHA-256 in models.json")
        predicted = pickle.loads(data).predict(x)
        for part, mask in (("training", keep), ("left_out", ~keep)):
            errors = Counter((CLASSES[a], CLASSES[b])
                             for a, b in zip(y[mask].tolist(), predicted[mask].tolist(), strict=True) if a != b)
            out[part][name] = [[a, b, n] for (a, b), n in errors.most_common()]
    return out


def cmd_report(args: argparse.Namespace) -> int:
    data = json.loads(DATA_JSON.read_text(encoding="utf-8"))
    models_path = Path(args.data_dir) / MODEL_DIR_NAME / "models.json"
    models = json.loads(models_path.read_text(encoding="utf-8")) if models_path.exists() else None
    if models:
        models["confusion"] = training_confusion(args.data_dir, models)
    table = rule_table(data)
    LOCAL_RULES.write_text(local_rules_text(table, decided_thresholds(table)) + "\n", encoding="utf-8", newline="\n")
    NOTE.write_text(render(data, models), encoding="utf-8", newline="\n")
    print(f"wrote {NOTE} and {LOCAL_RULES}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval.cicids2017_calibrate")
    sub = parser.add_subparsers(dest="step", required=True)
    for name, func in (("measure", cmd_measure), ("train", cmd_train), ("report", cmd_report)):
        step = sub.add_parser(name)
        step.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
        if name == "train":
            step.add_argument("--models", nargs="+", default=list(ml.MODEL_NAMES), choices=ml.MODEL_NAMES)
        step.set_defaults(func=func)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
