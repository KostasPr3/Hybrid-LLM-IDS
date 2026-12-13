"""Phase 3B spec E6: the explainability study of the LLM `reason` field.

    python -m ptyxiaki.eval.explain check [-o experiments/explainability/auto-check.csv]
    python -m ptyxiaki.eval.explain sheet [-d experiments/explainability] [--guide docs/specs/e6-rating-guide.md]
    python -m ptyxiaki.eval.explain report [-d experiments/explainability] [--summary experiments/evaluation-3b-summary.md]

Everything here follows the "E6 details" section of the spec (2026-10-24),
which was written before the check was run and before any rating:

- `collect` reads the two pre-registered runs (gemma3:4b, Gemini) through the
  same E2 check and evaluation filter as `compare`, and gives every decided
  row its binary outcome (TP/FP/FN/TN on the filtered prediction). Rows whose
  answer did not parse have no reason; they are kept aside and counted.
- `check_reason` is the automatic check: every field name in a reason must be
  a feature, and every number must match the record (bound to the field it is
  written next to, otherwise to any value of the record), within the
  pre-registered rounding tolerance. Two flags per reason: wrong field, wrong
  number.
- `draw_sample` draws the rating sample (all FP and FN, each capped at 40,
  plus 30 TP per model; seed 20261020) and `build_sheet` writes the blind
  rating sheet. The key that unblinds it goes to a separate CSV.
- `render_report` joins the finished grades to the key and writes the E6
  section of the evaluation summary ("Report (B4)" in the spec). `compare`
  rewrites the whole summary, so run `report` again after it.
"""

from __future__ import annotations

import argparse
import csv
import logging
import math
import random
import re
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ptyxiaki.eval import BENIGN, CLASSES

SEED = 20261020
CAP = 40  # per outcome (FP, FN), per model
TP_SAMPLE = 30

RUNS = (
    ("gemma3:4b", "experiments/llm/eval/{capture}.ollama.gemma3-4b.predictions.jsonl"),
    ("gemini-3.8-flash", "experiments/llm/eval/{capture}.gemini.gemini-3.8-flash.predictions.jsonl"),
)
DEFAULT_DIR = "experiments/explainability"
DEFAULT_GUIDE = "docs/specs/e6-rating-guide.md"

#: Per-port features and the short names a reason may use for them (spec: "without `_per_port`").
_PER_PORT = {
    "new_conns_per_port": "new_conns_per_port",
    "completed_conns_per_port": "completed_conns_per_port",
    "recent_new_conns_per_port": "recent_new_conns_per_port",
    "recent_completed_conns_per_port": "recent_completed_conns_per_port",
    "completed_conns": "completed_conns_per_port",
    "recent_new_conns": "recent_new_conns_per_port",
    "recent_completed_conns": "recent_completed_conns_per_port",
}
#: Other names a reason may use for a scalar feature (user decision of 2026-10-24, after the checker's validation:
#: "syn_ack" describes syn_count, which the prompt's glossary says includes the SYN-ACK replies).
_ALIASES = {"syn_ack": "syn_count"}
_PROTOCOLS = ("tcp", "udp", "icmp")
_CLASS_NAMES = frozenset(name.lower() for name in CLASSES)

#: Unbound numbers that are system constants, never a wrong number: the 2 s window, the 60 s horizon, ports 22/80.
CONSTANTS = frozenset({2.0, 60.0, 22.0, 80.0})

_APPROX = r"~|≈|about|around|approximately|roughly|nearly|almost"
_GE = r">=|≥|>|over|above|more\s+than|exceeding|at\s+least"
_LE = r"<=|≤|<|under|below|less\s+than|fewer\s+than|at\s+most"
_QUALIFIER = rf"(?P<qual>{_APPROX}|{_GE}|{_LE})"
_APPROX_RE = re.compile(rf"^(?:{_APPROX})$", re.IGNORECASE)
_GE_RE = re.compile(rf"^(?:{_GE})$", re.IGNORECASE)
_LE_RE = re.compile(rf"^(?:{_LE})$", re.IGNORECASE)

#: What may stand between a field name and its number ("syn_count = ~450", "unique_ports of 85", "(84").
_AFTER_FIELD = re.compile(rf"^\s*(?:=|:|\()?\s*(?:(?:is|of|at|was|equals)\s+)?(?:{_QUALIFIER}\s*)?$", re.IGNORECASE)
#: Between two port:count pairs of one list ("80:59, 22:1").
_PAIR_CHAIN = re.compile(r"^\s*,?\s*(?:and\s+)?$", re.IGNORECASE)
#: Spec amendment of 2026-10-24 (after the first run): "<per-port field> [for|on|to] [port] P is C" is a pair.
_PORT_BEFORE = re.compile(r"^\s*(?:=|:)?\s*(?:(?:for|on|to)\s+)?(?:port\s+)?$", re.IGNORECASE)
_PORT_IS = re.compile(r"^\s+(?:is|=|reaching|reaches|at)\s+$", re.IGNORECASE)
#: A qualifier right before a number, where the number is not bound to a preceding field.
_QUALIFIER_BEFORE = re.compile(rf"(?:^|[^A-Za-z]){_QUALIFIER}\s*$", re.IGNORECASE)

_TOKEN = re.compile(
    r"(?P<quad>(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]))"
    r"|(?P<pair>(?<![\w.])[\"'\[]?(?P<port>\d{1,5})[\"'\]]?\s*:\s*(?P<count>\d+(?:\.\d+)?)(?![\d.]\d))"
    r"|(?P<field>(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+)"
    r"|(?P<proto>(?<![A-Za-z0-9_])(?:tcp|udp|icmp)(?![A-Za-z0-9_]))"
    r"|(?P<number>(?<![\w.])(?:\d{1,3}(?:,\d{3})+(?![\d])|\d+(?:\.\d+)?)(?P<pct>%)?)",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- automatic check


@dataclass
class CheckResult:
    wrong_fields: list[str] = field(default_factory=list)
    wrong_numbers: list[str] = field(default_factory=list)
    numbers_checked: int = 0

    @property
    def wrong_field(self) -> bool:
        return bool(self.wrong_fields)

    @property
    def wrong_number(self) -> bool:
        return bool(self.wrong_numbers)

    def detail(self) -> str:
        parts = [f"field {name}" for name in self.wrong_fields] + [f"number {text}" for text in self.wrong_numbers]
        return "; ".join(parts)


@dataclass
class _Token:
    kind: str  # quad | pair | field | proto | number
    start: int
    end: int
    text: str
    name: str = ""  # field / proto: lower-case name
    port: str = ""
    count: str = ""
    percent: bool = False
    is_form: bool = False  # a "P is C" pair


def _decimals(text: str) -> int:
    return len(text.split(".", 1)[1]) if "." in text else 0


def _close(written: str, value: float, qualifier: str = "") -> bool:
    """Spec "Rounding tolerance": does the written number match the record value?"""
    n = float(written.replace(",", ""))
    v = float(value)
    if qualifier and _GE_RE.match(qualifier):
        return v >= n or _close(written, v)
    if qualifier and _LE_RE.match(qualifier):
        return v <= n or _close(written, v)
    if abs(n - v) < 1e-9:
        return True
    digits = _decimals(written)
    scale = 10 ** digits
    candidates = (round(v, digits), math.floor(v * scale + 0.5) / scale, math.floor(v * scale + 1e-9) / scale)
    if any(abs(n - c) < 1e-9 for c in candidates):
        return True
    if digits == 0 and n != 0:
        whole = str(abs(round(n)))
        zeros = min(len(whole) - len(whole.rstrip("0")), len(whole) - 2)  # keep two significant figures
        for k in range(1, zeros + 1):
            step = 10 ** k
            if abs(math.floor(v / step + 0.5) * step - n) < 1e-9:
                return True
    if qualifier and _APPROX_RE.match(qualifier):
        return abs(n - v) <= 0.05 * abs(v)
    return False


def _any_close(written: str, values: Sequence[float], qualifier: str, percent: bool) -> bool:
    if any(_close(written, value, qualifier) for value in values):
        return True
    if percent:
        fraction = f"{float(written.replace(',', '')) / 100:.{_decimals(written) + 2}f}"
        return any(_close(fraction, value, qualifier) for value in values)
    return False


def _port_dict(features: dict, name: str) -> dict:
    value = features.get(_PER_PORT[name], {})
    return value if isinstance(value, dict) else {}


def _dict_values(d: dict) -> list[float]:
    return [float(k) for k in d] + [float(v) for v in d.values()] + [float(sum(d.values()))]


def _pool(features: dict, percent: bool) -> list[float]:
    from ptyxiaki.detect.llm.schema import SCALAR_FEATURES

    values = [float(features[name]) for name in SCALAR_FEATURES if name in features]
    for name in ("new_conns_per_port", "completed_conns_per_port", "recent_new_conns_per_port",
                 "recent_completed_conns_per_port"):
        values += _dict_values(_port_dict(features, name))
    protocols = features.get("protocol_counts") or {}
    values += [float(v) for v in protocols.values()]
    if percent:
        packets = float(features.get("packet_count") or 0)
        if packets:
            values += [float(v) / packets for v in protocols.values()]
    return values


def _tokens(reason: str) -> list[_Token]:
    tokens = []
    for match in _TOKEN.finditer(reason):
        kind = next(k for k in ("quad", "pair", "field", "proto", "number") if match.group(k) is not None)
        token = _Token(kind, match.start(), match.end(), match.group(0))
        if kind in ("field", "proto"):
            token.name = match.group(0).lower()
        elif kind == "pair":
            token.port, token.count = match.group("port"), match.group("count")
        elif kind == "number":
            token.percent = match.group("pct") is not None
            token.text = match.group(0).rstrip("%")
        tokens.append(token)
    return tokens


def _merge_port_is_count(reason: str, tokens: list[_Token]) -> list[_Token]:
    """Join "P is C" after a per-port field (or after such a pair, with "and" or a comma) into one pair token."""
    merged: list[_Token] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "number" and i + 1 < len(tokens) and tokens[i + 1].kind == "number" and merged:
            prev, after = merged[-1], tokens[i + 1]
            gap_before = reason[prev.end:token.start]
            follows_field = prev.kind == "field" and prev.name in _PER_PORT and _PORT_BEFORE.match(gap_before)
            follows_pair = prev.kind == "pair" and prev.is_form and _PAIR_CHAIN.match(gap_before)
            if ((follows_field or follows_pair) and not token.percent and not after.percent
                    and _PORT_IS.match(reason[token.end:after.start])):
                pair = _Token("pair", token.start, after.end, reason[token.start:after.end],
                              port=token.text, count=after.text)
                pair.is_form = True
                merged.append(pair)
                i += 2
                continue
        merged.append(token)
        i += 1
    return merged


def _is_field(token: _Token) -> bool:
    from ptyxiaki.detect.llm.schema import KNOWN_FEATURES

    return token.kind == "field" and (token.name in KNOWN_FEATURES or token.name in _PER_PORT
                                      or token.name in _ALIASES)


def check_reason(reason: str, features: dict, truncated: bool = False) -> CheckResult:
    """The E6 automatic check of one reason against the features of its record."""
    from ptyxiaki.detect.llm.schema import KNOWN_FEATURES

    result = CheckResult()
    tokens = _merge_port_is_count(reason, _tokens(reason))
    bound_pair_field: dict[int, str] = {}  # index of a bound pair -> its per-port field

    for i, token in enumerate(tokens):
        if token.kind == "field":
            if token.name not in _CLASS_NAMES and not _is_field(token):
                result.wrong_fields.append(token.text)
            continue
        if token.kind == "proto":
            continue
        if truncated and token.end >= len(reason):
            continue  # may be cut (spec: truncated reasons)
        if token.kind == "quad":
            result.numbers_checked += 1
            result.wrong_numbers.append(f"{token.text} (an address)")
            continue

        prev = tokens[i - 1] if i else None
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        gap_before = reason[prev.end:token.start] if prev else ""
        qualifier = ""
        binder: _Token | None = None
        after = _AFTER_FIELD.match(gap_before) if prev else None
        if prev is not None and (_is_field(prev) or prev.kind == "proto") and after:
            binder, qualifier = prev, after.group("qual") or ""
        elif token.is_form and prev is not None and prev.kind == "field" and prev.name in _PER_PORT:
            binder = prev
        elif (token.kind == "pair" and prev is not None and prev.kind == "pair" and i - 1 in bound_pair_field
              and _PAIR_CHAIN.match(gap_before)):
            binder = _Token("field", 0, 0, bound_pair_field[i - 1], name=bound_pair_field[i - 1])
        elif nxt is not None and (_is_field(nxt) or nxt.kind == "proto") and reason[token.end:nxt.start].isspace():
            binder = nxt
        if binder is None:
            before = _QUALIFIER_BEFORE.search(reason[max(0, token.start - 24):token.start])
            qualifier = before.group("qual") if before else ""

        result.numbers_checked += 1
        if token.kind == "pair":
            label = f"{token.port}:{token.count}"
            if binder is not None and binder.name in _PER_PORT:
                bound_pair_field[i] = binder.name
                d = _port_dict(features, binder.name)
                ok = token.port in d and _close(token.count, d[token.port], qualifier)
                if not ok:
                    result.wrong_numbers.append(f"{binder.name} {label} (record {d or '{}'})")
                continue
            dicts = [_port_dict(features, name) for name in ("new_conns_per_port", "completed_conns_per_port",
                                                             "recent_new_conns_per_port",
                                                             "recent_completed_conns_per_port")]
            if not any(token.port in d and _close(token.count, d[token.port], qualifier) for d in dicts):
                result.wrong_numbers.append(f"{label} (no per-port dict has it)")
            continue

        text = token.text + ("%" if token.percent else "")
        if binder is not None:
            if binder.kind == "proto":
                count = float((features.get("protocol_counts") or {}).get(binder.name, 0))
                packets = float(features.get("packet_count") or 0)
                values = [count] + ([count / packets] if token.percent and packets else [])
                where = f"protocol_counts {binder.name}"
            elif binder.name in _PER_PORT:
                values = _dict_values(_port_dict(features, binder.name))
                where = _PER_PORT[binder.name]
            elif binder.name == "protocol_counts":
                counts = features.get("protocol_counts") or {}
                values = [float(v) for v in counts.values()] + [float(sum(counts.values()))]
                where = binder.name
            else:
                where = _ALIASES.get(binder.name, binder.name)
                values = [float(features[where])] if where in KNOWN_FEATURES else []
            if not _any_close(token.text, values, qualifier, token.percent):
                shown = features.get(where) if where in features else values
                result.wrong_numbers.append(f"{binder.text} {text} (record {shown})")
            continue
        if float(token.text.replace(",", "")) in CONSTANTS:
            continue
        if not _any_close(token.text, _pool(features, token.percent), qualifier, token.percent):
            result.wrong_numbers.append(f"{text} (not in the record)")
    return result


# --------------------------------------------------------------------------- runs and outcomes


@dataclass
class Item:
    """One decided row of an LLM run, joined to its record."""

    model: str
    capture: str
    record: dict
    row: dict
    true_label: str
    filtered_pred: str
    outcome: str  # TP | FP | FN | TN
    check: CheckResult | None = None
    sample_id: str = ""

    @property
    def parsed(self) -> bool:
        return self.row.get("parse_ok") is not False

    @property
    def reason(self) -> str:
        return str(self.row.get("reason") or "")

    def sort_key(self) -> tuple:
        return (self.capture, str(self.record.get("ts")), str(self.record.get("window_end")),
                str(self.record.get("src_ip")))


def outcome(true_label: str, predicted: str) -> str:
    """Binary outcome, as `compare` counts it: any attack class on an attack window is a TP."""
    if true_label != BENIGN:
        return "TP" if predicted != BENIGN else "FN"
    return "FP" if predicted != BENIGN else "TN"


def collect(captures: Sequence, runs: Sequence[tuple[str, str]] = RUNS) -> list[Item]:
    """Every decided row of the runs (whitelisted, never-sent rows left out), with its outcome."""
    from ptyxiaki.detect.llm.offline import record_key
    from ptyxiaki.eval.compare import score_llm

    items = []
    for name, template in runs:
        result = score_llm(name, template, captures)
        for capture in captures:
            scores = result.filtered[capture.name]
            latest = {record_key(row): row for row in result.checks[capture.name].latest}
            for record, true_label, predicted in zip(capture.records, scores.y_true, scores.y_pred):
                row = latest[record_key(record)]
                if row.get("skipped_filtered"):
                    continue
                items.append(Item(name, capture.name, record, row, true_label, predicted,
                                  outcome(true_label, predicted)))
    return items


def run_check(items: Sequence[Item]) -> None:
    for item in items:
        if item.parsed and item.reason.strip():
            item.check = check_reason(item.reason, item.record["features"], bool(item.row.get("reason_truncated")))


# --------------------------------------------------------------------------- sample and sheet


def draw_sample(items: Sequence[Item], models: Sequence[str], seed: int = SEED) -> list[Item]:
    """Spec "Sample": per model all FP and FN (each capped at 40) + 30 TP, then shuffled; ids R001..."""
    rng = random.Random(seed)
    chosen: list[Item] = []
    for model in models:
        for kind, cap in (("FP", CAP), ("FN", CAP), ("TP", TP_SAMPLE)):
            pool = sorted((item for item in items if item.model == model and item.outcome == kind
                           and item.parsed and item.reason.strip()), key=Item.sort_key)
            chosen += rng.sample(pool, cap) if len(pool) > cap else pool
    random.Random(seed).shuffle(chosen)
    width = max(3, len(str(len(chosen))))
    for number, item in enumerate(chosen, 1):
        item.sample_id = f"R{number:0{width}d}"
    return chosen


_FEATURE_ORDER = ("packet_count", "packet_rate", "window_seconds", "syn_count", "ack_count", "syn_ack_ratio",
                  "unique_ports", "conns_per_ip", "protocol_counts", "new_conns", "new_conns_per_port",
                  "completed_conns_per_port", "http_requests", "recent_horizon_seconds",
                  "recent_new_conns_per_port", "recent_completed_conns_per_port")


def _number(value: object) -> str:
    from ptyxiaki.detect.llm.prompt import FLOAT_DIGITS

    if isinstance(value, float):
        rounded = round(value, FLOAT_DIGITS)
        return str(int(rounded)) + ".0" if rounded == int(rounded) else repr(rounded)
    return str(value)


def render_features(features: dict) -> str:
    """The record as the rater reads it: one feature per line, floats rounded as in the prompt, no IP or time."""
    lines = []
    for name in _FEATURE_ORDER:
        value = features.get(name)
        if name == "protocol_counts":
            text = ", ".join(f"{proto} {_number((value or {}).get(proto, 0))}" for proto in _PROTOCOLS)
        elif name in _PER_PORT:
            text = ", ".join(f"{port}:{_number(count)}" for port, count in (value or {}).items()) or "—"
        else:
            text = _number(value)
        lines.append(f"{name}: {text}")
    return "\n".join(lines)


def _guide_rows(markdown: str) -> list[tuple[str, list[str]]]:
    """(style, cells) per line of the guide: heading, quote, table, text or blank."""
    rows = []
    for line in markdown.splitlines():
        clean = line.replace("**", "").rstrip()
        if clean.startswith("|"):
            cells = [cell.strip() for cell in clean.strip("|").split("|")]
            if all(set(cell) <= set("-: ") for cell in cells):
                continue
            rows.append(("table", cells))
        elif clean.startswith("#"):
            rows.append(("heading", [clean.lstrip("#").strip()]))
        elif clean.startswith(">"):
            rows.append(("quote", [clean.lstrip("> ").strip()]))
        else:
            rows.append(("text" if clean.strip() else "blank", [clean]))
    return rows


SHEET_HEADERS = ("id", "record", "ετικέτα μοντέλου", "reason", "βαθμός", "σχόλιο")


def field_glossary(version: str = "v2") -> list[str]:
    """The "Fields of a record" section of the prompt, verbatim: the glossary the models read."""
    from ptyxiaki.detect.llm.prompt import PROMPTS_DIR

    lines = (PROMPTS_DIR / f"{version}.txt").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("Fields of a record"))
    end = next((i for i in range(start + 1, len(lines)) if not lines[i].strip()), len(lines))
    return lines[start:end]


def build_sheet(sample: Sequence[Item], guide_markdown: str, path: str | Path,
                glossary: Sequence[str] | None = None) -> int:
    """Write the blind rating sheet; return the number of rating rows."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    book = Workbook()
    guide = book.active
    guide.title = "Οδηγός"
    widths = (34, 24, 52, 12, 40)
    for column, width in zip("ABCDE", widths):
        guide.column_dimensions[column].width = width
    total_width = sum(widths)
    guide_rows = _guide_rows(guide_markdown)
    for r, (style, cells) in enumerate(guide_rows, 1):
        if style == "table":
            for c, text in enumerate(cells, 1):
                cell = guide.cell(r, c, text)
                cell.alignment = Alignment(wrap_text=True, vertical="top")
                if r == 1 or guide_rows[r - 2][0] != "table":
                    cell.font = Font(bold=True)
                    cell.fill = PatternFill("solid", fgColor="DDDDDD")
            longest = max(len(text) / max(widths[c] - 2, 1) for c, text in enumerate(cells[:5]))
            guide.row_dimensions[r].height = 15 * max(1, math.ceil(longest))
            continue
        text = cells[0]
        cell = guide.cell(r, 1, text)
        guide.merge_cells(start_row=r, start_column=1, end_row=r, end_column=5)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        if style == "heading":
            cell.font = Font(bold=True, size=13)
        elif style == "quote":
            cell.font = Font(italic=True)
        guide.row_dimensions[r].height = 15 * max(1, math.ceil(len(text) / total_width)) + (4 if style == "heading" else 0)

    fields = book.create_sheet("Πεδία")
    fields.column_dimensions["A"].width = 120
    fields.append(["Γλωσσάρι πεδίων του prompt v2, αυτούσιο (το ίδιο κείμενο που είδαν τα μοντέλα)"])
    fields["A1"].font = Font(bold=True, size=13)
    fields.append([])
    for line in glossary if glossary is not None else field_glossary():
        fields.append([line])
        cell = fields.cell(fields.max_row, 1)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        fields.row_dimensions[cell.row].height = 15 * max(1, math.ceil(len(line) / 115))
    fields["A3"].font = Font(bold=True)

    sheet = book.create_sheet("Βαθμολόγηση")
    sheet.append(list(SHEET_HEADERS))
    for cell in sheet[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DDDDDD")
    for item in sample:
        sheet.append([item.sample_id, render_features(item.record["features"]),
                      str(item.row.get("label_pred")), item.reason, None, None])
    for row in sheet.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        sheet.row_dimensions[row[0].row].height = 15 * len(_FEATURE_ORDER)
    for column, width in zip("ABCDEF", (7, 46, 18, 50, 9, 40)):
        sheet.column_dimensions[column].width = width
    sheet.freeze_panes = "B2"
    grades = DataValidation(type="list", formula1='"Σ,Μ,Ε"', allow_blank=True,
                            showErrorMessage=True, errorTitle="Βαθμός", error="Σ, Μ ή Ε")
    sheet.add_data_validation(grades)
    if sample:
        grades.add(f"E2:E{len(sample) + 1}")
    book.active = 2
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    book.save(path)
    return len(sample)


KEY_FIELDS = ("id", "model", "capture", "ts", "window_end", "src_ip", "true_label", "label_pred", "filtered_pred",
              "outcome", "confidence", "reason_truncated", "wrong_number", "wrong_field", "flags")
CHECK_FIELDS = ("model", "capture", "ts", "window_end", "src_ip", "true_label", "label_pred", "filtered_pred",
                "outcome", "sample_id", "reason_truncated", "wrong_number", "wrong_field", "flags", "reason")


def _item_row(item: Item) -> dict:
    check = item.check
    return {
        "id": item.sample_id, "sample_id": item.sample_id, "model": item.model, "capture": item.capture,
        "ts": item.record.get("ts"), "window_end": item.record.get("window_end"), "src_ip": item.record.get("src_ip"),
        "true_label": item.true_label, "label_pred": item.row.get("label_pred"), "filtered_pred": item.filtered_pred,
        "outcome": item.outcome, "confidence": item.row.get("confidence"),
        "reason_truncated": bool(item.row.get("reason_truncated")),
        "wrong_number": int(check.wrong_number) if check else "", "wrong_field": int(check.wrong_field) if check else "",
        "flags": check.detail() if check else "", "reason": item.reason,
    }


def write_csv(rows: Sequence[dict], fields: Sequence[str], path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


# --------------------------------------------------------------------------- report (B4)

#: The sheet's grades and the spec's names for them.
GRADES = {"Σ": "C", "Μ": "P", "Ε": "H"}
OUTCOMES = ("TP", "FP", "FN")
SECTION = "## E6 — Explainability of the LLM `reason` (spec E6, B4)"
_SECTION_BEFORE = "## Detail per detector"


def read_grades(path: str | Path) -> list[dict]:
    """The rows of the rating tab: id, record, the model's label, reason, grade (C/P/H) and comment."""
    from openpyxl import load_workbook

    sheet = load_workbook(path, read_only=True)["Βαθμολόγηση"]
    rows = sheet.iter_rows(values_only=True)
    if tuple(next(rows)) != SHEET_HEADERS:
        raise ValueError(f"{path}: unexpected header")
    graded = []
    for sample_id, record, label, reason, grade, comment in rows:
        if sample_id is None:
            continue
        if grade not in GRADES:
            raise ValueError(f"{path}: {sample_id} has no grade Σ/Μ/Ε ({grade!r})")
        graded.append({"id": sample_id, "record": record, "label_pred": label, "reason": reason,
                       "grade": GRADES[grade], "comment": (comment or "").strip()})
    return graded


def read_csv(path: str | Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def join_key(graded: Sequence[dict], key: Sequence[dict]) -> list[dict]:
    """Each graded row with its key row; the two must hold the same ids, labels and nothing else."""
    by_id = {row["id"]: row for row in key}
    if set(by_id) != {row["id"] for row in graded} or len(by_id) != len(graded):
        raise ValueError("the rating sheet and the key do not hold the same ids")
    joined = []
    for row in graded:
        unblinded = by_id[row["id"]]
        if unblinded["label_pred"] != row["label_pred"]:
            raise ValueError(f"{row['id']}: the sheet's label differs from the key's")
        joined.append({**unblinded, **row})
    return sorted(joined, key=lambda row: row["id"])


def comment_key(comment: str) -> str:
    """Spec "Report": spaces trimmed, a final full stop dropped, case folded."""
    return " ".join(comment.split()).rstrip(".").casefold()


def pick_examples(rows: Sequence[dict], models: Sequence[str], seed: int = SEED) -> list[dict]:
    """Spec "Report": one H and one P per model, then one C from the whole sample; rows in id order."""
    rng = random.Random(seed)
    rows = sorted(rows, key=lambda row: row["id"])
    picked = []
    for model in models:
        for grade in ("H", "P"):
            cell = [row for row in rows if row["model"] == model and row["grade"] == grade]
            if cell:
                picked.append(rng.choice(cell))
    correct = [row for row in rows if row["grade"] == "C"]
    if correct:
        picked.append(rng.choice(correct))
    return picked


def _flag(row: dict, name: str) -> bool:
    return str(row.get(name)) == "1"


def render_report(rows: Sequence[dict], checks: Sequence[dict], failures: Counter, models: Sequence[str],
                  sources: dict[str, str]) -> list[str]:
    """The E6 section of the summary: grades, comments, the automatic check and quoted examples."""
    from ptyxiaki.eval.compare import rate

    lines = [SECTION, "",
             (f"Generated by `python -m ptyxiaki.eval.explain report` from {sources['sheet']} (grades), "
              f"{sources['key']} (key) and {sources['check']} (automatic check). Rules: spec E6, \"E6 details\" and "
              "\"Report (B4)\"; rating guide `docs/specs/e6-rating-guide.md`. Grades: C (Σ) correct, P (Μ) partial, "
              "H (Ε) hallucinated or wrong. The H rule as clarified at R016: H only when the record contradicts the "
              "explanation, not for calling a true value \"many\". Each cell: share (count/rated) [95% Wilson "
              "interval]."), "",
             "### E6.1 — Grades per model and outcome", "",
             "| model | outcome | rated | C (Σ) | P (Μ) | H (Ε) |", "|---|---|---|---|---|---|"]
    for model in models:
        for kind in (*OUTCOMES, "all"):
            cell = [row for row in rows if row["model"] == model and kind in ("all", row["outcome"])]
            counts = Counter(row["grade"] for row in cell)
            label = "all rated (sample mix)" if kind == "all" else kind
            lines.append(f"| {model} | {label} | {len(cell)} | "
                         + " | ".join(rate(counts[g], len(cell)) for g in ("C", "P", "H")) + " |")
    lines += ["", ("The `all` rows are the sample's mix (all FN, FP capped at 40, 30 random TP), not an estimate over "
                   "every reason of the model."), ""]

    commented = [row for row in rows if row["comment"]]
    lines += ["### E6.2 — Comments", "",
              (f"{len(commented)} of {len(rows)} rated rows have a comment. Identical comments (spaces, final full "
               "stop and case aside) are counted together; the text is the first spelling, verbatim."), ""]
    if commented:
        lines += ["| comment | count | grades | models | outcomes | ids |", "|---|---|---|---|---|---|"]
        groups: dict[str, list[dict]] = {}
        for row in commented:
            groups.setdefault(comment_key(row["comment"]), []).append(row)
        for group in sorted(groups.values(), key=lambda g: (-len(g), g[0]["id"])):
            tally = {name: ", ".join(f"{value} {n}" for value, n in sorted(Counter(r[name] for r in group).items()))
                     for name in ("grade", "model", "outcome")}
            text = group[0]["comment"].replace("|", "\\|")
            lines.append(f"| {text} | {len(group)} | {tally['grade']} | {tally['model']} | {tally['outcome']} | "
                         f"{', '.join(r['id'] for r in group)} |")
        lines.append("")

    lines += ["### E6.3 — Automatic check, next to the grades", "",
              ("Every parsed reason of the two runs, all outcomes (spec \"Automatic check, scope\"). A reason is "
               "flagged for a number or field name that is not in its record, within the rounding tolerance. "
               "Parse failures have no reason and are counted apart."), "",
              "| model | outcome | reasons checked | wrong number | wrong field | either | parse failures (no reason) |",
              "|---|---|---|---|---|---|---|"]
    for model in models:
        for kind in (*OUTCOMES, "TN", "all"):
            cell = [row for row in checks if row["model"] == model and kind in ("all", row["outcome"])]
            number = sum(_flag(row, "wrong_number") for row in cell)
            name = sum(_flag(row, "wrong_field") for row in cell)
            either = sum(_flag(row, "wrong_number") or _flag(row, "wrong_field") for row in cell)
            failed = sum(n for (m, k), n in failures.items() if m == model and kind in ("all", k))
            lines.append(f"| {model} | {kind} | {len(cell)} | {rate(number, len(cell))} | {rate(name, len(cell))} | "
                         f"{rate(either, len(cell))} | {failed} |")
    lines += ["", "In the rating sample, rows the check flagged (wrong number or field), per grade:", "",
              "| model | C (Σ) | P (Μ) | H (Ε) |", "|---|---|---|---|"]
    for model in models:
        cells = []
        for grade in ("C", "P", "H"):
            cell = [row for row in rows if row["model"] == model and row["grade"] == grade]
            cells.append(f"{sum(_flag(r, 'wrong_number') or _flag(r, 'wrong_field') for r in cell)}/{len(cell)}")
        lines.append(f"| {model} | " + " | ".join(cells) + " |")
    lines.append("")

    lines += ["### E6.4 — Examples, quoted verbatim", "",
              ("Drawn with `random.Random(20261020)` from the rows in id order: one H and one P per model, then one C "
               "(spec \"Report (B4)\"). The record is the one the rater saw."), ""]
    for row in pick_examples(rows, models):
        record = "; ".join(line for line in str(row["record"]).splitlines())
        lines += [(f"**{row['id']}** · {row['model']} · {row['outcome']} · true label {row['true_label']} · "
                   f"model label {row['label_pred']} · grade {row['grade']} "
                   f"({next(k for k, v in GRADES.items() if v == row['grade'])})"), "",
                  f"- record: `{record}`",
                  f"- reason: \"{row['reason']}\""]
        if row["comment"]:
            lines.append(f"- comment: {row['comment']}")
        lines.append("")
    return lines


def splice_section(summary: str, section: Sequence[str]) -> str:
    """Put the E6 section into the summary: replace an earlier one, else insert it before the per-detector detail."""
    lines = summary.split("\n")
    text = list(section)
    if SECTION in lines:
        start = lines.index(SECTION)
        end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    elif _SECTION_BEFORE in lines:
        start = end = lines.index(_SECTION_BEFORE)
    else:
        start = end = len(lines)
        text = ["", *text]
    return "\n".join(lines[:start] + text + lines[end:])


# --------------------------------------------------------------------------- CLI


def _load(args: argparse.Namespace) -> tuple[list[Item], list[Item]]:
    from ptyxiaki.eval.compare import DEFAULT_CAPTURES, load_capture

    logging.disable(logging.WARNING)  # the evaluation filter logs every protected-host drop
    try:
        captures = [load_capture(path) for path in DEFAULT_CAPTURES]
        items = collect(captures)
    finally:
        logging.disable(logging.NOTSET)
    run_check(items)
    sample = draw_sample(items, [name for name, _ in RUNS])
    return items, sample


def cmd_check(args: argparse.Namespace) -> int:
    items, _ = _load(args)
    decided = [item for item in items if item.check is not None]
    write_csv([_item_row(item) for item in decided], CHECK_FIELDS, args.out)
    failures = Counter((item.model, item.outcome) for item in items if not item.parsed)
    flagged = sum(1 for item in decided if item.check.wrong_number or item.check.wrong_field)
    print(f"checked {len(decided)} reasons, {flagged} flagged -> {args.out}", file=sys.stderr)
    print(f"no reason (parse failures): {dict(sorted(failures.items()))}", file=sys.stderr)
    return 0


def cmd_sheet(args: argparse.Namespace) -> int:
    _, sample = _load(args)
    out = Path(args.dir)
    guide = Path(args.guide).read_text(encoding="utf-8")
    rows = build_sheet(sample, guide, out / "rating-sheet.xlsx")
    write_csv([_item_row(item) for item in sorted(sample, key=lambda item: item.sample_id)], KEY_FIELDS,
              out / "key.csv")
    print(f"rating sheet: {rows} rows -> {out / 'rating-sheet.xlsx'}; key -> {out / 'key.csv'}", file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    items, sample = _load(args)
    out = Path(args.dir)
    key = read_csv(out / "key.csv")
    if [(row["id"], row["model"]) for row in sorted(key, key=lambda r: r["id"])] != sorted(
            (item.sample_id, item.model) for item in sample):
        raise SystemExit("key.csv does not match the sample drawn again from the runs")
    rows = join_key(read_grades(out / "rating-sheet.xlsx"), key)
    checks = read_csv(out / "auto-check.csv")
    if len(checks) != sum(1 for item in items if item.check is not None):
        raise SystemExit("auto-check.csv does not match the check run again on the runs")
    failures = Counter((item.model, item.outcome) for item in items if not item.parsed)
    sources = {name: f"`{(out / file).as_posix()}`" for name, file in
               (("sheet", "rating-sheet.xlsx"), ("key", "key.csv"), ("check", "auto-check.csv"))}
    section = render_report(rows, checks, failures, [name for name, _ in RUNS], sources)
    summary = Path(args.summary)
    summary.write_text(splice_section(summary.read_text(encoding="utf-8"), section), encoding="utf-8")
    print(f"E6 report: {len(rows)} graded rows -> {summary}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval.explain", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_check = sub.add_parser("check", help="automatic check of every reason (spec E6)")
    p_check.add_argument("-o", "--out", default=f"{DEFAULT_DIR}/auto-check.csv")
    p_check.set_defaults(func=cmd_check)
    p_sheet = sub.add_parser("sheet", help="blind rating sheet and its key (spec E6)")
    p_sheet.add_argument("-d", "--dir", default=DEFAULT_DIR)
    p_sheet.add_argument("--guide", default=DEFAULT_GUIDE)
    p_sheet.set_defaults(func=cmd_sheet)
    p_report = sub.add_parser("report", help="the E6 report (B4) into the evaluation summary")
    p_report.add_argument("-d", "--dir", default=DEFAULT_DIR)
    p_report.add_argument("--summary", default="experiments/evaluation-3b-summary.md")
    p_report.set_defaults(func=cmd_report)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
