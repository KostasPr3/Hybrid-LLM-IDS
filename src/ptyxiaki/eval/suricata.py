"""Phase 3B spec E5: Suricata alerts (eve.json) as per-window predictions.

Suricata runs offline on the same PCAP (`suricata -r eval-0N.pcap`, ET Open,
no tuning). This module turns its `eve.json` into alerts shaped like the
rules' and the LLM's, so the same evaluation filter and the same metrics score
it.

Alert -> window (E5): an alert counts for the record with the alert's
`src_ip` whose window `[ts, window_end)` contains the alert's `timestamp`
(the extractor's 2.0 s grid); for the sids in `DEST_ATTRIBUTED_SIDS` (E5b:
the tuned port scan, which counts the Victim's replies) it is the alert's
`dest_ip` instead. An alert with no such record is counted as
unmatched and reported, never dropped silently. Several alerts in one window
make one prediction: `predictions_from_alerts` keeps one per window, a mapped
class before `ATTACK_OTHER` and then the fixed class order (all Suricata
alerts have confidence 1.0).

Signature -> class (E5, fixed before the run): keywords in `alert.signature`
and `alert.category`, case-insensitive, whole words, tried in the spec's
order; the first match wins. Anything else is `ATTACK_OTHER`: an attack in the
binary metrics, never a correct class.

Engine/decoder events (spec E5 amendment of 2026-10-21): an alert whose
signature starts with "SURICATA " (e.g. "SURICATA TCPv4 invalid checksum")
reports the engine's view of a packet, not an attack. With
`exclude_engine_events` such an alert is counted in the signature table but
never mapped to a window; the main Suricata row excludes them and an
all-alerts row is reported next to it.
"""

from __future__ import annotations

import bisect
import gzip
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ptyxiaki.detect.rules.engine import Alert, record_src_macs
from ptyxiaki.detect.rules.filters import AlertFilter
from ptyxiaki.eval.timeutil import parse_iso

#: The class of a Suricata alert whose signature maps to none of the six attack types.
ATTACK_OTHER = "ATTACK_OTHER"

#: The signature prefix of Suricata's own engine/decoder events (E5 amendment of 2026-10-21).
ENGINE_EVENT_PREFIX = "SURICATA "

#: Signature ids whose alert counts for the window of its `dest_ip` (spec E5b review, 2026-10-21):
#: the tuned port scan counts the Victim's RST-ACK replies, so the scanner is the destination.
DEST_ATTRIBUTED_SIDS = frozenset({1000001})


def _words(*alternatives: str) -> str:
    return r"\b(?:" + "|".join(alternatives) + r")\b"


#: (class, keyword groups that must all match), in the spec's order (E5).
SIGNATURE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("PORT_SCAN", (_words("scan"), _words("port", "ports", "nmap"))),
    ("SYN_FLOOD", (_words("syn"), _words("flood", "flooding"))),
    ("UDP_FLOOD", (_words("udp"), _words("flood", "flooding"))),
    ("ICMP_FLOOD", (_words("icmp", "ping"), _words("flood", "flooding", "sweep"))),
    ("HTTP_FLOOD", (_words("http", "web"), _words("flood", "flooding", "dos", "ddos"))),
    ("SSH_BRUTEFORCE", (_words("ssh"), _words("brute", "bruteforce", "brute-force", "scan"))),
)


def signature_class(signature: str, category: str = "") -> str:
    """The attack class for one alert's signature and category (E5 keyword table)."""
    text = f"{signature} {category}".lower()
    for attack_type, groups in SIGNATURE_RULES:
        if all(re.search(group, text) for group in groups):
            return attack_type
    return ATTACK_OTHER


def is_engine_event(signature: str) -> bool:
    """True for a Suricata engine/decoder event ("SURICATA ..."), not a detection rule."""
    return signature.startswith(ENGINE_EVENT_PREFIX)


@dataclass
class SuricataAlerts:
    """One capture's Suricata alerts, mapped to windows and classes."""

    alerts: list[dict]  # Alert dicts, one per eve alert that matched a record
    unmatched: int  # eve alerts with no record of their src_ip containing their timestamp
    signatures: Counter = field(default_factory=Counter)  # (signature, category, class) -> alerts
    windows: dict[tuple[str, str, str], set] = field(default_factory=dict)  # same key -> window keys
    excluded: Counter = field(default_factory=Counter)  # same key -> engine events left out of the windows


def read_eve_alerts(path: str | Path) -> list[dict]:
    """The `event_type: alert` lines of an eve.json (or a gzipped one, `.gz`), in file order."""
    alerts: list[dict] = []
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} line {number}: not JSON: {exc}") from exc
            if isinstance(event, dict) and event.get("event_type") == "alert":
                alerts.append(event)
    return alerts


def map_alerts(records: Sequence[dict], events: Sequence[dict],
               exclude_engine_events: bool = False) -> SuricataAlerts:
    """Map eve alerts to the records' windows (E5); no filter applied yet."""
    windows: dict[str, list[tuple[float, float, int]]] = {}
    for index, record in enumerate(records):
        start, end = parse_iso(record.get("ts")), parse_iso(record.get("window_end"))
        if start is not None and end is not None:
            windows.setdefault(record.get("src_ip"), []).append((start, end, index))
    for spans in windows.values():
        spans.sort()
    starts = {src: [span[0] for span in spans] for src, spans in windows.items()}

    result = SuricataAlerts(alerts=[], unmatched=0)
    for event in events:
        info = event.get("alert") or {}
        signature, category = str(info.get("signature", "")), str(info.get("category", ""))
        attack_type = signature_class(signature, category)
        key = (signature, category, attack_type)
        result.signatures[key] += 1
        result.windows.setdefault(key, set())
        if exclude_engine_events and is_engine_event(signature):
            result.excluded[key] += 1
            continue
        side = "dest_ip" if info.get("signature_id") in DEST_ATTRIBUTED_SIDS else "src_ip"
        moment, src = parse_iso(event.get("timestamp")), event.get(side)
        spans = windows.get(src, [])
        position = bisect.bisect_right(starts.get(src, []), moment) - 1 if moment is not None else -1
        if position < 0 or not spans[position][0] <= moment < spans[position][1]:
            result.unmatched += 1
            continue
        record = records[spans[position][2]]
        result.windows[key].add((record.get("ts"), record.get("window_end"), src))
        result.alerts.append(asdict(Alert(
            ts=record.get("ts"),
            window_end=record.get("window_end"),
            src_ip=src,
            rule=attack_type.lower(),
            attack_type=attack_type,
            severity="medium",
            confidence=1.0,
            evidence={"detector": "suricata", "signature": signature, "category": category,
                      "signature_id": info.get("signature_id")},
            description=f"Suricata: {signature}",
            src_macs=record_src_macs(record),
        )))
    return result


def filter_alerts(alerts: Sequence[dict], alert_filter: AlertFilter) -> list[dict]:
    """The alerts that survive the shared evaluation filter, as dicts."""
    kept: list[dict] = []
    for alert in alerts:
        item = Alert(**{**alert, "src_macs": tuple(alert.get("src_macs") or ())})
        kept.extend(asdict(survivor) for survivor in alert_filter.apply([item]))
    return kept
