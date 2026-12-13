"""The "Επισκόπηση" (SOC overview) data (Phase 4B spec D13, D14, D15, D16), for a recorded run replayed in time.

Only the run's own files (spec D2): the manifest, the detector's alerts
(stdout), the `--mitigation-log`, the `--hybrid-log` and the summary at the end
of its stderr. The per-episode times are T8's (`eval.t8.episode_timings`), so
the page and `experiments/hybrid/a7/t8.md` cannot disagree.

Everything here is plain data: no Streamlit import, so the tests can check it.
Every string the page shows is built here from validated fields (IPs through
`ipaddress`, classes and routes from closed sets); free text from a log or the
LLM is never put into a label, a tag or markdown (spec D7).
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.label import Episode, load_manifest
from ptyxiaki.eval.t8 import (
    BLOCK_EVENTS,
    EpisodeTiming,
    episode_spans,
    episode_timings,
    percentile,
    read_lines,
    read_run_summary,
)

# --- fixed semantics (spec D16) -----------------------------------------------------------------

#: MITRE ATT&CK technique per class. TO BE CONFIRMED on attack.mitre.org before the thesis cites them (spec D16).
MITRE = {
    "SSH_BRUTEFORCE": "T1110",
    "PORT_SCAN": "T1046",
    "SYN_FLOOD": "T1498",
    "UDP_FLOOD": "T1498",
    "ICMP_FLOOD": "T1498",
    "HTTP_FLOOD": "T1499",
}
CLASSES = frozenset(MITRE)
SHORT = {"SSH_BRUTEFORCE": "SSH", "HTTP_FLOOD": "HTTP", "PORT_SCAN": "Scan", "SYN_FLOOD": "SYN",
         "UDP_FLOOD": "UDP", "ICMP_FLOOD": "ICMP"}

HIGH, MEDIUM = "ΥΨΗΛΗ", "ΜΕΣΑΙΑ"


def severity(route: str | None) -> str | None:
    """Spec D16: from the hybrid's route only. The alert's own `severity` field ("high") is ignored."""
    if route in ("CLEAR_ATTACK", "CONFIRM"):
        return HIGH
    if route == "ESCALATE":
        return MEDIUM
    return None


ROLES = {"192.168.56.10": "attacker", "192.168.56.40": "client", "192.168.56.20": "victim",
         "192.168.56.30": "defender"}
#: The timeline's rows, top to bottom (spec D16): the evaluated sources, then the filtered ones.
HOSTS = ("192.168.56.10", "192.168.56.40", "192.168.56.20", "192.168.56.30")
#: Sources the evaluation filter leaves out (protected .20, whitelist .30), shown faint (spec D16).
FILTERED = {"192.168.56.20": "εκτός αξιολόγησης · protected (ποτέ block, ποτέ στο LLM)",
            "192.168.56.30": "εκτός αξιολόγησης · whitelist (αισθητήρας)"}
IPMAC = frozenset({"verified", "unverified", "multiple", "off"})
ROUTES = frozenset({"CLEAR_ATTACK", "CONFIRM", "ESCALATE", "CLEAR_BENIGN"})
MODEL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,40}$")
REASON_RE = re.compile(r"^([a-z0-9_]{1,40})=(-?\d+(?:\.\d+)?) in \[(-?\d+(?:\.\d+)?), (-?\d+(?:\.\d+)?)\)$")
#: Live (spec D14): a new incident when two attack decisions of one IP are more than this apart.
INCIDENT_GAP_S = 60.0


def short_ip(ip: str) -> str:
    return "." + ip.rsplit(".", 1)[-1]


def host_label(ip: str) -> str:
    role = ROLES.get(ip)
    return f"{short_ip(ip)} {role}" if role else ip


def dec(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def num(text: str) -> str:
    """A number from a log, as the page writes it: `48.5` -> `48,5`, `45` -> `45`."""
    return text.replace(".", ",")


def zone_text(route_reason: str | None) -> str | None:
    """`http_flood=48.5 in [45, 78)` -> `http_flood=48,5 ∈ [45, 78)`; None when it is not in that exact form."""
    match = REASON_RE.match(route_reason or "")
    if not match:
        return None
    feature, value, low, high = match.groups()
    return f"{feature}={num(value)} ∈ [{num(low)}, {num(high)})"


def clock(t: float, millis: bool = False) -> str:
    stamp = datetime.fromtimestamp(t, timezone.utc)
    return stamp.strftime("%H:%M:%S.%f")[:10] if millis else stamp.strftime("%H:%M:%S")


def datetime_utc(t: float) -> datetime:
    return datetime.fromtimestamp(t, timezone.utc)


def epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def safe_epoch(ts: object) -> float | None:
    try:
        return epoch(ts) if isinstance(ts, str) else None
    except ValueError:
        return None


def number(value: object) -> float | None:
    """A float from a log field, or None (never raises: a live log can hold anything)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def valid_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


# --- the run's files ------------------------------------------------------------------------------

@dataclass(frozen=True)
class RunFiles:
    name: str
    manifest: Path
    alerts: Path
    mitigation: Path
    hybrid: Path
    run_log: Path
    measure: Path | None = None

    def paths(self) -> list[Path]:
        return [self.manifest, self.alerts, self.mitigation, self.hybrid, self.run_log, self.measure]


A7_DIR = Path("experiments/hybrid/a7")
#: The recorded runs the page can replay (spec D7: a fixed list, never a path typed in the page).
RUNS = {
    "a7-demo": RunFiles("a7-demo", A7_DIR / "a7-demo.manifest.jsonl", A7_DIR / "alerts.jsonl",
                        A7_DIR / "mitigation.jsonl", A7_DIR / "hybrid-log.jsonl", A7_DIR / "run_log.txt",
                        A7_DIR / "measure.jsonl"),
}


def parse_line(text: str) -> dict | None:
    """One JSON object from one log line, after an optional `HH:MM:SS.mmm ` prefix (A7's `ts` filter); else None."""
    text = text.strip()
    if not text:
        return None
    if not text.startswith("{"):
        text = text.partition(" ")[2]
    try:
        line = json.loads(text)
    except json.JSONDecodeError:
        return None
    return line if isinstance(line, dict) else None


def read_alerts(path: Path) -> list[dict]:
    """The detector's stdout: one JSON alert per line (lines that are not JSON objects are skipped)."""
    return [line for line in map(parse_line, path.read_text(encoding="utf-8").splitlines()) if line is not None]


class LiveTail:
    """Follow one growing JSONL file from an offset, with bounded memory (spec D5, B1).

    - A missing file is not an error: `warning` says so and nothing is read.
    - Only whole lines are parsed: a half-written last line waits for its newline.
    - A file that shrank or was replaced (truncate / rewrite) is read again from the start.
    - A line that is not a JSON object is counted in `bad`, never fatal.
    - At most `max_lines` parsed lines are kept, and one poll reads at most `chunk` bytes.
    """

    def __init__(self, path: str | Path, max_lines: int = 20000, chunk: int = 4 << 20) -> None:
        self.path = Path(path)
        self.lines: deque[dict] = deque(maxlen=max_lines)
        self.chunk = chunk
        self.offset = 0
        self.identity: tuple | None = None
        self.partial = b""
        self.bad = 0
        self.resets = 0
        self.warning: str | None = None

    def poll(self) -> list[dict]:
        try:
            info = os.stat(self.path)
        except OSError:
            self.warning = f"{self.path.name}: δεν υπάρχει (ακόμα)"
            return list(self.lines)
        self.warning = None
        identity = (info.st_dev, info.st_ino)
        if self.identity is not None and (identity != self.identity or info.st_size < self.offset):
            self.lines.clear()
            self.offset, self.partial = 0, b""
            self.resets += 1
            self.warning = f"{self.path.name}: ξαναγράφτηκε· διαβάζεται από την αρχή"
        self.identity = identity
        if info.st_size > self.offset:
            with open(self.path, "rb") as handle:
                handle.seek(self.offset)
                data = handle.read(min(self.chunk, info.st_size - self.offset))
            self.offset += len(data)
            data = self.partial + data
            *whole, self.partial = data.split(b"\n")
            for raw in whole:
                line = parse_line(raw.decode("utf-8", errors="replace"))
                if line is None:
                    if raw.strip():
                        self.bad += 1
                    continue
                self.lines.append(line)
        return list(self.lines)


def read_json_file(path: str | Path) -> tuple[dict | None, str | None]:
    """A small JSON file rewritten atomically by the detector (stats, pending); (None, warning) when unusable."""
    try:
        with open(path, encoding="utf-8") as handle:
            body = json.load(handle)
    except FileNotFoundError:
        return None, f"{Path(path).name}: δεν υπάρχει (ακόμα)"
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None, f"{Path(path).name}: δεν διαβάζεται (άκυρο JSON;)"
    if not isinstance(body, dict):
        return None, f"{Path(path).name}: δεν είναι αντικείμενο JSON"
    return body, None


# --- the replayed run -------------------------------------------------------------------------------

@dataclass(frozen=True)
class Block:
    """One continuous block of an IP: applied, kept alive by refreshes, until its TTL ran out."""

    ip: str
    start: float
    end: float
    attack_type: str
    unblocked: bool = False  # ended by an operator unblock (Part II), not by its TTL


@dataclass(frozen=True)
class Alert:
    t: float  # decision time: its block_pending's `t` (approve), else t_alert (auto), else the window end
    ip: str
    attack_type: str
    route: str | None
    window_start: float
    window_end: float
    zone: str | None
    in_episode: bool  # inside an episode span of the same source (T8's span: t_end + 60 s, cut at the next one)
    event: dict | None  # the mitigation event of this alert
    decided_by: str = "κανόνας"  # κανόνας / LLM / fallback κανόνα
    confidence: float | None = None
    reason: str | None = None  # the LLM's text: UNTRUSTED, shown only as plain text (spec D7)
    rule: str = ""


@dataclass(frozen=True)
class Event:
    t: float
    tag: str  # from TAGS only
    message: str


#: The event stream's tags (spec D16), each with its colour role; nothing else can be a tag.
TAGS = {"ESCALATE": "pending", "CONFIRM": "pending", "LLM_REJECTED": "false", "BLOCK_APPLIED": "blocked",
        "BLOCK_REFRESHED": "blocked", "BLOCK_REFUSED": "healthy", "BLOCK_EXPIRED": "muted", "PENDING": "pending",
        "APPROVED": "healthy", "REJECTED": "false", "PENDING_EXPIRED": "muted", "UNBLOCKED": "healthy",
        "UNBLOCK_REFUSED": "muted"}
#: The console's mitigation-log events (spec T7) -> their stream tag.
APPROVAL_TAGS = {"block_pending": "PENDING", "pending_approved": "APPROVED", "pending_rejected": "REJECTED",
                 "pending_expired": "PENDING_EXPIRED", "unblocked": "UNBLOCKED", "unblock_refused": "UNBLOCK_REFUSED"}
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


@dataclass
class Run:
    name: str
    episodes: list[Episode]
    alerts: list[Alert]
    blocks: list[Block]
    events: list[Event]
    hybrid: list[dict]
    timings: list[EpisodeTiming]
    summary: dict[str, float]
    model: str | None
    start: float
    end: float
    measure: list[dict] = field(default_factory=list)
    live: bool = False
    traffic_offset: float | None = None  # a --pcap-realtime replay: the shown traffic times are shifted by this
    warnings: list[str] = field(default_factory=list)
    stats: dict | None = None  # live: the --stats-file body (spec D15)
    # --llm-block approve: (ip, t) of every new pending (block_pending with refreshed: false), by time
    pendings: list[tuple[str, float]] = field(default_factory=list)


def _blocks(events: list[dict]) -> list[Block]:
    """One Block per continuous block of an IP; an operator's `unblocked` ends it there (review of 03/11)."""
    blocks: list[Block] = []
    open_: dict[str, Block] = {}
    for event in sorted((e for e in events if e.get("event") in (*BLOCK_EVENTS, "unblocked")
                         and e.get("t_applied") is not None), key=lambda e: float(e["t_applied"])):
        ip = valid_ip(event.get("ip"))
        if ip is None:
            continue
        t = float(event["t_applied"])
        current = open_.get(ip)
        if event.get("event") == "unblocked":
            if current is not None and current.start <= t < current.end:
                blocks.append(Block(ip, current.start, t, current.attack_type, unblocked=True))
                del open_[ip]
            continue
        ttl = float(event.get("ttl") or 0)
        if current is not None and t <= current.end:
            open_[ip] = Block(ip, current.start, max(current.end, t + ttl), current.attack_type)
        else:
            if current is not None:
                blocks.append(current)
            kind = str(event.get("attack_type"))
            open_[ip] = Block(ip, t, t + ttl, kind if kind in CLASSES else "")
    blocks.extend(open_.values())
    return sorted(blocks, key=lambda b: b.start)


def _event_message(event: dict, ip: str) -> str:
    kind = str(event.get("attack_type"))
    parts = [ip, kind if kind in CLASSES else "?"]
    if event.get("ttl") is not None:
        parts.append(f"ttl={int(float(event['ttl']))}s")
    if event.get("t_applied") is not None and event.get("t_alert") is not None:
        parts.append(f"mitigation={dec(float(event['t_applied']) - float(event['t_alert']), 3)} s")
    ipmac = str(event.get("ipmac"))
    if ipmac in IPMAC:
        parts.append(f"ipmac={ipmac}")
    return "  ".join(parts)


def who(evidence: dict) -> str:
    """Who decided an alert: the rule, the LLM, or the rule's fallback (from the evidence's fixed fields)."""
    if evidence.get("confirm_fallback_rule") or evidence.get("fallback"):
        return "fallback κανόνα"
    return "LLM" if evidence.get("detector") == "llm" else "κανόνας"


def load_run(files: RunFiles) -> Run:
    measure = read_lines(files.measure) if files.measure is not None and Path(files.measure).exists() else []
    return build_run(files.name, load_manifest(str(files.manifest)), read_lines(files.mitigation),
                     read_lines(files.hybrid), read_alerts(files.alerts), read_run_summary(files.run_log), measure)


LIVE_FILES = {"alerts": "alerts.jsonl", "mitigation": "mitigation.jsonl", "hybrid": "hybrid-log.jsonl",
              "stats": "stats.json", "console": "console"}


class LiveSource:
    """The live run's folder (`--live-dir`, spec D5): one tail per log, re-polled on every page refresh."""

    def __init__(self, folder: str | Path, manifest: str | Path | None = None) -> None:
        self.folder = Path(folder).expanduser()
        self.manifest = Path(manifest).expanduser() if manifest else None
        self.tails = {key: LiveTail(self.folder / LIVE_FILES[key]) for key in ("alerts", "mitigation", "hybrid")}

    def load(self) -> Run:
        alerts, mitigation, hybrid = (self.tails[k].poll() for k in ("alerts", "mitigation", "hybrid"))
        warnings = [w for w in (tail.warning for tail in self.tails.values()) if w]
        warnings += [f"{tail.path.name}: {tail.bad} γραμμές δεν ήταν JSON" for tail in self.tails.values() if tail.bad]
        stats, problem = read_json_file(self.folder / LIVE_FILES["stats"])
        if problem:
            warnings.append(problem)
        episodes: list[Episode] = []
        if self.manifest is not None:
            try:
                episodes = load_manifest(str(self.manifest))
            except (OSError, ValueError) as exc:
                warnings.append(f"manifest: {exc}")
        summary = dict((stats or {}).get("counters") or {})
        offset = traffic_offset(stats)
        run = build_run(self.folder.name, episodes, mitigation, hybrid, alerts, summary, [], live=True,
                        offset=offset or 0.0)
        run.traffic_offset = offset
        run.warnings = warnings
        run.stats = stats
        return run


#: A shift larger than this is not a replay of ours (ten years): ignored.
MAX_OFFSET_S = 10 * 365 * 86400.0


def traffic_offset(stats: dict | None) -> float | None:
    """The `traffic_offset` of a --pcap-realtime run's stats file (wall time - traffic time), or None (amendment 03/11)."""
    value = number((stats or {}).get("traffic_offset")) if isinstance(stats, dict) else None
    if value is None or not math.isfinite(value) or abs(value) > MAX_OFFSET_S:
        return None
    return value


def offset_text(seconds: float) -> str:
    """`+1 ημ. 03:12:45`, `+00:00:12`: the shift of the traffic times, for the top bar."""
    sign = "−" if seconds < 0 else "+"
    total = int(round(abs(seconds)))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    clock_ = f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{sign}{days} ημ. {clock_}" if days else f"{sign}{clock_}"


def shifted_label(base: str, offset: float | None) -> str:
    """The REPLAY / LIVE pill: says when the traffic times on the page are shifted (amendment of 03/11/2026)."""
    return base if not offset else f"{base} · χρόνοι κίνησης μετατοπισμένοι κατά {offset_text(offset)}"


def build_run(name: str, episodes: list[Episode], mitigation: list[dict], hybrid: list[dict], raw_alerts: list[dict],
              summary: dict, measure: list[dict], live: bool = False, offset: float = 0.0) -> Run:
    """The page's view of a run. `offset` (a --pcap-realtime replay) moves the traffic times (the windows, the
    manifest's episodes, the hybrid log's `ts`) onto the run's clock, for what the page shows only; the files are
    never changed."""
    if offset:
        episodes = [replace(e, t_start=e.t_start + offset, t_end=e.t_end + offset) for e in episodes]
    # A live log can hold anything (spec D5): keep only lines whose times are numbers or absent.
    def numeric(line: dict, keys: tuple[str, ...]) -> bool:
        return all(line.get(k) is None or number(line.get(k)) is not None for k in keys)

    mitigation = [e for e in mitigation if numeric(e, ("t_alert", "t_applied", "ttl"))]
    hybrid = [x for x in hybrid if numeric(x, ("logged_at", "queue_wait_ms"))]
    spans = list(zip(episodes, episode_spans(episodes)))
    by_window = {(e.get("ip"), e.get("window_end")): e for e in mitigation if e.get("t_alert") is not None}
    # --llm-block approve: the alert became a pending, and the pending's creation (`t` of its first block_pending)
    # is the decision time, what `t_alert` is with auto (spec, τροποποίηση 04/11). It comes before the t_alert of
    # the same window: an approved block's t_alert is the operator's approval, not the detection (B3 #2, 04/11).
    pending_at: dict[tuple, float] = {}
    pendings: list[tuple[str, float]] = []
    for e in mitigation:
        if e.get("event") == "block_pending" and number(e.get("t")) is not None:
            pending_at.setdefault((e.get("ip"), e.get("window_end")), float(e["t"]))
            ip = valid_ip(e.get("ip"))
            if e.get("refreshed") is False and ip is not None:
                pendings.append((ip, float(e["t"])))
    pendings.sort(key=lambda p: p[1])

    alerts = []
    model = None
    for line in raw_alerts:
        ip = valid_ip(line.get("src_ip"))
        if ip is None or not line.get("ts") or not line.get("window_end"):
            continue
        evidence = line.get("evidence") if isinstance(line.get("evidence"), dict) else {}
        route = evidence.get("route") if evidence.get("route") in ROUTES else None
        if model is None and MODEL_RE.match(str(evidence.get("model") or "")):
            model = str(evidence["model"])
        kind = str(line.get("attack_type"))
        start, end = safe_epoch(line["ts"]), safe_epoch(line["window_end"])
        if start is None or end is None:
            continue
        start, end = start + offset, end + offset
        event = by_window.get((ip, line["window_end"]))
        t = pending_at.get((ip, line["window_end"]))
        if t is None:
            t = float(event["t_alert"]) if event else end
        inside = any(e.src_ip == ip and e.t_start <= start <= stop for e, stop in spans)
        confidence = line.get("confidence")
        reason = evidence.get("reason")
        alerts.append(Alert(t, ip, kind if kind in CLASSES else "?", route, start, end,
                            zone_text(evidence.get("route_reason")), inside, event, who(evidence),
                            float(confidence) if isinstance(confidence, (int, float)) else None,
                            reason if isinstance(reason, str) else None, str(line.get("rule") or "")))
    alerts.sort(key=lambda a: a.t)

    blocks = _blocks(mitigation)
    events: list[Event] = []
    for line in hybrid:
        ip = valid_ip(line.get("src_ip"))
        if ip is None or line.get("outcome") != "decided" or line.get("logged_at") is None:
            continue
        route = line.get("route") if line.get("route") in ("ESCALATE", "CONFIRM") else None
        if route is None:
            continue
        zone = zone_text(line.get("route_reason")) or "?"
        pred = str(line.get("label_pred"))
        pred = pred if pred in CLASSES or pred == BENIGN else "?"
        if line.get("rejected_inconsistent"):
            events.append(Event(float(line["logged_at"]), "LLM_REJECTED",
                                f"{ip}  {zone} → LLM: {pred}  (ασυνεπές με τη ζώνη, H1b → BENIGN)"))
        else:
            events.append(Event(float(line["logged_at"]), route, f"{ip}  {zone} → LLM: {pred}"))
    for event in mitigation:
        ip = valid_ip(event.get("ip"))
        kind_ = str(event.get("event"))
        if ip is None:
            continue
        if kind_ in BLOCK_EVENTS and event.get("t_applied") is not None:
            events.append(Event(float(event["t_applied"]), kind_.upper(), _event_message(event, ip)))
        elif kind_ == "block_refused" and event.get("t_alert") is not None:
            events.append(Event(float(event["t_alert"]), "BLOCK_REFUSED", f"{ip}  never-block / IP↔MAC: όχι block"))
        elif kind_ in APPROVAL_TAGS:
            when = number(event.get("t")) or number(event.get("t_applied")) or number(event.get("expires"))
            if when is None:
                continue
            pid = event.get("id")
            ref = f"#{pid}  " if isinstance(pid, int) and not isinstance(pid, bool) else ""
            user = event.get("user")
            by = f"  από {user}" if isinstance(user, str) and USER_RE.match(user) else ""
            kind = str(event.get("attack_type"))
            what = kind if kind in CLASSES else ""
            events.append(Event(when, APPROVAL_TAGS[kind_], f"{ref}{ip}  {what}{by}".rstrip()))
    for block in blocks:
        if not block.unblocked:  # an unblock has its own UNBLOCKED event
            events.append(Event(block.end, "BLOCK_EXPIRED", f"{block.ip}  {block.attack_type or '?'}  (TTL)"))
    events.sort(key=lambda e: e.t)

    times = [e.t_start for e in episodes] + [a.window_start for a in alerts] + [b.start for b in blocks]
    times += [x + offset for x in (safe_epoch(line.get("ts")) for line in hybrid) if x is not None]
    ends = [e.t_end for e in episodes] + [b.end for b in blocks] + [e.t for e in events]
    now = time.time()
    start = min(times) if times else now - 300
    end = max(ends + ([now] if live else [])) if ends or live else start + 300
    return Run(name, episodes, alerts, blocks, events, hybrid, episode_timings(episodes, hybrid, mitigation),
               summary, model, start, end, measure, live, pendings=pendings)


# --- the state at the replay time ---------------------------------------------------------------------

def active_blocks(run: Run, t: float) -> list[Block]:
    return [b for b in run.blocks if b.start <= t < b.end]


def alerts_until(run: Run, t: float) -> list[Alert]:
    return [a for a in run.alerts if a.t <= t]


def alert_status(run: Run, alert: Alert, t: float) -> str:
    """Blocked / Έληξε / Σε εφαρμογή / Χωρίς block, at time t (a7 ran with automatic blocks: no approval states)."""
    event = alert.event
    if event is None or event.get("event") not in BLOCK_EVENTS:
        return "Χωρίς block"
    applied = float(event["t_applied"])
    if applied > t:
        return "Σε εφαρμογή"
    block = next((b for b in run.blocks if b.ip == alert.ip and b.start <= applied < b.end), None)
    return "Blocked" if block is not None and t < block.end else "Έληξε"


def note(alert: Alert) -> str:
    """The card's note, composed from validated fields only (spec D7)."""
    parts = []
    if alert.route == "ESCALATE":
        match = re.search(r"\[(\S+), (\S+)\)$", alert.zone or "")
        parts.append(f"Μόνο το LLM, κάτω από το κατώφλι {match.group(2)} του κανόνα" if match else "Μόνο το LLM")
    event = alert.event
    if event is not None and event.get("event") in BLOCK_EVENTS:
        what = "block" if event["event"] == "block_applied" else "ανανέωση block"
        parts.append(f"{what} {int(float(event.get('ttl') or 0))} s")
        parts.append(f"mitigation {dec(float(event['t_applied']) - float(event['t_alert']), 3)} s")
        if str(event.get("ipmac")) in IPMAC:
            parts.append(f"ipmac {event['ipmac']}")
    return " · ".join(parts)


@dataclass(frozen=True)
class Kpis:
    alerts: int
    high: int
    medium: int
    blocks: list[Block]
    mttd: float | None
    mttd_parts: list[tuple[str, float]]
    ttb: float | None
    ttb_parts: list[tuple[str, float]]
    queue_p95_s: float | None
    llm_calls: int
    llm_dropped: int


def kpis(run: Run, t: float) -> Kpis:
    seen = alerts_until(run, t)
    detect = []
    for x in run.timings:
        name = SHORT.get(x.episode.attack_type, x.episode.attack_type)
        # The earlier of T8's first t_alert and the first new pending (block_pending, refreshed: false) of the
        # episode's source within its span (spec, τροποποίηση 04/11). With --llm-block approve an approved block's
        # t_alert is the operator's approval, so T8 alone would count the operator as detection time (B3 #2).
        found = []
        if x.first_alert is not None and float(x.first_alert["t_alert"]) <= t:
            found.append(float(x.first_alert["t_alert"]))
        found += [p for ip, p in run.pendings if ip == x.episode.src_ip and x.episode.t_start <= p <= min(x.span_end, t)]
        if found:
            detect.append((name, min(found) - x.episode.t_start))
    block = [(SHORT.get(x.episode.attack_type, x.episode.attack_type), x.block_s) for x in run.timings
             if x.first_block is not None and float(x.first_block["t_applied"]) <= t]
    decided = [line for line in run.hybrid if line.get("route") == "ESCALATE" and line.get("outcome") == "decided"
               and line.get("logged_at") is not None and float(line["logged_at"]) <= t]
    waits = [float(line["queue_wait_ms"]) for line in decided if line.get("queue_wait_ms") is not None]
    dropped = sum(1 for line in run.hybrid if line.get("outcome") == "dropped"
                  and line.get("logged_at") is not None and float(line["logged_at"]) <= t)
    p95 = percentile(waits, 95) if waits else None

    def mean(values):
        return sum(v for _, v in values) / len(values) if values else None

    return Kpis(len(seen), sum(1 for a in seen if severity(a.route) == HIGH),
                sum(1 for a in seen if severity(a.route) == MEDIUM), active_blocks(run, t),
                mean(detect), detect, mean(block), block, None if p95 is None else p95 / 1000.0,
                len(decided), dropped)


@dataclass(frozen=True)
class Incident:
    """Spec D14: one attack of the manifest, or a group of attack decisions with no attack in the manifest."""

    ip: str
    start: float
    end: float
    attack_type: str
    in_manifest: bool


def incidents(run: Run, t: float) -> list[Incident]:
    found = [Incident(e.src_ip, e.t_start, e.t_end, e.attack_type, True) for e in run.episodes if e.t_start <= t]
    loose = sorted((a for a in alerts_until(run, t) if not a.in_episode), key=lambda a: (a.ip, a.t))
    group: list[Alert] = []
    for alert in loose + [None]:
        if group and (alert is None or alert.ip != group[-1].ip or alert.t - group[-1].t > INCIDENT_GAP_S):
            found.append(Incident(group[0].ip, group[0].window_start, group[-1].window_end, group[0].attack_type, False))
            group = []
        if alert is not None:
            group.append(alert)
    return sorted(found, key=lambda i: i.start)


def node_state(run: Run, ip: str, t: float) -> str:
    """The topology's state of a host: protected / sensor (fixed roles), blocked, or normal."""
    if ip == "192.168.56.20":
        return "protected"
    if ip == "192.168.56.30":
        return "sensor"
    return "blocked" if any(b.ip == ip for b in active_blocks(run, t)) else "normal"


def mmss(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    return f"{seconds // 60}:{seconds % 60:02d}"


@dataclass(frozen=True)
class IncidentDetail:
    """One incident card (spec D14)."""

    incident: Incident
    first_alert: Alert | None
    first_block: Block | None
    block_state: str  # "ενεργό" / "έληξε" / "κανένα"
    packets: dict | None  # measure.jsonl: attacker packets / Victim replies before and after the block


def incident_details(run: Run, t: float) -> list[IncidentDetail]:
    out = []
    for inc in incidents(run, t):
        stop = inc.end + 60.0  # T8's tail
        first_alert = next((a for a in run.alerts if a.ip == inc.ip and inc.start <= a.window_start <= stop
                            and a.t <= t), None)
        first_block = next((b for b in run.blocks if b.ip == inc.ip and inc.start <= b.start <= stop
                            and b.start <= t), None)
        state = "κανένα" if first_block is None else ("ενεργό" if t < first_block.end else "έληξε")
        packets = None
        if first_block is not None:
            packets = next((m for m in run.measure if m.get("ip") == inc.ip
                            and number(m.get("t_applied")) is not None
                            and abs(float(m["t_applied"]) - first_block.start) < 1.0), None)
        out.append(IncidentDetail(inc, first_alert, first_block, state, packets))
    return out


# --- detector counters with a Greek label (Υγεία; the code name is shown under it) -------------------

COUNTER_LABELS = {
    "records_seen": "Records που διαβάστηκαν",
    "records_invalid": "Άκυρα records",
    "alerts_raised": "Alerts πριν από τα φίλτρα",
    "rule_errors": "Σφάλματα κανόνων",
    "rule_slow": "Αργές εκτελέσεις κανόνων",
    "routed_clear_attack": "Δρομολόγηση: σαφής επίθεση",
    "routed_confirm": "Δρομολόγηση: επιβεβαίωση από το LLM",
    "routed_escalate": "Δρομολόγηση: απόφαση του LLM",
    "routed_clear_benign": "Δρομολόγηση: σαφώς καλόβουλο",
    "hybrid_coalesced": "Records που αντικατέστησε νεότερο της ίδιας πηγής",
    "llm_coalesced": "Records που αντικατέστησε νεότερο (LLM)",
    "llm_decisions": "Αποφάσεις του LLM",
    "llm_attack_decisions": "Αποφάσεις του LLM «επίθεση»",
    "llm_parse_failures": "Απαντήσεις του LLM που δεν διαβάστηκαν",
    "llm_transient_errors": "Προσωρινά σφάλματα του LLM",
    "llm_skipped_filtered": "Records που δεν πήγαν στο LLM (φίλτρο)",
    "llm_queue_dropped": "Records που χάθηκαν (γεμάτη ουρά)",
    "llm_abandoned": "Records χωρίς απόφαση στο κλείσιμο",
    "llm_callback_errors": "Σφάλματα στη συνέχεια της απόφασης",
    "llm_worker_errors": "Σφάλματα του νήματος του LLM",
    "llm_backend_refused": "Άρνηση του backend του LLM",
    "llm_queue_wait_p50_ms": "Αναμονή στην ουρά, διάμεσος (ms)",
    "llm_queue_wait_p95_ms": "Αναμονή στην ουρά, p95 (ms)",
    "llm_inference_p50_ms": "Χρόνος απάντησης του LLM, διάμεσος (ms)",
    "llm_inference_p95_ms": "Χρόνος απάντησης του LLM, p95 (ms)",
    "alerts_protected": "Αγνοήθηκαν: protected host (απαντήσεις)",
    "alerts_whitelisted": "Αγνοήθηκαν: whitelist",
    "alerts_suppressed": "Αγνοήθηκαν: χαμηλό confidence",
    "alerts_cooldown": "Αγνοήθηκαν: cooldown",
    "alerts_out_of_order": "Αγνοήθηκαν: εκτός χρονικής σειράς",
    "alerts_undated": "Alerts χωρίς χρόνο παραθύρου",
    "alerts_fired": "Alerts που βγήκαν",
    "capture_kernel_packets": "Πακέτα που είδε ο πυρήνας",
    "capture_kernel_drops": "Πακέτα που έχασε ο πυρήνας",
    "blocks_requested": "Αιτήματα block",
    "blocks_applied": "Blocks που εφαρμόστηκαν",
    "blocks_refreshed": "Ανανεώσεις block (νέο TTL)",
    "blocks_refused": "Blocks που αρνήθηκε ο φρουρός (never-block)",
    "blocks_refused_ipmac": "Blocks που αρνήθηκε ο έλεγχος IP–MAC",
    "ipmac_unverified_blocks": "Blocks χωρίς επαληθευμένο MAC",
    "blocks_failed": "Blocks που απέτυχαν",
    "block_retries": "Επαναλήψεις block",
    "blocks_abandoned": "Blocks που εγκαταλείφθηκαν",
    "ipmac_bindings": "Δεσμεύσεις IP–MAC",
    "ipmac_conflicts": "Συγκρούσεις IP–MAC",
    "ssh_master_restarts": "Επανεκκινήσεις του καναλιού SSH",
    "pending_created": "Εκκρεμή που δημιουργήθηκαν",
    "pending_refreshed": "Ανανεώσεις εκκρεμών",
    "pending_silenced": "Εκκρεμή που σίγησαν (μετά από απόρριψη)",
    "pending_approved": "Εγκρίσεις",
    "pending_rejected": "Απορρίψεις",
    "pending_expired": "Εκκρεμή που έληξαν",
    "console_requests": "Αιτήματα της κονσόλας",
    "console_bad": "Άκυρα αιτήματα της κονσόλας",
    "console_refused": "Αιτήματα που αρνήθηκε ο detector",
    "unblock_refused": "Unblock που αρνήθηκε ο detector",
}


COUNTER_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,48}$")


def counter_label(name: str) -> str:
    """The Greek label of a summary counter; per-class alert counts and unknown names get a generic one."""
    if name in COUNTER_LABELS:
        return COUNTER_LABELS[name]
    if name in CLASSES:
        return "Alerts που βγήκαν, ανά κλάση"
    return "Μετρητής του detector"


def counter_value(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else dec(value, 1)


# --- review of 03/11/2026: a stable table pick, the reject text ---------------------------------------------

def stable_pick(ids: list, positions: list[int], remembered, fresh: bool = True):
    """The id the «Γιατί;» card shows: the selected row of THIS table, else the last pick if still there, else the first.

    The page keys the table by its rows, so a refresh with new rows or a new filter gives a new, empty widget:
    a position is only ever read against the rows it was selected in (review finding 5). `fresh`: the widget is
    new in this run; an empty selection of the same widget is the operator's deselect, which drops the pick.
    """
    if positions and 0 <= positions[0] < len(ids):
        return ids[positions[0]]
    if fresh and remembered in ids:
        return remembered
    return ids[0] if ids else None


def unique_ids(keys: list[str]) -> list[str]:
    """Row ids that are unique even when two alerts share source, window and time (final review, 03/11)."""
    seen: dict[str, int] = {}
    out = []
    for key in keys:
        n = seen.get(key, 0)
        seen[key] = n + 1
        out.append(key if n == 0 else f"{key}#{n}")
    return out


def rows_key(base: str, ids: list) -> str:
    import hashlib

    return f"{base}-{hashlib.sha1('|'.join(map(str, ids)).encode()).hexdigest()[:12]}"


def duration_text(seconds: float) -> str:
    seconds = int(round(seconds))
    return f"{seconds // 60}′" if seconds % 60 == 0 else f"{seconds} s"


def reject_text(pending_id: int, ip: str, silence: float | None) -> str:
    """The reject confirmation, with the detector's own --reject-silence from pending.json (review finding 4)."""
    head = f"Απόρριψη του εκκρεμούς #{pending_id} ({ip}) ως ψευδούς; "
    if silence is None:
        return head + "Νέα εκκρεμή της IP σιγούν για όσο ορίζει το --reject-silence του detector."
    if silence <= 0:
        return head + "Νέα εκκρεμή της IP δεν σιγούν (--reject-silence 0)."
    return head + f"Νέα εκκρεμή της IP σιγούν για {duration_text(silence)}."
