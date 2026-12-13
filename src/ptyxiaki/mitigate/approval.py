"""Phase 4B Part II: blocks that wait for the operator (`--llm-block approve`, spec D8-D11, T7-T10).

With `--llm-block approve` the hybrid blocks at once only what the rules
would block on their own (CLEAR_ATTACK, CONFIRM, the fallback). An attack
decision on an ESCALATE window - below the rule's threshold, backed by the
LLM only - becomes a *pending block* that waits for the operator:

- `ApprovalQueue` holds the pending blocks: one per IP (a new decision of the
  same IP refreshes it, same id), each expiring after `pending_ttl` seconds.
  A reject silences new pendings of that IP for `silence` seconds; the rules'
  own blocks go on as usual (they never pass through here).
- `ConsoleServer` is the detector's side of the channel: a folder queue
  (`ConsoleDir`, spec T9). The page writes one small JSON request per action
  into `requests/`; every ~0.5 s the server reads, validates and deletes each
  one, and answers in the mitigation log and the append-only audit
  (`audit.jsonl`); it keeps `pending.json` (the pendings and the active
  blocks) current for the page. It accepts only `approve <id>`,
  `reject <id>`, and `unblock <ip>` for an IP that is blocked now: never a
  free IP. At most `rate_limit` actions per minute.
- An approved block goes through `MitigationWorker.submit`, so through
  exactly the same guarded path as any block (never-block, IP-to-MAC, the
  agent's allow-list). An unblock is a command on the *same* worker thread
  (`ApprovalMitigationWorker`), which checks `is_blocked` there: the Firewall
  is not thread-safe and has one writer (spec T8).

Nothing here runs with `--llm-block auto` (the default): the detector then
behaves exactly as before (spec D12).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import stat
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.mitigate.firewall import Firewall
from ptyxiaki.mitigate.safedir import SafeDir, SafeDirError
from ptyxiaki.mitigate.worker import _STOP, MitigationWorker

logger = logging.getLogger(__name__)

DEFAULT_PENDING_TTL = 120.0
DEFAULT_SILENCE = 600.0
DEFAULT_RATE_LIMIT = 10  # actions per minute, enforced here in the detector (spec T9)
POLL_SECONDS = 0.5
MAX_REQUEST_BYTES = 1024
REQUEST_NAME = re.compile(r"^[0-9A-Za-z_-]{1,64}\.json$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
ACTIONS = ("approve", "reject", "unblock")
PENDING_FILE = "pending.json"
AUDIT_FILE = "audit.jsonl"
REQUESTS_DIR = "requests"

Event = dict
EventSink = Callable[[Event], None]


class LockedSink:
    """A sink several threads may call (the console thread writes pending events next to the firewall's)."""

    def __init__(self, sink: EventSink) -> None:
        self._sink = sink
        self._lock = threading.Lock()

    def __call__(self, event: Event) -> None:
        with self._lock:
            self._sink(event)


# --- the pending blocks --------------------------------------------------------------------------

@dataclass
class Pending:
    id: int
    alert: Alert
    created: float
    expires: float
    refreshed: int = 0

    def public(self) -> dict:
        """What `pending.json` shows. The LLM's reason travels as data; the page shows it as plain text (D7)."""
        evidence = self.alert.evidence if isinstance(self.alert.evidence, dict) else {}
        return {"id": self.id, "ip": self.alert.src_ip, "rule": self.alert.rule, "attack_type": self.alert.attack_type,
                "route": evidence.get("route"), "zone": evidence.get("route_reason"),
                "confidence": self.alert.confidence, "reason": evidence.get("reason"),
                "window_start": self.alert.ts, "window_end": self.alert.window_end,
                "created": self.created, "expires": self.expires, "refreshed": self.refreshed}


class Refused(Exception):
    """An operator action the detector will not carry out; `str()` is the reason, a short fixed word."""


class ApprovalQueue:
    """Pending blocks, one per IP, with expiry and the reject silence. Thread-safe."""

    def __init__(self, pending_ttl: float = DEFAULT_PENDING_TTL, silence: float = DEFAULT_SILENCE,
                 on_event: EventSink | None = None, clock: Callable[[], float] = time.time) -> None:
        if pending_ttl <= 0 or silence < 0:
            raise ValueError("pending_ttl must be > 0 and silence >= 0")
        self.pending_ttl = pending_ttl
        self.silence = silence
        self.on_event = on_event
        self.clock = clock
        self._lock = threading.Lock()
        self._by_ip: dict[str, Pending] = {}
        self._by_id: dict[int, Pending] = {}
        self._decided: set[int] = set()
        self._expired: set[int] = set()  # so a late answer is refused as "expired", not "already_decided"
        self._silenced: dict[str, float] = {}
        self._next = 1
        self.stats: dict[str, int] = {"pending_created": 0, "pending_refreshed": 0, "pending_silenced": 0,
                                      "pending_approved": 0, "pending_rejected": 0, "pending_expired": 0}

    def add(self, alert: Alert) -> str:
        """An ESCALATE attack decision: a new pending ("pending"), a refresh ("refreshed") or "silenced"."""
        now = self.clock()
        with self._lock:
            until = self._silenced.get(alert.src_ip)
            if until is not None and now < until:
                self.stats["pending_silenced"] += 1
                return "silenced"
            current = self._by_ip.get(alert.src_ip)
            if current is not None:
                current.alert, current.expires = alert, now + self.pending_ttl
                current.refreshed += 1
                self.stats["pending_refreshed"] += 1
                event = {"event": "block_pending", **self._event_fields(current), "refreshed": True, "t": now}
                outcome = "refreshed"
            else:
                current = Pending(self._next, alert, now, now + self.pending_ttl)
                self._next += 1
                self._by_ip[alert.src_ip] = current
                self._by_id[current.id] = current
                self.stats["pending_created"] += 1
                event = {"event": "block_pending", **self._event_fields(current), "refreshed": False, "t": now}
                outcome = "pending"
        self._emit(event)
        return outcome

    def approve(self, pending_id: int, user: str) -> Alert:
        """The alert to block now. Raises Refused: unknown / expired / already decided."""
        with self._lock:
            pending = self._take(pending_id)
            self.stats["pending_approved"] += 1
            event = {"event": "pending_approved", **self._event_fields(pending), "user": user, "t": self.clock()}
        self._emit(event)
        return pending.alert

    def reject(self, pending_id: int, user: str) -> None:
        """No block; new pendings of the IP are silenced for `silence` seconds (ESCALATE only)."""
        with self._lock:
            pending = self._take(pending_id)
            now = self.clock()
            self._silenced[pending.alert.src_ip] = now + self.silence
            self.stats["pending_rejected"] += 1
            event = {"event": "pending_rejected", **self._event_fields(pending), "user": user, "t": now,
                     "silenced_until": now + self.silence}
        self._emit(event)

    def expire(self) -> list[Pending]:
        now = self.clock()
        gone = []
        with self._lock:
            for pending in [p for p in self._by_ip.values() if p.expires <= now]:
                self._by_ip.pop(pending.alert.src_ip, None)
                self._decided.add(pending.id)
                self._expired.add(pending.id)
                self.stats["pending_expired"] += 1
                gone.append(pending)
            for ip in [ip for ip, until in self._silenced.items() if until <= now]:
                del self._silenced[ip]
        for pending in gone:
            self._emit({"event": "pending_expired", **self._event_fields(pending), "t": now})
        return gone

    def snapshot(self) -> tuple[list[dict], list[dict]]:
        with self._lock:
            pending = [p.public() for p in sorted(self._by_ip.values(), key=lambda p: p.id)]
            silenced = [{"ip": ip, "until": until} for ip, until in sorted(self._silenced.items())]
        return pending, silenced

    def _take(self, pending_id: int) -> Pending:
        pending = self._by_id.get(pending_id)
        if pending is None:
            raise Refused("unknown_id")
        if pending_id in self._expired:
            raise Refused("expired")
        if pending_id in self._decided or self._by_ip.get(pending.alert.src_ip) is not pending:
            raise Refused("already_decided")
        if pending.expires <= self.clock():
            raise Refused("expired")
        self._decided.add(pending_id)
        del self._by_ip[pending.alert.src_ip]
        return pending

    @staticmethod
    def _event_fields(pending: Pending) -> dict:
        alert = pending.alert
        evidence = alert.evidence if isinstance(alert.evidence, dict) else {}
        return {"id": pending.id, "ip": alert.src_ip, "rule": alert.rule, "attack_type": alert.attack_type,
                "window_start": alert.ts, "window_end": alert.window_end, "route": evidence.get("route"),
                "zone": evidence.get("route_reason"), "expires": pending.expires}

    def _emit(self, event: Event) -> None:
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:  # noqa: BLE001 - a broken log sink must not stop the console
                logger.exception("approval event sink failed for %s", event.get("event"))


# --- requests -------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Request:
    action: str
    user: str
    nonce: str
    id: int | None = None
    ip: str | None = None


class RequestError(ValueError):
    """A request that is not exactly one of the three allowed shapes."""


def parse_request(data: bytes) -> Request:
    """Strict schema: {"v": 1, "action", "user", "nonce"} plus "id" (approve / reject) or "ip" (unblock). Nothing else."""
    if len(data) > MAX_REQUEST_BYTES:
        raise RequestError("too_large")
    try:
        body = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RequestError("not_json") from exc
    if not isinstance(body, dict) or body.get("v") != 1:
        raise RequestError("bad_version")
    action = body.get("action")
    if action not in ACTIONS:
        raise RequestError("bad_action")
    keys = {"v", "action", "user", "nonce", "ip" if action == "unblock" else "id"}
    if set(body) != keys:
        raise RequestError("bad_fields")
    user, nonce = body["user"], body["nonce"]
    if not isinstance(user, str) or not USER_RE.match(user):
        raise RequestError("bad_user")
    if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
        raise RequestError("bad_nonce")
    if action == "unblock":
        ip = body["ip"]
        if not isinstance(ip, str):
            raise RequestError("bad_ip")
        try:
            return Request(action, user, nonce, ip=str(ipaddress.IPv4Address(ip)))
        except ValueError as exc:
            raise RequestError("bad_ip") from exc
    pending_id = body["id"]
    if not isinstance(pending_id, int) or isinstance(pending_id, bool) or not 1 <= pending_id < 2**31:
        raise RequestError("bad_id")
    return Request(action, user, nonce, id=pending_id)


def request_bytes(action: str, user: str, *, pending_id: int | None = None, ip: str | None = None) -> bytes:
    """The page's side: one request, in exactly the shape `parse_request` accepts."""
    body: dict = {"v": 1, "action": action, "user": user, "nonce": secrets.token_hex(16)}
    if action == "unblock":
        body["ip"] = ip
    else:
        body["id"] = pending_id
    data = json.dumps(body).encode("utf-8")
    parse_request(data)  # the page never sends what the detector would refuse as malformed
    return data


class RateLimit:
    def __init__(self, limit: int = DEFAULT_RATE_LIMIT, per: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.limit, self.per, self.clock = limit, per, clock
        self._times: deque[float] = deque()

    def allow(self) -> bool:
        now = self.clock()
        while self._times and now - self._times[0] >= self.per:
            self._times.popleft()
        if len(self._times) >= self.limit:
            return False
        self._times.append(now)
        return True


# --- the console folder (spec T9) ------------------------------------------------------------------

#: The console folder's errors are the shared helper's (spec T9); the old name stays for the callers.
ConsoleDirError = SafeDirError


class ConsoleDir:
    """The folder queue, used through directory file descriptors only (spec T9). POSIX only.

    At start: the folder and `requests/` must be real directories (not
    symlinks), owned by the console user, mode 0700, checked again on the
    opened fds (`SafeDir`). Every write of the detector (root) is a temp file
    `O_CREAT|O_EXCL|O_NOFOLLOW` in the folder, then `os.replace`, both through
    the folder's fd; the audit is opened `O_APPEND|O_NOFOLLOW` through the fd
    and must be a regular file of ours with one link. A request is opened
    `O_NOFOLLOW` through the fd of `requests/`, and read only if it is a
    regular file of at most 1 KiB. The same `SafeDir` writes the dashboard
    outputs (`--stats-file`, `--records-log`).
    """

    def __init__(self, path: str, owner_uid: int) -> None:
        self.dir = SafeDir(path, owner_uid, 0o700)
        try:
            self.requests = self.dir.sub(REQUESTS_DIR, owner_uid, 0o700)
        except BaseException:
            self.dir.close()
            raise
        self.fd, self.requests_fd = self.dir.fd, self.requests.fd
        self.path = path

    def request_names(self) -> list[str]:
        return sorted(name for name in os.listdir(self.requests_fd) if REQUEST_NAME.match(name))

    def take_request(self, name: str) -> bytes:
        """Read and delete one request. Raises RequestError for anything but a small regular file."""
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.requests_fd)
        except OSError as exc:
            self._unlink(name)
            raise RequestError("unreadable") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RequestError("not_regular")
            if info.st_size > MAX_REQUEST_BYTES:
                raise RequestError("too_large")
            data = os.read(fd, MAX_REQUEST_BYTES + 1)
        finally:
            os.close(fd)
            self._unlink(name)
        return data

    def write_atomic(self, name: str, data: bytes) -> None:
        self.dir.write_atomic(name, data)

    def append(self, name: str, data: bytes) -> None:
        self.dir.append(name, data)

    def _unlink(self, name: str) -> None:
        try:
            os.unlink(name, dir_fd=self.requests_fd)
        except OSError:
            logger.warning("console: could not delete request %s", name)

    def close(self) -> None:
        self.requests.close()
        self.dir.close()


class PlainConsoleDir:
    """The same interface over plain paths, WITHOUT the T9 checks: for the tests on Windows only.

    The detector never builds one (`main` builds a ConsoleDir); a test hands it to `ConsoleServer` directly.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        os.makedirs(os.path.join(path, REQUESTS_DIR), exist_ok=True)

    def request_names(self) -> list[str]:
        return sorted(n for n in os.listdir(os.path.join(self.path, REQUESTS_DIR)) if REQUEST_NAME.match(n))

    def take_request(self, name: str) -> bytes:
        full = os.path.join(self.path, REQUESTS_DIR, name)
        try:
            with open(full, "rb") as handle:
                data = handle.read(MAX_REQUEST_BYTES + 1)
        finally:
            os.remove(full)
        if len(data) > MAX_REQUEST_BYTES:
            raise RequestError("too_large")
        return data

    def write_atomic(self, name: str, data: bytes) -> None:
        tmp = os.path.join(self.path, f".{name}.{secrets.token_hex(6)}.tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
        os.replace(tmp, os.path.join(self.path, name))

    def append(self, name: str, data: bytes) -> None:
        with open(os.path.join(self.path, name), "ab") as handle:
            handle.write(data)

    def close(self) -> None:
        pass


# --- the worker: approve and unblock on the firewall's one thread (spec T8) ---------------------------

_UNBLOCK = object()


class ApprovalMitigationWorker(MitigationWorker):
    """The MitigationWorker plus an unblock command, run on the same thread as every block (spec T8)."""

    def submit_unblock(self, ip: str, done: Callable[[str, str | None], None]) -> None:
        self._queue.put((_UNBLOCK, ip, done))

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                return
            if isinstance(item, tuple) and len(item) == 3 and item[0] is _UNBLOCK:
                self._unblock(item[1], item[2])
                continue
            self._block(item)

    def _block(self, item) -> None:
        alert, t_alert = item
        try:
            deadline = self._drain_deadline
            if deadline is not None and self.monotonic() > deadline:
                self.firewall.abandon(alert, t_alert, "shutdown drain deadline passed")
                return
            self.firewall.block(alert, t_alert)
        except Exception:  # noqa: BLE001 - as MitigationWorker._loop
            self.firewall.stats["blocks_failed"] += 1
            logger.exception("mitigation of %s crashed", getattr(alert, "src_ip", alert))

    def _unblock(self, ip: str, done: Callable[[str, str | None], None]) -> None:
        firewall: Firewall = self.firewall
        try:
            if not firewall.is_blocked(ip):
                firewall._emit({"event": "unblock_refused", "ip": ip, "reason": "not_blocked",
                                "t_applied": None, "src_macs": [], "ipmac": None})
                done("refused", "not_blocked")
                return
            firewall.unblock(ip)
            done("unblocked", None)
        except Exception as exc:  # noqa: BLE001 - reported to the operator, never fatal
            logger.error("unblock of %s failed: %s", ip, exc)
            done("failed", type(exc).__name__)



# --- the server -----------------------------------------------------------------------------------

@dataclass
class ConsoleServer:
    """Polls the folder, carries out valid requests, keeps `pending.json` and the audit (spec D9, D11, T9)."""

    folder: object  # ConsoleDir (or PlainConsoleDir in the tests)
    approvals: ApprovalQueue
    worker: ApprovalMitigationWorker
    firewall: Firewall
    clock: Callable[[], float] = time.time
    rate: RateLimit = field(default_factory=RateLimit)
    poll_seconds: float = POLL_SECONDS
    stats: dict = field(default_factory=lambda: {"console_requests": 0, "console_refused": 0, "console_bad": 0})

    def __post_init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._audit_lock = threading.Lock()

    def start(self) -> None:
        self.write_pending()
        self._thread = threading.Thread(target=self._run, name="console", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.write_pending()

    def _run(self) -> None:
        while not self._stop.wait(self.poll_seconds):
            try:
                self.poll()
            except Exception:  # noqa: BLE001 - the console must never stop detection
                logger.exception("console poll failed")

    def poll(self) -> None:
        for name in self.folder.request_names():
            self.handle(name)
        self.approvals.expire()
        self.write_pending()

    def handle(self, name: str) -> None:
        self.stats["console_requests"] += 1
        try:
            request = parse_request(self.folder.take_request(name))
        except RequestError as exc:
            self.stats["console_bad"] += 1
            self.audit({"user": None, "action": None, "result": "refused", "reason": f"malformed:{exc}"})
            return
        if not self.rate.allow():
            self._refuse(request, "rate_limited")
            return
        if request.action == "unblock":
            # Checked against the firewall on its own thread (T8); refused there if not blocked now.
            self.worker.submit_unblock(request.ip, lambda result, reason: self.audit(
                {"user": request.user, "action": "unblock", "ip": request.ip, "result": result, "reason": reason}))
            return
        try:
            if request.action == "approve":
                alert = self.approvals.approve(request.id, request.user)
                self.worker.submit(alert)  # the same guarded path as every block (D9)
                self.audit({"user": request.user, "action": "approve", "id": request.id, "ip": alert.src_ip,
                            "result": "approved", "reason": None})
            else:
                self.approvals.reject(request.id, request.user)
                self.audit({"user": request.user, "action": "reject", "id": request.id, "result": "rejected",
                            "reason": None})
        except Refused as exc:
            self._refuse(request, str(exc))

    def _refuse(self, request: Request, reason: str) -> None:
        self.stats["console_refused"] += 1
        self.audit({"user": request.user, "action": request.action, "id": request.id, "ip": request.ip,
                    "result": "refused", "reason": reason})

    def audit(self, entry: dict) -> None:
        line = json.dumps({"t": self.clock(), **entry}) + "\n"
        with self._audit_lock:
            try:
                self.folder.append(AUDIT_FILE, line.encode("utf-8"))
            except (OSError, ConsoleDirError):
                logger.exception("console: audit write failed")

    def write_pending(self) -> None:
        pending, silenced = self.approvals.snapshot()
        try:
            expiry = dict(self.firewall._expiry)  # read-only copy; the worker thread is the only writer
        except RuntimeError:
            expiry = {}
        now = self.clock()
        blocks = [{"ip": str(ip), "until": until} for ip, until in sorted(expiry.items()) if until > now]
        body = {"v": 1, "updated": now, "pending": pending, "silenced": silenced, "blocks": blocks,
                "pending_ttl": self.approvals.pending_ttl, "silence": self.approvals.silence}
        try:
            self.folder.write_atomic(PENDING_FILE, json.dumps(body).encode("utf-8"))
        except (OSError, ConsoleDirError):
            logger.exception("console: pending.json write failed")
