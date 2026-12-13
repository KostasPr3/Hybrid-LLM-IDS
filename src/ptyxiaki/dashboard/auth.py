"""The console password (Phase 4B spec D10, T6): scrypt hash outside the repo, lockout, idle logout.

    python -m ptyxiaki.dashboard.passwd      # asks twice with getpass, writes ~/.config/ptyxiaki/console.scrypt (600)

- Only the hash is stored: scrypt (`hashlib.scrypt`, random 16-byte salt), in
  `~/.config/ptyxiaki/console.scrypt`, mode 600. Never in the repo, an
  argument, an environment variable shown on the page, or the chat.
- `check` compares with `hmac.compare_digest`.
- `Lockout`: 5 failures lock the console for 5 minutes. The counter is one
  for the whole process (not per session or tab), so opening a new tab does
  not reset it (spec T6). Known limit (T10): whoever reaches the page can lock
  the operator out; the bind to 127.0.0.1 limits that to users with SSH.
- Idle logout after 10 minutes without an action (the page checks it on every run).

No Streamlit import: the tests use it directly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path

HASH_PATH = Path.home() / ".config" / "ptyxiaki" / "console.scrypt"
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
MAX_FAILURES = 5
LOCK_SECONDS = 300.0
IDLE_SECONDS = 600.0
MIN_LENGTH = 10


class AuthError(RuntimeError):
    pass


def make_record(password: str) -> dict:
    if len(password) < MIN_LENGTH:
        raise AuthError(f"the password must have at least {MIN_LENGTH} characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, maxmem=64 * 2**20, **SCRYPT)
    return {"alg": "scrypt", **SCRYPT, "salt": salt.hex(), "hash": digest.hex()}


def write_record(record: dict, path: Path = HASH_PATH) -> None:
    """Write the hash file with mode 600 from the start (no window with wider permissions)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)
    tmp = path.with_name(path.name + f".{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    os.replace(tmp, path)


def load_record(path: Path = HASH_PATH) -> dict:
    """The stored hash. Refuses a file others can read or write (POSIX)."""
    try:
        info = path.stat()
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuthError(f"no console password: run `python -m ptyxiaki.dashboard.passwd` ({exc.strerror})") from exc
    if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
        raise AuthError(f"{path} must have mode 600")
    try:
        record = json.loads(text)
        if record.get("alg") != "scrypt":
            raise ValueError("not scrypt")
        bytes.fromhex(record["salt"]), bytes.fromhex(record["hash"])
        int(record["n"]), int(record["r"]), int(record["p"]), int(record["dklen"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise AuthError(f"{path} is not a console password file") from exc
    return record


def check(password: str, record: dict) -> bool:
    digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(record["salt"]), n=int(record["n"]),
                            r=int(record["r"]), p=int(record["p"]), dklen=int(record["dklen"]), maxmem=64 * 2**20)
    return hmac.compare_digest(digest, bytes.fromhex(record["hash"]))


class Lockout:
    """One failure counter for the whole process (spec T6)."""

    def __init__(self, max_failures: int = MAX_FAILURES, lock_seconds: float = LOCK_SECONDS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.max_failures, self.lock_seconds, self.clock = max_failures, lock_seconds, clock
        self._lock = threading.Lock()
        self._checking = threading.Lock()  # one password check at a time in the whole process
        self._failures = 0
        self._until = 0.0

    def locked_for(self) -> float:
        with self._lock:
            return max(0.0, self._until - self.clock())

    def attempt(self, password: str, record: dict) -> str:
        """"ok", "wrong" or "locked". A locked console checks nothing (no timing oracle either).

        The checks run one at a time (review of 03/11): the lock state is read and the failure counted around
        the same check, so parallel sessions cannot all pass the lock test before any failure is counted.
        """
        with self._checking:
            return self._attempt(password, record)

    def _attempt(self, password: str, record: dict) -> str:
        with self._lock:
            if self.clock() < self._until:
                return "locked"
        good = check(password, record)
        with self._lock:
            if good:
                self._failures = 0
                return "ok"
            self._failures += 1
            if self._failures >= self.max_failures:
                self._failures = 0
                self._until = self.clock() + self.lock_seconds
                return "locked"
            return "wrong"


def idle_expired(last_action: float | None, now: float, idle_seconds: float = IDLE_SECONDS) -> bool:
    return last_action is None or now - last_action > idle_seconds
