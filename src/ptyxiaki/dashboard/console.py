"""The page's side of the console channel (Phase 4B spec D9, D10, T9). No Streamlit import.

The page never talks to the Victim and has no SSH key: it only writes a
request file into `<live-dir>/console/requests/` and reads what the detector
wrote back (`pending.json`, `audit.jsonl`). Each request is written to a
temp file in the same folder and renamed into place, so the detector never
reads half a request. What a request may contain is exactly what
`mitigate.approval.parse_request` accepts.
"""

from __future__ import annotations

import os
import secrets
import time
from pathlib import Path

from ptyxiaki.dashboard.soc import LiveTail, read_json_file
from ptyxiaki.mitigate.approval import (
    AUDIT_FILE,
    PENDING_FILE,
    REQUESTS_DIR,
    request_bytes,
)

CONSOLE_DIR = "console"


class ConsoleClient:
    def __init__(self, live_dir: str | Path) -> None:
        self.folder = Path(live_dir).expanduser() / CONSOLE_DIR
        self.audit = LiveTail(self.folder / AUDIT_FILE, max_lines=5000)

    def state(self) -> tuple[dict | None, str | None]:
        """`pending.json`: the pendings, the reject silences and the active blocks, with its age."""
        return read_json_file(self.folder / PENDING_FILE)

    def audit_lines(self) -> list[dict]:
        return self.audit.poll()

    def send(self, action: str, user: str, *, pending_id: int | None = None, ip: str | None = None) -> str:
        """Write one request (atomic rename); returns its file name."""
        data = request_bytes(action, user, pending_id=pending_id, ip=ip)
        requests = self.folder / REQUESTS_DIR
        name = f"{time.time_ns()}-{secrets.token_hex(4)}.json"
        tmp = requests / f".{name}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, requests / name)
        return name
