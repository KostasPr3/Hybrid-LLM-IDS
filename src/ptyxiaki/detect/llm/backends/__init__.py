"""One backend interface for the LLM detector (spec D6).

A backend takes the rendered system and user messages and returns a
`BackendResult`: the model's text (or None), the error that stopped it (or
None), the latency, and what it reports about token use. A backend never
raises for a single failed call - the detector turns any error into a
fail-open BENIGN decision (D4). An error the backend could not get past with
its retries (5xx, timeout, network error) is marked `transient`: offline, that
record is retried on resume instead of being scored (D12, amended
2026-10-18). The one exception is `BackendStop`: the provider says the run
cannot go on (no credit, quota exhausted after retries, a key that is
refused, a model that is not there: HTTP 401/403/404), so the offline runner
stops cleanly, without writing a row for that record, and can resume later
(D12/D13). `BackendConfigError` is
a `BackendStop` caused by our own request (e.g. no thinking setting accepted):
the run stops with an error instead of resuming into the same failure.

HTTP uses the standard library only (`urllib`), so the Defender VM, which has
no internet to install packages, runs the live path as it is.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Protocol

#: HTTP statuses retried with backoff and, if they persist, reported as transient.
TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})

#: HTTP statuses that stop the run (BackendStop): the key is refused or the model is gone, so
#: every further call would fail the same way and must not be scored as a BENIGN answer.
STOP_STATUSES = frozenset({401, 403, 404})

#: An HTTP 400 whose body names one of these is a refused key, not a bad request: Gemini answers
#: a bad or expired API key with 400 INVALID_ARGUMENT, reason API_KEY_INVALID.
KEY_ERROR_MARKERS = ("API_KEY_INVALID", "API key not valid", "API key expired")


class BackendStop(RuntimeError):
    """The provider refuses further calls (e.g. HTTP 402, or 429 after retries)."""


class BackendRefused(BackendStop):
    """HTTP 401/403/404: the key is refused or the model is not there. `status` is the code."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


def refusal(exc: "HttpError", what: str, body: str | None = None) -> BackendRefused | None:
    """The BackendRefused for an HTTP error that refuses every further call, or None.

    That is HTTP 401/403/404, or a 400 whose body names a key error. Any
    other 400 concerns one request and stays a per-record failure. `body` is
    the (redacted) body to quote; it defaults to the error's own.
    """
    body = exc.body if body is None else body
    if exc.status in STOP_STATUSES or (exc.status == 400 and any(m in exc.body for m in KEY_ERROR_MARKERS)):
        return BackendRefused(f"{what} HTTP {exc.status}: {body[:200]}", exc.status)
    return None


class BackendConfigError(BackendStop):
    """The backend cannot run with this configuration; a resume would fail the same way."""


@dataclass
class BackendResult:
    """The outcome of one model call."""

    text: str | None
    latency_ms: float
    error: str | None = None
    raw_sha256: str | None = None  # SHA-256 of the raw HTTP response body
    usage: dict = field(default_factory=dict)  # token counts, durations, modelVersion
    transient: bool = False  # unreachable / 5xx after retries: retry on resume, do not score


class Backend(Protocol):
    name: str
    model: str

    def options(self) -> dict:
        """The settings that shape the answer, recorded with every decision."""

    def warmup(self) -> float | None:
        """Load the model if the backend has a load step; return its time in ms, or None."""

    def complete(self, system: str, user: str) -> BackendResult:
        """One call. Never raises, except BackendStop."""


class HttpError(Exception):
    """A non-2xx HTTP answer; `status` is the code, `body` the (decoded) response."""

    def __init__(self, status: int, body: str, headers: dict | None = None) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status
        self.body = body
        self.headers = headers or {}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def post_json(url: str, payload: dict, headers: dict, timeout: float) -> bytes:
    """POST a JSON body and return the raw response body. Raises HttpError or OSError.

    An `http.client` failure (IncompleteRead, BadStatusLine, LineTooLong, ...)
    is not an OSError, so it is raised as one: it is a transport failure like a
    reset connection, and the backends retry it and then report it as transient.
    """
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
        except (http.client.HTTPException, OSError):
            body = ""
        raise HttpError(exc.code, body, dict(exc.headers or {})) from None
    except http.client.HTTPException as exc:
        raise OSError(f"{type(exc).__name__}: {exc}") from None
