"""Gemini backend: REST `generateContent`, offline only, run from Windows (spec D6, D13).

The API key is read from the environment variable `GEMINI_API_KEY` and from
nowhere else: there is no argument for it, it goes in the `x-goog-api-key`
header (never in the URL, which error messages and proxies may echo), and
every error string this module returns passes through `_redact` first, so the
key cannot reach a log or the predictions file even if the server echoes it.

The model ID is required and recorded; the response's `modelVersion` is kept
per call. `--rpm` spaces request starts client-side. HTTP 429, 5xx, timeouts
and network errors are retried with exponential backoff (honouring
`Retry-After`). A 402 (no credit) or a 429 that outlasts the retries raises
`BackendStop`, so the offline run stops cleanly and resumes later. A 5xx,
timeout or network error that outlasts them is a `transient` result: offline
it is written as a `transient_error` row and retried on resume, never scored
as BENIGN (3A spec D12, amended 2026-10-18).

Thinking is on by default for this model family, and it costs latency and
tokens. With `thinking="lowest"` (the default) the client asks for the lowest
setting first and walks down `THINKING_CANDIDATES` when the API rejects one
with HTTP 400. `warmup()` settles it with one small probe request, before the
predictions header is written, so the header and every row record the setting
that was accepted, not the first one tried. If the API rejects
all of them, the run stops with `BackendConfigError`: it never falls back to
the model's default thinking silently. That default is used only when asked
for with `thinking="default"` (`--thinking default`, for the optional
ablation of D13). `promptTokenCount`, `candidatesTokenCount` and
`thoughtsTokenCount` are logged per call, so RQ3 cost is measured.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable

from ptyxiaki.detect.llm import LABELS
from ptyxiaki.detect.llm.backends import (
    TRANSIENT_STATUSES,
    BackendConfigError,
    BackendRefused,
    BackendResult,
    BackendStop,
    HttpError,
    post_json,
    refusal,
    sha256_hex,
)
from ptyxiaki.detect.llm.schema import MAX_REASON_CHARS

API_KEY_ENV = "GEMINI_API_KEY"
API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

DEFAULT_RPM = 60
DEFAULT_SEED = 42
#: Output budget. Larger than Ollama's 96 because thought tokens may count
#: against it; a truncated answer (finishReason MAX_TOKENS) is still a parse failure.
DEFAULT_MAX_OUTPUT_TOKENS = 512
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_RETRIES = 5
MAX_BACKOFF_SECONDS = 60.0

#: `lowest`: walk THINKING_CANDIDATES; `default`: send no thinkingConfig (ablation only).
THINKING_MODES = ("lowest", "default")
DEFAULT_THINKING = "lowest"

#: Lowest thinking first. Gemini 3 takes `thinkingLevel`; 2.5 takes `thinkingBudget`.
THINKING_CANDIDATES = (
    {"thinkingLevel": "minimal"},
    {"thinkingLevel": "low"},
    {"thinkingBudget": 0},
)

#: The warm-up probe: a tiny request whose only job is to settle the thinking setting.
PROBE_SYSTEM = "Answer with the JSON object."
PROBE_USER = "Record: {}"

#: The answer schema in Gemini's OpenAPI subset.
RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "label": {"type": "STRING", "enum": list(LABELS)},
        "confidence": {"type": "NUMBER", "minimum": 0, "maximum": 1},
        "reason": {"type": "STRING", "maxLength": MAX_REASON_CHARS},
    },
    "required": ["label", "confidence", "reason"],
    "propertyOrdering": ["label", "confidence", "reason"],
}


class MissingApiKey(ValueError):
    """GEMINI_API_KEY is not set."""


class RateLimiter:
    """Space request starts at least 60/rpm seconds apart."""

    def __init__(self, rpm: float, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if rpm <= 0:
            raise ValueError("--rpm must be positive")
        self.interval = 60.0 / rpm
        self._clock = clock
        self._sleep = sleep
        self._next = None

    def wait(self) -> None:
        now = self._clock()
        if self._next is not None and now < self._next:
            self._sleep(self._next - now)
            now = self._next
        self._next = now + self.interval


def _retry_after(headers: dict) -> float | None:
    for key, value in headers.items():
        if key.lower() == "retry-after":
            try:
                return float(value)
            except (TypeError, ValueError):
                return None
    return None


class GeminiBackend:
    name = "gemini"

    def __init__(
        self,
        model: str,
        rpm: float = DEFAULT_RPM,
        seed: int = DEFAULT_SEED,
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        thinking: str = DEFAULT_THINKING,
        post: Callable[[str, dict, dict, float], bytes] = post_json,
        sleep: Callable[[float], None] = time.sleep,
        environ=os.environ,
    ) -> None:
        if not model:
            raise ValueError("a Gemini model ID is required")
        if thinking not in THINKING_MODES:
            raise ValueError(f"--thinking must be one of {', '.join(THINKING_MODES)}, got {thinking!r}")
        key = environ.get(API_KEY_ENV, "")
        if not key.strip():
            raise MissingApiKey(f"{API_KEY_ENV} is not set")
        self.model = model
        self.__key = key.strip()
        self.seed = seed
        self.max_output_tokens = max_output_tokens
        self.timeout = timeout
        self.max_retries = max_retries
        self.limiter = RateLimiter(rpm, sleep=sleep)
        self.rpm = rpm
        self._post = post
        self._sleep = sleep
        self.thinking = thinking
        self._thinking_index = 0

    def __repr__(self) -> str:
        return f"<GeminiBackend model={self.model!r}>"

    def _redact(self, text: str) -> str:
        return text.replace(self.__key, "[REDACTED]") if self.__key else text

    @property
    def thinking_config(self) -> dict | None:
        """The thinkingConfig sent, or None for the model's default (only with thinking="default")."""
        if self.thinking == "default":
            return None
        return THINKING_CANDIDATES[self._thinking_index]

    def options(self) -> dict:
        return {
            "temperature": 0,
            "seed": self.seed,
            "max_output_tokens": self.max_output_tokens,
            "thinking": self.thinking,
            "thinking_config": self.thinking_config,
            "rpm": self.rpm,
        }

    def warmup(self) -> None:
        """Send one probe request, so the thinking setting is settled before any row is written.

        A run's header records `options()`, and before the first request that
        would be the first candidate, not the accepted one (A5 smoke 2026-10-19:
        the header said `minimal`, every row `low`). The probe costs a few
        dozen tokens. Raises `BackendStop` / `BackendConfigError` like
        `complete()`, and RuntimeError if the probe fails otherwise, a refused
        key or an unknown model (HTTP 401/403/404) included.
        """
        try:
            result = self.complete(PROBE_SYSTEM, PROBE_USER)
        except BackendRefused as exc:
            # At start-up a refused key or an unknown model ID is a configuration error (exit 2),
            # not a run to resume later.
            raise RuntimeError(f"Gemini probe of {self.model!r} failed: {exc}") from None
        if result.error is not None and result.error != "truncated":
            raise RuntimeError(f"Gemini probe of {self.model!r} failed: {result.error}")

    def _payload(self, system: str, user: str) -> dict:
        config = {
            "temperature": 0,
            "seed": self.seed,
            "maxOutputTokens": self.max_output_tokens,
            "responseMimeType": "application/json",
            "responseSchema": RESPONSE_SCHEMA,
        }
        if self.thinking_config is not None:
            config["thinkingConfig"] = self.thinking_config
        return {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": config,
        }

    def complete(self, system: str, user: str) -> BackendResult:
        url = f"{API_BASE}/{self.model}:generateContent"
        headers = {"x-goog-api-key": self.__key}
        retries = 0
        while True:
            self.limiter.wait()
            start = time.perf_counter()
            try:
                raw = self._post(url, self._payload(system, user), headers, self.timeout)
            except HttpError as exc:
                latency_ms = (time.perf_counter() - start) * 1000
                body = self._redact(exc.body)
                if exc.status == 402:
                    raise BackendStop(f"Gemini HTTP 402 (no credit): {body[:200]}") from None
                # A refused key (401/403, or 400 API_KEY_INVALID) or an unknown model (404):
                # every further call would fail the same way.
                refused = refusal(exc, "Gemini", body)
                if refused is not None:
                    raise refused from None
                if exc.status == 400 and "thinking" in body.lower() and self.thinking == "lowest":
                    # This thinking setting is not accepted by the model: try the next one,
                    # and stop when none is left rather than run with the default.
                    if self._thinking_index + 1 >= len(THINKING_CANDIDATES):
                        raise BackendConfigError(
                            f"Gemini rejected every thinking setting {list(THINKING_CANDIDATES)}: {body[:200]}. "
                            "Use --thinking default only for the optional ablation."
                        ) from None
                    self._thinking_index += 1
                    continue
                if exc.status == 429 or exc.status in TRANSIENT_STATUSES:
                    if retries < self.max_retries:
                        retries += 1
                        self._sleep(_retry_after(exc.headers) or self._backoff(retries))
                        continue
                    if exc.status == 429:
                        raise BackendStop(f"Gemini HTTP 429 after {retries} retries: {body[:200]}") from None
                    return BackendResult(None, latency_ms, error=f"http_{exc.status}", transient=True,
                                         usage={"retries": retries})
                return BackendResult(None, latency_ms, error=f"http_{exc.status}", usage={"retries": retries})
            except OSError as exc:
                # URLError, timeouts and connection resets are all OSError.
                latency_ms = (time.perf_counter() - start) * 1000
                if retries < self.max_retries:
                    retries += 1
                    self._sleep(self._backoff(retries))
                    continue
                return BackendResult(None, latency_ms, error=self._redact(f"transport: {exc}"), transient=True,
                                     usage={"retries": retries})
            latency_ms = (time.perf_counter() - start) * 1000
            return self._result(raw, latency_ms, retries)

    @staticmethod
    def _backoff(retry: int) -> float:
        return min(MAX_BACKOFF_SECONDS, 2.0 ** retry)

    def _result(self, raw: bytes, latency_ms: float, retries: int) -> BackendResult:
        raw_sha = sha256_hex(raw)
        try:
            data = json.loads(raw)
        except ValueError:
            return BackendResult(None, latency_ms, error="bad_response", raw_sha256=raw_sha)
        meta = data.get("usageMetadata", {}) if isinstance(data, dict) else {}
        usage = {
            "promptTokenCount": meta.get("promptTokenCount"),
            "candidatesTokenCount": meta.get("candidatesTokenCount"),
            "thoughtsTokenCount": meta.get("thoughtsTokenCount"),
            "cachedContentTokenCount": meta.get("cachedContentTokenCount"),
            "modelVersion": data.get("modelVersion") if isinstance(data, dict) else None,
            "retries": retries,
        }
        candidates = data.get("candidates") if isinstance(data, dict) else None
        if not candidates:
            return BackendResult(None, latency_ms, error="no_candidates", raw_sha256=raw_sha, usage=usage)
        candidate = candidates[0]
        finish = candidate.get("finishReason")
        usage["finishReason"] = finish
        if finish == "MAX_TOKENS":
            return BackendResult(None, latency_ms, error="truncated", raw_sha256=raw_sha, usage=usage)
        if finish not in (None, "STOP"):
            return BackendResult(None, latency_ms, error=f"finish_{finish}", raw_sha256=raw_sha, usage=usage)
        parts = candidate.get("content", {}).get("parts", [])
        text = "".join(part.get("text", "") for part in parts if isinstance(part, dict) and not part.get("thought"))
        return BackendResult(text, latency_ms, raw_sha256=raw_sha, usage=usage)
