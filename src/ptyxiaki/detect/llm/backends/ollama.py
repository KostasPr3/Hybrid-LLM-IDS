"""Ollama backend: `/api/chat` with a JSON-schema `format` (spec D4, D6, D8, D14).

Ollama runs on the Windows host, bound only to the host-only address
(`OLLAMA_HOST=192.168.56.1:11434`), so the default URL is that address. The
client sets everything that shapes the answer explicitly instead of relying on
server defaults: `temperature` 0, a fixed `seed`, `num_predict` 96 (a truncated
answer is a parse failure), `num_ctx` (Ollama's default 4096 would silently
truncate a long prompt) and `keep_alive` (the default ~5 min unloads the model
between runs, and a cold load costs ~40 s). The warm-up load sends the same
options as every call: a model loaded with another `num_ctx` is loaded again
by the first call.

A 5xx answer, a timeout or a network error is retried `max_retries` times with
backoff; if it persists, the result is marked `transient` (offline: retried on
resume, never scored). So is an answer without `eval_count` or `done_reason`:
a finished generation always reports both, so that is Ollama failing, not the
model answering (B smoke 2026-10-19: 49 of 50 gemma3:1b answers came back empty
or cut, with no counts, and were scored as fail-open BENIGN). HTTP 401/403/404
(for Ollama: the model is not there) stops the run with `BackendStop`. The live
runner passes `max_retries=0`: a late decision is worth less than the next
window, and the record fails open at once.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from urllib.parse import urlsplit

from ptyxiaki.detect.llm.backends import (
    TRANSIENT_STATUSES,
    BackendResult,
    HttpError,
    post_json,
    refusal,
    sha256_hex,
)
from ptyxiaki.detect.llm.schema import OUTPUT_SCHEMA

DEFAULT_URL = "http://192.168.56.1:11434"
DEFAULT_KEEP_ALIVE = "30m"
DEFAULT_NUM_CTX = 8192
DEFAULT_NUM_PREDICT = 96
DEFAULT_SEED = 42
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_RETRIES = 2
#: The first call loads the model (measured cold load: ~40 s), so it gets longer.
WARMUP_TIMEOUT_SECONDS = 300.0


def check_url(url: str) -> str:
    """Return the base URL without a trailing slash, or raise ValueError."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"--ollama-url must be http(s)://host[:port], got {url!r}")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError(f"--ollama-url must be a bare base URL, got {url!r}")
    return url.rstrip("/")


def _ms(nanoseconds: object) -> float | None:
    return nanoseconds / 1e6 if isinstance(nanoseconds, (int, float)) else None


class OllamaBackend:
    name = "ollama"

    def __init__(
        self,
        model: str,
        url: str = DEFAULT_URL,
        keep_alive: str = DEFAULT_KEEP_ALIVE,
        num_ctx: int = DEFAULT_NUM_CTX,
        num_predict: int = DEFAULT_NUM_PREDICT,
        seed: int = DEFAULT_SEED,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        post: Callable[[str, dict, dict, float], bytes] = post_json,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not model:
            raise ValueError("an Ollama model name is required")
        if num_ctx < 1 or num_predict < 1:
            raise ValueError("num_ctx and num_predict must be positive")
        self.model = model
        self.url = check_url(url)
        self.keep_alive = keep_alive
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.seed = seed
        self.timeout = timeout
        self.max_retries = max_retries
        self._post = post
        self._sleep = sleep

    def options(self) -> dict:
        return {
            "url": self.url,
            "keep_alive": self.keep_alive,
            "temperature": 0,
            "seed": self.seed,
            "num_ctx": self.num_ctx,
            "num_predict": self.num_predict,
            "max_retries": self.max_retries,
        }

    def _model_options(self) -> dict:
        """The Ollama `options` of every request, the warm-up load included."""
        return {"temperature": 0, "seed": self.seed, "num_ctx": self.num_ctx, "num_predict": self.num_predict}

    def warmup(self) -> float:
        """Load the model (an empty-prompt generate) and return the wall time in ms.

        It sends the calls' own options: Ollama loads a model for one `num_ctx`,
        so a warm-up without it would be followed by a second load on the first
        call (A3 smoke 2026-10-19: ~25 s more for gemma3:4b).

        Raises RuntimeError if Ollama cannot be reached: a detector that starts
        without its model would fail open on every record.
        """
        start = time.perf_counter()
        try:
            self._post(
                f"{self.url}/api/generate",
                {"model": self.model, "prompt": "", "stream": False, "keep_alive": self.keep_alive,
                 "options": self._model_options()},
                {},
                WARMUP_TIMEOUT_SECONDS,
            )
        except HttpError as exc:
            raise RuntimeError(f"Ollama load of {self.model!r} failed: HTTP {exc.status}: {exc.body[:200]}") from None
        except OSError as exc:
            raise RuntimeError(f"Ollama at {self.url} not reachable: {exc}") from None
        return (time.perf_counter() - start) * 1000

    def complete(self, system: str, user: str) -> BackendResult:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "format": OUTPUT_SCHEMA,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": self._model_options(),
        }
        retries = 0
        while True:
            start = time.perf_counter()
            try:
                raw = self._post(f"{self.url}/api/chat", payload, {}, self.timeout)
            except HttpError as exc:
                refused = refusal(exc, f"Ollama {self.model!r}")
                if refused is not None:
                    raise refused from None
                result = BackendResult(None, (time.perf_counter() - start) * 1000, error=f"http_{exc.status}",
                                       transient=exc.status in TRANSIENT_STATUSES, usage={"retries": retries})
            except OSError as exc:
                # URLError, timeouts and connection resets are all OSError.
                result = BackendResult(None, (time.perf_counter() - start) * 1000, error=f"transport: {exc}",
                                       transient=True, usage={"retries": retries})
            else:
                result = self._result(raw, (time.perf_counter() - start) * 1000, retries)
            if result.transient and retries < self.max_retries:
                retries += 1
                self._sleep(float(2 ** (retries - 1)))
                continue
            return result

    def _result(self, raw: bytes, latency_ms: float, retries: int) -> BackendResult:
        """The result of one HTTP 200 answer."""
        raw_sha = sha256_hex(raw)
        try:
            data = json.loads(raw)
            text = data["message"]["content"]
        except (ValueError, KeyError, TypeError):
            return BackendResult(None, latency_ms, error="bad_response", raw_sha256=raw_sha)
        usage = {
            "prompt_eval_count": data.get("prompt_eval_count"),
            "eval_count": data.get("eval_count"),
            "total_ms": _ms(data.get("total_duration")),
            "load_ms": _ms(data.get("load_duration")),
            "prompt_eval_ms": _ms(data.get("prompt_eval_duration")),
            "eval_ms": _ms(data.get("eval_duration")),
            "done_reason": data.get("done_reason"),
            "retries": retries,
        }
        if usage["eval_count"] is None or usage["done_reason"] is None:
            return BackendResult(None, latency_ms, error="incomplete_response", raw_sha256=raw_sha, usage=usage,
                                 transient=True)
        if usage["done_reason"] == "length":
            return BackendResult(None, latency_ms, error="truncated", raw_sha256=raw_sha, usage=usage)
        return BackendResult(text, latency_ms, raw_sha256=raw_sha, usage=usage)
