"""Test doubles for the Phase 3A LLM detector: no test talks to a network.

`FakeBackend` answers from a function of the user message, so a test decides
what "the model" says per record. `FakePost` stands in for the HTTP POST the
real backends make, recording each request and replaying canned responses.

Calibration stand-in: three few-shot examples come from
`data/calibration/2a2-reextract/`, which the user produces on the Defender
(see its README). Until those files exist, `calibration_root_path` builds a
copy of `data/calibration/` in a temporary directory whose `2a2-reextract/`
holds the original 2A.2 records with the missing connection features filled
with neutral values (zeros, empty dicts). That stand-in exists only so the
prompt mechanics stay testable; its numbers are not real, no CLI ever reads
it, and the tests that check the real re-extract are skipped with
"re-extract pending" until it is in place.
"""

import json
import shutil
import urllib.request

import pytest

from ptyxiaki.detect.llm import fewshot
from ptyxiaki.detect.llm.backends import BackendResult, HttpError

#: The real calibration directory, captured before any test patches it.
REAL_CALIBRATION_ROOT = fewshot.CALIBRATION_ROOT
REEXTRACT_NAMES = ("baseline", "port_scan", "syn_flood", "udp_flood", "icmp_flood")
REEXTRACT_PENDING = "re-extract pending: see data/calibration/2a2-reextract/README.md"

#: Neutral values for the 2C.1 fields the original 2A.2 records lack (stand-in only).
_NEUTRAL_CONNECTION_FEATURES = {
    "new_conns": 0,
    "new_conns_per_port": {},
    "completed_conns_per_port": {},
    "http_requests": 0,
    "recent_horizon_seconds": 60.0,
    "recent_new_conns_per_port": {},
    "recent_completed_conns_per_port": {},
}


def reextract_present(root=REAL_CALIBRATION_ROOT) -> bool:
    return all((root / "2a2-reextract" / f"{name}.jsonl").exists() for name in REEXTRACT_NAMES)


@pytest.fixture(scope="session")
def calibration_root_path(tmp_path_factory):
    """The real calibration root if the re-extract is there, else the stand-in (module docstring)."""
    if reextract_present():
        return REAL_CALIBRATION_ROOT
    root = tmp_path_factory.mktemp("stand-in") / "calibration"
    shutil.copytree(REAL_CALIBRATION_ROOT, root)
    (root / "2a2-reextract").mkdir(exist_ok=True)
    for name in REEXTRACT_NAMES:
        lines = []
        for line in (REAL_CALIBRATION_ROOT / f"{name}.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                record["features"] = {**_NEUTRAL_CONNECTION_FEATURES, **record["features"]}
                record.setdefault("src_macs", [])
                lines.append(json.dumps(record))
        (root / "2a2-reextract" / f"{name}.jsonl").write_text("".join(f"{line}\n" for line in lines),
                                                               encoding="utf-8")
    return root


@pytest.fixture(autouse=True)
def calibration_root(calibration_root_path, monkeypatch):
    """Point the default calibration root at `calibration_root_path` (import into a test module to use)."""
    monkeypatch.setattr(fewshot, "CALIBRATION_ROOT", calibration_root_path)
    return calibration_root_path


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that would reach the real HTTP client (import into a test module to use)."""

    def refuse(*args, **kwargs):
        raise AssertionError("a Phase 3A test tried to open a network connection")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)


def answer(label: str, confidence: float = 0.9, reason: str = "syn_count high: test.") -> str:
    return json.dumps({"label": label, "confidence": confidence, "reason": reason})


class FakeBackend:
    name = "fake"
    num_ctx = 8192
    num_predict = 64

    def __init__(self, respond=None, model: str = "fake-model") -> None:
        # respond(user_message) -> text, or a BackendResult, or raises.
        self.respond = respond or (lambda user: answer("BENIGN"))
        self.model = model
        self.calls: list[tuple[str, str]] = []

    def options(self) -> dict:
        return {"temperature": 0}

    def warmup(self) -> float:
        return 1.0

    def complete(self, system: str, user: str) -> BackendResult:
        self.calls.append((system, user))
        out = self.respond(user)
        if isinstance(out, BackendResult):
            return out
        return BackendResult(out, 1.0, raw_sha256="0" * 64)


def features_of(user: str) -> dict:
    """The features a FakeBackend received, parsed back from the user message."""
    return json.loads(user.split("Record: ", 1)[1])


class FakePost:
    """Replays `responses` in order: bytes, an HttpError, or an OSError."""

    def __init__(self, *responses) -> None:
        self.responses = list(responses)
        self.requests: list[dict] = []

    def __call__(self, url: str, payload: dict, headers: dict, timeout: float) -> bytes:
        self.requests.append({"url": url, "payload": payload, "headers": headers, "timeout": timeout})
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, (HttpError, OSError)):
            raise response
        return response


def ollama_body(text: str, done_reason: str = "stop") -> bytes:
    return json.dumps({
        "message": {"role": "assistant", "content": text},
        "done_reason": done_reason,
        "prompt_eval_count": 10,
        "eval_count": 20,
        "total_duration": 5_000_000,
        "load_duration": 1_000_000,
    }).encode()


def gemini_body(text: str, finish: str = "STOP", thought: str | None = None) -> bytes:
    parts = [{"text": thought, "thought": True}] if thought else []
    parts.append({"text": text})
    return json.dumps({
        "candidates": [{"content": {"parts": parts, "role": "model"}, "finishReason": finish}],
        "usageMetadata": {"promptTokenCount": 1500, "candidatesTokenCount": 30, "thoughtsTokenCount": 12},
        "modelVersion": "gemini-3.8-flash-001",
    }).encode()
