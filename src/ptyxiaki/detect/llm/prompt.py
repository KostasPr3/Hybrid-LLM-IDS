"""The prompt: versioned instructions, few-shot block, query rendering, hash (D2, D8, D14).

Layout, fixed part first so Ollama's prompt cache reuses the prefix:

- system message: the body of `prompts/<version>.txt` (instructions, labels,
  field glossary, output schema; no numeric thresholds), then one example per
  label, each rendered exactly like a query plus its full answer;
- user message: the query record, last.

Only the record's `features` object is rendered, so `src_ip`, `src_macs`,
`ts`, `window_end` and `label` never reach the model (D2). Features are
validated first (`schema.validate_features`) and rendered as compact JSON
with sorted keys; floats are rounded to `FLOAT_DIGITS` decimals, because the
extractor's full-precision ratios (`0.0011507479861910242`) cost tokens and
carry nothing a 2 s window can resolve.

`prompt_hash` is the SHA-256 of the rendered system prompt (examples
included) and the user template, and is stored with every decision. It is the
value that gets frozen and pre-registered before Phase 3B (A6).

`check_size` refuses a prompt that might not fit in the model's context: the
estimate is the UTF-8 byte count, an upper bound on the token count for a
byte-level tokenizer, plus a margin for the chat template. Ollama would
otherwise truncate silently.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from ptyxiaki.detect.llm.fewshot import EVALUATION_ROOT, Example, load_examples
from ptyxiaki.detect.llm.schema import validate_features

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"
DEFAULT_PROMPT_VERSION = "v2"

#: The prompt frozen for Phase 3B (spec A6, 2026-10-19): v2. An evaluation input runs with this hash only.
FROZEN_PROMPT_HASH = "ecb3d765b24626c5f18737cb13fd3b2560b03f6608b513e521c9eb5761de1be1"

FLOAT_DIGITS = 3

USER_TEMPLATE = "Record: {record}"

#: Tokens reserved for the chat template's role markers and separators.
TEMPLATE_MARGIN_TOKENS = 64

_HEADER_SEED = re.compile(r"^#\s*fewshot-seed\s+(\d+)\s*$")
_HEADER_EXAMPLE = re.compile(r"^#\s*fewshot\s+([A-Z_]+)\s+(\S+):(\d+)\s*$")


class PromptTooLong(ValueError):
    """The rendered prompt might exceed the model's context window."""


class PromptNotFrozen(ValueError):
    """An evaluation input was about to be sent with a prompt other than the frozen one."""


def is_evaluation_input(path: str | Path) -> bool:
    """True for a path under `data/evaluation/` or a file named `eval-*` (eval-01.parquet, eval-02.pcap, ...).

    The name check covers the evaluation PCAPs, which stay in `~/captures/` on the Defender.
    """
    resolved = Path(path).resolve()
    return (resolved.is_relative_to(EVALUATION_ROOT.resolve()) or "evaluation" in resolved.parts
            or Path(path).name.lower().startswith("eval-"))


def check_frozen_for_evaluation(path: str | Path, prompt_hash: str) -> None:
    """Raise PromptNotFrozen if `path` is an evaluation input and the prompt is not the frozen one (A6)."""
    if is_evaluation_input(path) and prompt_hash != FROZEN_PROMPT_HASH:
        raise PromptNotFrozen(
            f"{Path(path).name} is an evaluation input: it runs only with the frozen prompt_hash "
            f"{FROZEN_PROMPT_HASH[:12]}, not {prompt_hash[:12]} (spec A6, amendment 26)"
        )


@dataclass(frozen=True)
class PromptFile:
    """A parsed prompt file: its header's few-shot selection and its body."""

    version: str
    seed: int | None
    selection: list[tuple[str, str, int]]
    body: str


def parse_prompt_file(text: str, version: str = "") -> PromptFile:
    """Split the leading '#' header from the body and read the few-shot selection."""
    lines = text.splitlines()
    header: list[str] = []
    while lines and lines[0].startswith("#"):
        header.append(lines.pop(0))
    seed = None
    selection: list[tuple[str, str, int]] = []
    for line in header:
        if match := _HEADER_SEED.match(line):
            seed = int(match.group(1))
        elif match := _HEADER_EXAMPLE.match(line):
            selection.append((match.group(1), match.group(2), int(match.group(3))))
    return PromptFile(version=version, seed=seed, selection=selection, body="\n".join(lines).strip() + "\n")


def load_prompt_file(version: str = DEFAULT_PROMPT_VERSION) -> PromptFile:
    if not re.fullmatch(r"v[0-9]+", version):
        raise ValueError(f"bad prompt version {version!r}")
    path = PROMPTS_DIR / f"{version}.txt"
    return parse_prompt_file(path.read_text(encoding="utf-8"), version)


def _round_floats(value):
    if isinstance(value, float):
        rounded = round(value, FLOAT_DIGITS)
        return int(rounded) if rounded.is_integer() else rounded
    if isinstance(value, dict):
        return {key: _round_floats(item) for key, item in value.items()}
    return value


def render_features(features: dict) -> str:
    """Validate and render one features object as compact, key-sorted JSON."""
    validate_features(features)
    return json.dumps(_round_floats(features), sort_keys=True, separators=(",", ":"))


def render_answer(answer: dict) -> str:
    return json.dumps(answer, separators=(",", ":"))


def render_examples(examples: list[Example]) -> str:
    blocks = []
    for number, example in enumerate(examples, start=1):
        blocks.append(
            f"Example {number}\n"
            f"{USER_TEMPLATE.format(record=render_features(example.features))}\n"
            f"Answer: {render_answer(example.answer())}"
        )
    return "\n\n".join(blocks) + "\n"


def estimate_tokens(text: str) -> int:
    """Upper bound on the token count: one token per UTF-8 byte at most."""
    return len(text.encode("utf-8"))


@dataclass(frozen=True)
class Prompt:
    """One rendered prompt, ready for a backend."""

    system: str
    user: str
    prompt_hash: str


class PromptBuilder:
    """Builds the fixed system prompt once and renders each query record."""

    def __init__(
        self,
        version: str = DEFAULT_PROMPT_VERSION,
        calibration_root: Path | None = None,
    ) -> None:
        prompt_file = load_prompt_file(version)
        if not prompt_file.selection:
            raise ValueError(f"prompt {version} lists no few-shot examples in its header")
        self.version = version
        self.examples = load_examples(prompt_file.selection, calibration_root)
        self.system = prompt_file.body + "\n" + render_examples(self.examples)
        self.prompt_hash = hashlib.sha256((self.system + "\x00" + USER_TEMPLATE).encode("utf-8")).hexdigest()

    def build(self, record: dict) -> Prompt:
        """Render one record. Reads only `record["features"]` (D2)."""
        features = record.get("features") if isinstance(record, dict) else None
        user = USER_TEMPLATE.format(record=render_features(features))
        return Prompt(system=self.system, user=user, prompt_hash=self.prompt_hash)

    def check_size(self, prompt: Prompt, num_ctx: int, num_predict: int) -> int:
        """Return the token estimate, or raise PromptTooLong if it might not fit."""
        estimate = estimate_tokens(prompt.system) + estimate_tokens(prompt.user) + TEMPLATE_MARGIN_TOKENS
        if estimate + num_predict > num_ctx:
            raise PromptTooLong(
                f"prompt estimate {estimate} tokens + {num_predict} to generate exceeds num_ctx {num_ctx}"
            )
        return estimate
