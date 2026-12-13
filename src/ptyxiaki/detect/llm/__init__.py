"""Phase 3A: the LLM detector (Ollama live + offline, Gemini offline).

The LLM sees the same record a rule sees - the extractor's `features` object
for one (2 s window, source IP) - and answers with one of the seven classes in
forced JSON. It never sees rule outputs, rule thresholds, IP addresses,
timestamps or the label (spec D1/D2). Any failure, from a timeout to an
unknown label, fails open: the decision is BENIGN and counted, and a failure
never blocks (D4).

Modules:

- `schema.py`   feature validation, the output schema, answer parsing (D2/D4);
- `fewshot.py`  calibration-only few-shot examples (D8);
- `prompt.py`   the versioned prompt, rendering, `prompt_hash`, size check;
- `backends/`   Ollama (`/api/chat`) and Gemini (REST `generateContent`);
- `detector.py` one decision per record, decision -> alert (D5/D10);
- `offline.py`  the evaluation-input loader (D9) and the resumable
                predictions file (D12);
- `worker.py`   the live bounded queue (D7);
- `__main__.py` `python -m ptyxiaki.detect.llm offline|smoke`.
"""

from ptyxiaki.eval import BENIGN, CLASSES

#: The closed label set (D3): the model must answer with one of these.
LABELS = CLASSES

__all__ = ["BENIGN", "LABELS"]
