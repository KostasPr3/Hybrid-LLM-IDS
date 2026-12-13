#!/usr/bin/env python3
"""Phase 3A smoke summary. Thin wrapper over `ptyxiaki.detect.llm.smoke_report`.

    python scripts/eval/smoke_report.py experiments/llm/smoke.ollama.gemma3-4b.predictions.jsonl
    python scripts/eval/smoke_report.py experiments/llm/smoke.gemini.gemini-3.8-flash.predictions.jsonl --scale 1950
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"))

from ptyxiaki.detect.llm.smoke_report import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
