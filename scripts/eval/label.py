#!/usr/bin/env python3
"""Phase 2D labeller CLI (spec R4). Thin wrapper over `python -m ptyxiaki.eval label`.

    python scripts/eval/label.py eval-01.jsonl eval-01.manifest.jsonl -o eval-01.labelled.jsonl
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"))

from ptyxiaki.eval.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["label", *sys.argv[1:]]))
