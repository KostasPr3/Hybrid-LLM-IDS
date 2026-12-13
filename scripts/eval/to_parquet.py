#!/usr/bin/env python3
"""Phase 2D Parquet export CLI (spec R8). Thin wrapper over `python -m ptyxiaki.eval parquet`.

    python scripts/eval/to_parquet.py eval-01.labelled.jsonl -o eval-01.parquet
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"))

from ptyxiaki.eval.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["parquet", *sys.argv[1:]]))
