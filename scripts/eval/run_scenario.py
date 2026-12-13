#!/usr/bin/env python3
"""Phase 2D scenario orchestrator CLI (spec R3). Thin wrapper over
ptyxiaki.eval.scenario; the logic and its tests live in the package.

    python scripts/eval/run_scenario.py scenarios/eval-01.json eval-01 --dry-run
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"))

from ptyxiaki.eval.scenario import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
