"""Rewrite tests/data/lab_alerts_golden.json from the current detector.

The file pins the alerts of the four baseline rules on the committed lab
captures (Phase 2C.1 spec, R4). Regenerate it only when a change to those
alerts is intended, and review the diff in the commit.

    python tests/data/regenerate_lab_alerts.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab_alerts import GOLDEN_PATH, all_lab_alerts  # noqa: E402


def main() -> None:
    GOLDEN_PATH.write_text(json.dumps(all_lab_alerts(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {GOLDEN_PATH}")


if __name__ == "__main__":
    main()
