"""Rewrite tests/data/extractor_golden.json from the current extractor.

Run this only when a change to the record shape is intended (for example
adding a feature key), and review the diff in the commit.

    python tests/data/regenerate_golden.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from helpers import golden_packets, records_for  # noqa: E402

GOLDEN_PATH = Path(__file__).parent / "extractor_golden.json"


def main() -> None:
    GOLDEN_PATH.write_text(json.dumps(records_for(golden_packets()), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {GOLDEN_PATH}")


if __name__ == "__main__":
    main()
