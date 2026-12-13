"""Phase 5D A5: the one eval-04 run of the frozen Phase 5A models (spec N10).

    .venv\\Scripts\\python scripts\\eval\\eval04_ml.py

Predicts `data/evaluation/eval-04.labelled.jsonl` once with each frozen model and writes
`experiments/ml/eval-04.<model>.predictions.jsonl`, through the code of the eval-03 run
(`eval.ml_eval03.predict_capture`): every model file is hash-checked before it is unpickled (M8), the
library versions must be those of `experiments/ml/models.json`, and an existing predictions file is never
overwritten. Nothing is trained or tuned. The scores are made later by the eval-04 summary, from these files.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ptyxiaki.detect.llm.offline import file_sha256
from ptyxiaki.eval import ml_baseline as ml
from ptyxiaki.eval.compare import CompareError, load_capture
from ptyxiaki.eval.ml_eval03 import check_manifest, check_versions, predict_capture
from ptyxiaki.eval.ml_report import DEFAULT_MODEL_DIR, versions

LABELLED = "data/evaluation/eval-04.labelled.jsonl"
MANIFEST = "data/evaluation/eval-04.manifest.jsonl"


def main() -> int:
    try:
        manifest = json.loads((Path(DEFAULT_MODEL_DIR) / "models.json").read_text(encoding="utf-8"))
        check_manifest(manifest)
        check_versions(manifest.get("versions") or {}, versions())
        capture = load_capture(LABELLED, MANIFEST)
        outputs = predict_capture(capture, file_sha256(capture.labelled))
    except (ml.MlError, CompareError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for out in outputs:
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
