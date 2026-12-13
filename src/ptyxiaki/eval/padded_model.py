"""A fitted classifier over a subset of CLASSES that answers with all seven columns (Phase 5C, condition R).

Its own module, so a pickled model always refers to `ptyxiaki.eval.padded_model.PaddedModel`, whichever script
trained it (a class defined in a module run with `python -m` pickles as `__main__.PaddedModel` and cannot be
loaded anywhere else).
"""

from __future__ import annotations

import numpy as np

from ptyxiaki.eval import CLASSES


class PaddedModel:
    """Wraps an estimator fitted on some of the CLASSES; the absent classes get probability 0."""

    def __init__(self, estimator, present: list[int], encoded: bool) -> None:
        self.estimator = estimator
        self.present = list(present)  # CLASSES indices, in the estimator's column order
        self.encoded = encoded  # XGBoost: the estimator was fitted on 0..k-1
        self.classes_ = np.arange(len(CLASSES))

    def predict_proba(self, x):
        proba = np.asarray(self.estimator.predict_proba(x), dtype=np.float64)
        out = np.zeros((proba.shape[0], len(CLASSES)))
        out[:, self.present] = proba
        return out

    def predict(self, x):
        return self.classes_[np.argmax(self.predict_proba(x), axis=1)]
