# Phase 5A: classic machine-learning baseline (Random Forest, XGBoost)

Status: **approved 2026-11-19** (Cowork draft of 2026-11-19), implemented on branch `phase-5a-ml-baseline` up to
A2. Implementation notes and the A2 findings are in the section "Implementation (2026-11-19)" at the end.

## Why

The supervisor's email (2026-11-19) asks for a classic ML baseline on the same features, because the
literature the thesis cites says LLMs do not beat XGBoost on flow data. Today the thesis compares rules,
LLM-only, hybrid and Suricata; a trained classifier is missing. This phase adds it **without changing
anything that is already measured**: thresholds, prompt v2 (`ecb3d765…`), hybrid zones (`81cb6531…`),
the eval-01/02/03 labels and every number in the existing summaries stay as they are.

## Decisions

| ID | Decision |
|----|----------|
| M1 | **Data split.** Train on `eval-01.labelled.jsonl` + `eval-02.labelled.jsonl` (2036 windows, 139 attack). Test once on `eval-03.labelled.jsonl` (1125 windows, 148 attack), the held-out capture of Phase 4A. The calibration set is not used: it has no per-window labels. eval-01/02 were already the hybrid's development set (4A), so the ML model gets the same data the hybrid was developed on. |
| M2 | **No look at eval-03 before the freeze.** Model choice, features and hyperparameters are fixed in this spec and checked only on eval-01/02 (M6). The eval-03 run happens once, after the tag of M8. |
| M3 | **Features: the same numbers the rules and the LLM see, and nothing that identifies a host.** From each record's `features`: `packet_count`, `packet_rate`, `syn_count`, `ack_count`, `syn_ack_ratio`, `unique_ports`, `conns_per_ip`, `new_conns`, `http_requests`, `protocol_counts.tcp/udp/icmp`; and for each of the four per-port dicts (`new_conns_per_port`, `completed_conns_per_port`, `recent_new_conns_per_port`, `recent_completed_conns_per_port`) three columns: the value at port 22, at port 80, and the largest value at any other port (0 when absent). 24 columns. `window_seconds` and `recent_horizon_seconds` are constant and left out. **Never** `src_ip`, `src_macs`, timestamps, `label`, `part` or anything derived from them: a model that sees the source would learn "192.168.56.10 = attack". A test checks the column list. |
| M4 | **Target: the seven classes** (`BENIGN` + six attack types), as every other detector. The binary result (attack / benign) is derived from it as in T1. |
| M5 | **Two models, fixed hyperparameters, no tuning.** Random Forest (scikit-learn, already a dependency): `n_estimators=300`, `class_weight="balanced_subsample"`, `random_state=20261119`, other parameters default. XGBoost (new pinned dependency `xgboost`): `n_estimators=300`, `max_depth=4`, `learning_rate=0.1`, `objective="multi:softprob"`, sample weights balanced by class, `random_state=20261119`, `n_jobs=1` for determinism. The pinned versions go in `requirements.txt` and the summary. |
| M6 | **Development check on eval-01/02 only: leave-one-capture-out.** Train on eval-01, test on eval-02, and the reverse. Reported in the summary as "development" with the same tables as M9. It informs the discussion; it does not change M3/M5. |
| M7 | **From prediction to alert, the same path as the other detectors.** A window whose predicted class is not `BENIGN` becomes an alert with `attack_type` = that class and `confidence` = the model's probability for it. Then `rule_baseline.evaluation_filter()` (cooldown 0, confidence floor 0.5, protected host .20 drops only `PORT_SCAN`/`ICMP_FLOOD`, whitelist .1/.30), then `predictions_from_alerts` and `compute_metrics`. The unfiltered result (all predictions, no filter) is reported next to it, as in 3B. |
| M8 | **Freeze before eval-03.** Commit the trained models (or a deterministic training command plus the SHA-256 of the two training files and of the serialised models) and tag `prereg-ml-eval-03` before the first eval-03 prediction. The eval-03 run refuses a model whose hash is not the tagged one (same idea as the prompt freeze guard). |
| M9 | **Tables, for eval-03, with the existing builders where possible:** T1 binary recall / FPR with Wilson 95% intervals, precision, F1, macro-F1; T2 per class; T3 FPR per source (.40, .20, .30, .10); T4 episodes (`ttd_s`, missed); T7 per part S/M/K (`eval/parts.py`). The ML rows sit next to the existing rows of `experiments/evaluation-4a-eval03-summary.md` (rules, rules-low, LLM-only 4b and Gemini, hybrid 4b and Gemini, Suricata default and tuned), read from the committed predictions, **in a new file** `experiments/evaluation-5a-ml-summary.md`. The existing summaries are not regenerated. |
| M10 | **Cost.** Training time, model size, and prediction time per window (p50/p95 over eval-03), so 6.8 of the thesis can place ML next to the rules (ms) and the LLM (s). |
| M11 | **What the model looked at.** Random Forest impurity importance and permutation importance (on the M6 development folds, not on eval-03), top 10 features per model, for the discussion of explainability next to the LLM's reasons. |
| M12 | **Offline only.** No live `--detector ml` in this phase. A sentence in the summary notes that prediction is fast enough for live use (M10), so a live path is future work, not a limitation of the method. |

## Expected caveats (to be written in the summary, not fixed)

- The model is trained on traffic of the same lab, so it "knows the network" like the calibrated rules. It
  is a fair baseline for this thesis's central finding, not a test of generalisation; the public-dataset
  step (later) is.
- Small classes: `PORT_SCAN` has 5 training windows. Per-class results for it are noise and are read
  only with their Wilson interval.
- Part M of eval-03 holds attacks below the rule thresholds (HTTP 60/74 req/s, SSH with 1 and 2
  threads). The training captures have no such attacks. A miss there is the expected result for a model
  trained on above-threshold attacks and is reported as such.

## Code (suggested layout)

- `src/ptyxiaki/eval/ml_baseline.py`: `feature_matrix(records) -> (X, columns)`, `train(model, records)`,
  `predict_alerts(model, records) -> list[dict]` (M7), leave-one-capture-out (M6), importances (M11).
- `python -m ptyxiaki.eval ml-train` (writes models + hashes under `experiments/ml/`) and
  `python -m ptyxiaki.eval ml-report` (writes `experiments/evaluation-5a-ml-summary.md`).
- `tests/test_ml_baseline.py`: the M3 column list (no identity columns), flattening of the per-port dicts,
  determinism (two trainings give the same predictions), filter parity with the rules path, the M8 guard.

## Acceptance

- A1 tests pass on Windows; no change to any existing test or summary.
- A2 development report (M6) committed; reviewed with the user before the freeze.
- A3 tag `prereg-ml-eval-03` (M8).
- A4 one eval-03 run; `experiments/evaluation-5a-ml-summary.md` committed.
- A5 `/code-review` on the branch; findings fixed or listed as known issues; merge to `main`.

## Implementation (2026-11-19)

Written during implementation, before any eval-03 prediction. None of it changes M1-M12.

- **Code.** `src/ptyxiaki/eval/ml_baseline.py` (features, models, alerts, leave-one-capture-out,
  importances, M8 guard), `src/ptyxiaki/eval/ml_report.py`, CLIs `python -m ptyxiaki.eval ml-dev` and
  `ml-train`, tests in `tests/test_ml_baseline.py`. `ml-report` (eval-03, A4) is not written yet.
- **Development report location.** M6 asks for the development tables "in the summary". They are written
  now, at A2, to `experiments/evaluation-5a-ml-dev.md`; the A4 summary will point to that file (or include it)
  instead of recomputing it.
- **Target encoding.** Both models train on the class index of `CLASSES` (BENIGN first), so their
  probability columns are in `CLASSES` order. `argmax` breaks a tie towards the earlier class, the same
  order as the tie-break of `predictions_from_alerts`. Training refuses a set that lacks any of the seven
  classes, so the columns never shift.
- **Alerts (M7).** `rule = attack_type.lower()`, like the LLM's alerts, so the protected-host check of the
  filter (by rule name) treats ML exactly like the LLM. A test checks this parity on every class, the five
  lab sources and confidences around the 0.5 floor.
- **Serialisation (M8).** Each model is pickled with protocol 5 (`experiments/ml/rf.pkl`, `xgb.pkl`) with
  `experiments/ml/models.json` (SHA-256 of the two training files and of the two model files, versions,
  training time). `FROZEN_MODEL_SHA256` in `ml_baseline.py` is empty until A3. While it is empty, no capture
  outside eval-01/02 can be predicted. The guard hashes the file **before** unpickling it, so an unknown
  pickle is never loaded. Two trainings on Windows gave byte-identical files (rf `007ff7f8734f…`, xgb
  `245ed919cd2f…`, not committed: `ml-train` runs again at A3).
- **Versions.** `xgboost==3.4.1` is pinned in `requirements.txt`. `scikit-learn` stays `>=1.4` there,
  because the metrics code shares it. The exact versions (Python 3.14.4, numpy 2.5.4, scikit-learn
  1.9.1, xgboost 3.4.1) are written in the dev report and in `models.json`. The frozen pickles load only
  under these versions, so the eval-03 run uses the same Windows `.venv`.
- **M10.** The per-window time is one window predicted on its own: features, `predict_proba` and
  `argmax`, as a live path would do it. It is not a batch time divided by the window count.
- **M11.** Impurity importance is the mean decrease in impurity for Random Forest. For XGBoost it is
  the booster's `total_gain`, normalised to sum 1, because XGBoost has no impurity measure. Permutation
  importance is on the held-out capture of each fold: the drop in seven-class macro-F1 (`f1_macro`, no
  filter), 10 repeats, `random_state=20261119`.
- **T7** has no development rows: eval-01/02 have no parts.
- **eval-03 exposure.** During the data check on 2026-11-19, a script printed eval-03's label histogram
  (it is already in `data/evaluation/README.md`) and the feature dict of one eval-03 record. No code,
  feature or parameter came from it. M3 and M5 were fixed before that and did not change.

## A2: development check (2026-11-19, code 53dda2f)

Report: `experiments/evaluation-5a-ml-dev.md`. Pooled over the two held-out captures, after the filter:

| detector | recall | FPR |
|---|---|---|
| rules | 0.856 (119/139) | 0.002 (3/1897) |
| Random Forest (LOCO) | 0.561 (78/139) | 0.001 (1/1897) |
| XGBoost (LOCO) | 0.669 (93/139) | 0.005 (9/1897) |

Findings, descriptive (they change nothing, M6):

- **SYN_FLOOD and HTTP_FLOOD: recall 0 for both models in both folds.** The cause is a shift
  between the two captures, not a code fault. The SYN flood goes to port 80 in eval-01 and to port 22 in
  eval-02 (median `new_conns_per_port.80` 1210 against `.22` 1474). The HTTP flood keeps its connections
  alive in eval-01 (about 4 connections and 400 requests per window) but not in eval-02 (about 376 of each).
  A model trained on one variant does not recognise the other.
- **The 0.5 floor of M7 decides part of that.** Random Forest still names SYN_FLOOD for most of those
  windows, but with probability 0.29-0.46, and the filter drops them. Without the filter, recall is RF
  0.770 and XGBoost 0.755 (T1u). For a seven-class `argmax`, 0.5 is a stricter floor than for the
  rules' scaled confidence. The floor stays as M7 fixes it. The unfiltered row is reported next to it.
- **SSH_BRUTEFORCE: the models beat the rules** (recall RF 0.917, XGBoost 0.972, rules 0.528; median
  `ttd_s` 8.5 / 2.5 s, rules 34.5 s). The rules wait for the completed-connection count over 60 s. The
  models learn the shape of the first windows.
- The final models of M1 train on both captures, so they see both variants of each flood. eval-03 will
  show what this means for the held-out capture. Part M (below-threshold attacks) is not in any training
  capture.
- Cost: Random Forest 29 ms per window at p50 (300 trees, one row at a time), XGBoost 0.8 ms, rules
  0.07 ms.

## A3: freeze (2026-11-19)

Approved by the user on 2026-11-19, with no change, including the 0.5 floor of M7.

- `python -m ptyxiaki.eval ml-train` on code 2c4107d. Models committed in 52cd668: `experiments/ml/rf.pkl` SHA-256
  `007ff7f8734f48b572f0c60d8c84c6350ed0c2b15eb7d5fafe38cf7e00aa3866`, `experiments/ml/xgb.pkl`
  `245ed919cd2f95c8f1495a88ea29fec354d1c7d6fc925559a0b39c58076c117a`. These are the same bytes as the two
  determinism trainings.
- `FROZEN_MODEL_SHA256` holds them, and a test pins them. The eval-03 code (`eval/ml_eval03.py`, CLI `ml-report`)
  was written before the tag, so the tag covers the scoring as well. Tag `prereg-ml-eval-03` on b62fd6a.

## A4: the eval-03 run (2026-11-19)

One run: `python -m ptyxiaki.eval ml-report` on b62fd6a. Predictions are in
`experiments/ml/eval-03.{rf,xgb}.predictions.jsonl`, and the summary is in
`experiments/evaluation-5a-ml-summary.md` (commit dd1eafe). The run refuses to predict again. A
`--rescore` from the committed files gives the same summary (checked, except the `Generated` line and the
rules' wall-clock timing). Every row of the existing detectors is identical to
`experiments/evaluation-4a-eval03-summary.md`, which was not rewritten.

After the filter:

| detector | recall | FPR | FPR client .40 | part M recall |
|---|---|---|---|---|
| rules | 0.527 (78/148) | 0.003 (3/977) | 0.000 | 0.232 (19/82) |
| hybrid gemini-3.8-flash (H1b) | 0.919 (136/148) | 0.068 (66/977) | 0.132 (60/456) | 0.866 (71/82) |
| Random Forest | 0.797 (118/148) | 0.013 (13/977) | 0.013 (6/456) | 0.659 (54/82) |
| XGBoost | 0.838 (124/148) | 0.014 (14/977) | 0.011 (5/456) | 0.720 (59/82) |

- The caveat on part M expected a miss. Instead, both models detect all six part-M episodes. The HTTP
  episodes are detected in 1-4 s. The SSH episodes with 1 and 2 threads are detected in 55 / 25 s (Random Forest)
  and 37 / 25 s (XGBoost), where the rules miss them. This is a result, not a deviation from the spec.
- SSH_BRUTEFORCE windows: Random Forest 0.534, XGBoost 0.672, rules 0.207. HTTP_FLOOD: Random Forest 0.965,
  XGBoost 0.930, rules 0.596.
- Part K (the heavy benign client): FPR 0 for both models, against 0.075 for the Gemini hybrid.
- Cost (M10): Random Forest 28.4 ms per window (p50), XGBoost 0.82 ms, rules 0.06 ms, gemma3:4b 4358 ms,
  Gemini 3450 ms.

## A5: `/code-review` (2026-11-19) and fixes

Review of `main..phase-5a-ml-baseline` (9 commits). It found 10 issues, all in the new code of 5A. All are fixed,
each with a test that failed before the fix (14 new tests).

| # | Finding | Fix |
|---|---|---|
| 1 | `ml-report` predicted the models one after the other. A refusal on the second model left the first model's eval-03 file behind, and a clean retry was then possible only by predicting eval-03 again. | `predict_capture` first checks that no output exists and loads every model through the guard. Only then does it predict. |
| 2 | `ml-train` overwrote the frozen `rf.pkl` / `xgb.pkl` / `models.json` without warning. | It refuses unless `--overwrite` is given. |
| 3 | Only `xgboost` is pinned. The pickles also depend on scikit-learn and numpy. | `ml-report` refuses to unpickle under other numpy / scikit-learn / xgboost versions, or another Python minor version, than those in `models.json`. scikit-learn stays `>=1.4` in `requirements.txt`, because the rest of the evaluation code shares it. |
| 4 | `check_frozen` skipped the hash for a capture named `eval-01` / `eval-02`, which is only a file name. | Every model file is hash-checked, whatever capture it is for. The M6 folds live in memory and never load a file. |
| 5 | The cost table took sizes and times from `models.json` without checking that the file describes the frozen models. | `check_manifest` refuses a `models.json` whose hashes are not the frozen ones. |
| 6 | `check_header` accepted a header with no hash when no frozen hash existed (`None == None`). | Refused. |
| 7 | A non-numeric per-port count raised a raw `ValueError`, and `True` was read as 1. | `MlError`, like the scalar features. |
| 8 | `SEVERITY` and the alert loop were copies. | `SEVERITY` is the LLM path's table. One `alerts_from_rows` serves the M6 folds, `predict_alerts` and the eval-03 rows. |
| 9 | Repeated work: the model file was read twice, each eval-03 window was predicted twice, and each M6 fold was predicted twice. | `load_model` returns the digest of the bytes it checked and unpickled. Rows come from one pass, timed per window. On eval-01/02, the per-window probabilities of both frozen models are bit-for-bit equal to the batch ones. |
| 10 | The summary's Inputs section ignored `model_dir`. There were three existence checks. | It uses `model_dir`. One check remains. |

No number changed:
- A `--rescore` of `experiments/evaluation-5a-ml-summary.md` is identical except the `Generated` line and the
  rules' wall-clock row.
- A fresh `ml-dev` is identical except the `Generated` line and the wall-clock columns (train s, ms per
  window).
- T8 of A7 is identical byte for byte.
- `compare-eval03` differs from `experiments/evaluation-4a-eval03-summary.md` only in its `Generated` line and
  the rules' wall-clock timings.

The committed reports are not regenerated. Tests: 1295 passed, 7 skipped (Windows).
