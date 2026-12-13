# Phase 4A development summary: hybrid on eval-01/02 (spec A3)

Generated 2026-10-29T23:29:11Z by `python -m ptyxiaki.eval compare-hybrid`, code `00dcd8faa8c975edacced529347a220a12be7786+dirty`.

**Development set (spec H9).** eval-01/02 were seen in Phase 3B. These tables are for developing the hybrid, not the result for RQ4; the blind test is eval-03.

Conventions: as in the 3B summary (`ptyxiaki.eval.compare`): headline after the shared evaluation filter, `rate (hits/total) [95% Wilson interval]`, pooled = summed counts, any attack class on an attack window is a binary TP.

- Zones: `config/hybrid-zones.json`, SHA-256 `81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc` (frozen 2026-10-26).
- Hybrid (spec H7) = synthesis: the router on every record, the rules' alerts for CLEAR_ATTACK / CLEAR_BENIGN, the 3B LLM-only answer for CONFIRM / ESCALATE. No new LLM call.
- `hybrid <model>` is H1b, the main hybrid (zone consistency, spec H1b of 2026-10-30, chosen after this development set and before the pre-registration): the LLM's attack answer on a CONFIRM / ESCALATE window stands only if its class is that of a zone holding the window (SSH zone: SSH_BRUTEFORCE; web zone: HTTP_FLOOD); otherwise BENIGN. `hybrid <model> H1 (ablation)` is the original H1 from the same file.
- `rules-low (H8)` = the rules with thresholds `http_flood` min_http_rate 45, `ssh_bruteforce` min_attempts 3 (the ESCALATE bounds), no LLM.
- `hybrid gemini-3.8-flash maxtok2048 (sensitivity)` uses the post-hoc maxtok2048 re-run of the 3B parse failures in place of those rows (3B deviation from E8); not a headline row.
- Check (A3): the `rules` and LLM-only rows of T1 against the 3B summary T1: yes, all lines are identical (9 lines checked).
- LLM-only input files: the Inputs table below hashes the committed files (LF line ends). The 3B summary hashed the Windows working copies, written in text mode with CRLF line ends; git stores LF. Same content, different bytes. For each file, the form whose hash the 3B Inputs table shows:
  - `experiments/llm/eval/eval-01.ollama.gemma3-4b.predictions.jsonl`: 3B shows the CRLF hash `7105a80df41e`
  - `experiments/llm/eval/eval-02.ollama.gemma3-4b.predictions.jsonl`: 3B shows the CRLF hash `8dede9ca6ea9`
  - `experiments/llm/eval/eval-01.gemini.gemini-3.8-flash.predictions.jsonl`: 3B shows the CRLF hash `cebbb19dc110`
  - `experiments/llm/eval/eval-02.gemini.gemini-3.8-flash.predictions.jsonl`: 3B shows the CRLF hash `42adc53e1d8a`

## Inputs

| detector | capture | input | SHA-256 | model / options | E2 |
|---|---|---|---|---|---|
| labels | eval-01 | `data/evaluation/eval-01.labelled.jsonl` | `25aa8bda6c95` | 1021 records, 6 episodes | – |
| labels | eval-02 | `data/evaluation/eval-02.labelled.jsonl` | `54d23cbe805b` | 1015 records, 6 episodes | – |
| gemma3:4b | eval-01 | `experiments/llm/eval/eval-01.ollama.gemma3-4b.predictions.jsonl` | `0088de393366` | gemma3:4b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1021/1021 rows, decided 976, skipped 45, parse failures 0, transient 0, http_400 0, runs 1 |
| gemma3:4b | eval-02 | `experiments/llm/eval/eval-02.ollama.gemma3-4b.predictions.jsonl` | `2a52776e2332` | gemma3:4b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1015/1015 rows, decided 973, skipped 42, parse failures 0, transient 0, http_400 0, runs 1 |
| gemini-3.8-flash | eval-01 | `experiments/llm/eval/eval-01.gemini.gemini-3.8-flash.predictions.jsonl` | `af1a2a0446be` | gemini-3.8-flash, prompt `ecb3d765b246`, temperature 0, seed 42, max_output_tokens 512, thinking_config {'thinkingLevel': 'low'} | pass: 1021/1021 rows, decided 976, skipped 45, parse failures 76, transient 0, http_400 0, runs 2 |
| gemini-3.8-flash | eval-02 | `experiments/llm/eval/eval-02.gemini.gemini-3.8-flash.predictions.jsonl` | `131b79e6a0ae` | gemini-3.8-flash, prompt `ecb3d765b246`, temperature 0, seed 42, max_output_tokens 512, thinking_config {'thinkingLevel': 'low'} | pass: 1015/1015 rows, decided 973, skipped 42, parse failures 85, transient 0, http_400 0, runs 2 |
| rules | eval-01 | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| rules-low (H8) | eval-01 | in-process `run_rules` | – | thresholds `http_flood` min_http_rate 45, `ssh_bruteforce` min_attempts 3, otherwise as `rules` | – |
| rules | eval-02 | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| rules-low (H8) | eval-02 | in-process `run_rules` | – | thresholds `http_flood` min_http_rate 45, `ssh_bruteforce` min_attempts 3, otherwise as `rules` | – |
| hybrid gemma3:4b | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.ollama.gemma3-4b.predictions.jsonl` | `ee143d038665` | synthesis of `eval-01.ollama.gemma3-4b.predictions.jsonl` `0088de393366`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemma3:4b | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.ollama.gemma3-4b.predictions.jsonl` | `e7348c82f5b0` | synthesis of `eval-02.ollama.gemma3-4b.predictions.jsonl` `2a52776e2332`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemma3:4b H1 (ablation) | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.ollama.gemma3-4b.predictions.jsonl` | `ee143d038665` | synthesis of `eval-01.ollama.gemma3-4b.predictions.jsonl` `0088de393366`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemma3:4b H1 (ablation) | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.ollama.gemma3-4b.predictions.jsonl` | `e7348c82f5b0` | synthesis of `eval-02.ollama.gemma3-4b.predictions.jsonl` `2a52776e2332`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `ba9487744520` | synthesis of `eval-01.gemini.gemini-3.8-flash.predictions.jsonl` `af1a2a0446be`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `f174870e0207` | synthesis of `eval-02.gemini.gemini-3.8-flash.predictions.jsonl` `131b79e6a0ae`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `ba9487744520` | synthesis of `eval-01.gemini.gemini-3.8-flash.predictions.jsonl` `af1a2a0446be`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `f174870e0207` | synthesis of `eval-02.gemini.gemini-3.8-flash.predictions.jsonl` `131b79e6a0ae`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `84d410931fa5` | synthesis of `eval-01.gemini.gemini-3.8-flash.predictions.jsonl` `af1a2a0446be`, replacements `eval-01.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` `bd3135a57e8e`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `9023312c5c95` | synthesis of `eval-02.gemini.gemini-3.8-flash.predictions.jsonl` `131b79e6a0ae`, replacements `eval-02.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` `1eadb221ad6f`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | `experiments/hybrid/dev/eval-01.hybrid.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `84d410931fa5` | synthesis of `eval-01.gemini.gemini-3.8-flash.predictions.jsonl` `af1a2a0446be`, replacements `eval-01.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` `bd3135a57e8e`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | `experiments/hybrid/dev/eval-02.hybrid.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `9023312c5c95` | synthesis of `eval-02.gemini.gemini-3.8-flash.predictions.jsonl` `131b79e6a0ae`, replacements `eval-02.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` `1eadb221ad6f`; zones `81cb65316363` | pass: frozen zones, one row per record, LLM file passes E2, a fresh synthesis gives the same rows |

## T1 — Binary (attack vs BENIGN), after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 2 | 11 | 949 | 0.967 | 0.843 (59/70) [0.740, 0.910] | 0.901 | 0.002 (2/951) [0.001, 0.008] | 0.898 (6) | – |
| rules | eval-02 | 60 | 1 | 9 | 945 | 0.984 | 0.870 (60/69) [0.770, 0.930] | 0.923 | 0.001 (1/946) [0.000, 0.006] | 0.943 (6) | – |
| rules | pooled | 119 | 3 | 20 | 1894 | 0.975 | 0.856 (119/139) [0.788, 0.905] | 0.912 | 0.002 (3/1897) [0.001, 0.005] | 0.919 (6) | – |
| rules-low (H8) | eval-01 | 66 | 230 | 4 | 721 | 0.223 | 0.943 (66/70) [0.862, 0.978] | 0.361 | 0.242 (230/951) [0.216, 0.270] | 0.718 (6) | – |
| rules-low (H8) | eval-02 | 67 | 179 | 2 | 767 | 0.272 | 0.971 (67/69) [0.900, 0.992] | 0.425 | 0.189 (179/946) [0.166, 0.215] | 0.777 (6) | – |
| rules-low (H8) | pooled | 133 | 409 | 6 | 1488 | 0.245 | 0.957 (133/139) [0.909, 0.980] | 0.391 | 0.216 (409/1897) [0.198, 0.235] | 0.744 (6) | – |
| gemma3:4b | eval-01 | 64 | 779 | 6 | 172 | 0.076 | 0.914 (64/70) [0.825, 0.960] | 0.140 | 0.819 (779/951) [0.793, 0.842] | 0.542 (6) | 0 (0.0% of 976 decided) |
| gemma3:4b | eval-02 | 64 | 757 | 5 | 189 | 0.078 | 0.928 (64/69) [0.841, 0.969] | 0.144 | 0.800 (757/946) [0.774, 0.824] | 0.576 (6) | 0 (0.0% of 973 decided) |
| gemma3:4b | pooled | 128 | 1536 | 11 | 361 | 0.077 | 0.921 (128/139) [0.864, 0.955] | 0.142 | 0.810 (1536/1897) [0.791, 0.827] | 0.557 (6) | 0 (0.0% of 1949 decided) |
| gemini-3.8-flash | eval-01 | 66 | 76 | 4 | 875 | 0.465 | 0.943 (66/70) [0.862, 0.978] | 0.623 | 0.080 (76/951) [0.064, 0.099] | 0.786 (6) | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) |
| gemini-3.8-flash | eval-02 | 63 | 58 | 6 | 888 | 0.521 | 0.913 (63/69) [0.823, 0.960] | 0.663 | 0.061 (58/946) [0.048, 0.078] | 0.822 (6) | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) |
| gemini-3.8-flash | pooled | 129 | 134 | 10 | 1763 | 0.490 | 0.928 (129/139) [0.873, 0.960] | 0.642 | 0.071 (134/1897) [0.060, 0.083] | 0.801 (6) | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) |
| hybrid gemma3:4b | eval-01 | 66 | 87 | 4 | 864 | 0.431 | 0.943 (66/70) [0.862, 0.978] | 0.592 | 0.091 (87/951) [0.075, 0.111] | 0.783 (6) | – |
| hybrid gemma3:4b | eval-02 | 67 | 51 | 2 | 895 | 0.568 | 0.971 (67/69) [0.900, 0.992] | 0.717 | 0.054 (51/946) [0.041, 0.070] | 0.853 (6) | – |
| hybrid gemma3:4b | pooled | 133 | 138 | 6 | 1759 | 0.491 | 0.957 (133/139) [0.909, 0.980] | 0.649 | 0.073 (138/1897) [0.062, 0.085] | 0.813 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-01 | 66 | 194 | 4 | 757 | 0.254 | 0.943 (66/70) [0.862, 0.978] | 0.400 | 0.204 (194/951) [0.180, 0.231] | 0.756 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-02 | 67 | 158 | 2 | 788 | 0.298 | 0.971 (67/69) [0.900, 0.992] | 0.456 | 0.167 (158/946) [0.145, 0.192] | 0.804 (6) | – |
| hybrid gemma3:4b H1 (ablation) | pooled | 133 | 352 | 6 | 1545 | 0.274 | 0.957 (133/139) [0.909, 0.980] | 0.426 | 0.186 (352/1897) [0.169, 0.204] | 0.778 (6) | – |
| hybrid gemini-3.8-flash | eval-01 | 66 | 43 | 4 | 908 | 0.606 | 0.943 (66/70) [0.862, 0.978] | 0.737 | 0.045 (43/951) [0.034, 0.060] | 0.825 (6) | – |
| hybrid gemini-3.8-flash | eval-02 | 66 | 45 | 3 | 901 | 0.595 | 0.957 (66/69) [0.880, 0.985] | 0.733 | 0.048 (45/946) [0.036, 0.063] | 0.857 (6) | – |
| hybrid gemini-3.8-flash | pooled | 132 | 88 | 7 | 1809 | 0.600 | 0.950 (132/139) [0.900, 0.975] | 0.735 | 0.046 (88/1897) [0.038, 0.057] | 0.839 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | 66 | 66 | 4 | 885 | 0.500 | 0.943 (66/70) [0.862, 0.978] | 0.653 | 0.069 (66/951) [0.055, 0.087] | 0.794 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | 66 | 53 | 3 | 893 | 0.555 | 0.957 (66/69) [0.880, 0.985] | 0.702 | 0.056 (53/946) [0.043, 0.073] | 0.842 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | pooled | 132 | 119 | 7 | 1778 | 0.526 | 0.950 (132/139) [0.900, 0.975] | 0.677 | 0.063 (119/1897) [0.053, 0.075] | 0.815 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 66 | 52 | 4 | 899 | 0.559 | 0.943 (66/70) [0.862, 0.978] | 0.702 | 0.055 (52/951) [0.042, 0.071] | 0.811 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 67 | 47 | 2 | 899 | 0.588 | 0.971 (67/69) [0.900, 0.992] | 0.732 | 0.050 (47/946) [0.038, 0.065] | 0.859 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 133 | 99 | 6 | 1798 | 0.573 | 0.957 (133/139) [0.909, 0.980] | 0.717 | 0.052 (99/1897) [0.043, 0.063] | 0.833 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | 66 | 76 | 4 | 875 | 0.465 | 0.943 (66/70) [0.862, 0.978] | 0.623 | 0.080 (76/951) [0.064, 0.099] | 0.782 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | 67 | 56 | 2 | 890 | 0.545 | 0.971 (67/69) [0.900, 0.992] | 0.698 | 0.059 (56/946) [0.046, 0.076] | 0.842 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | pooled | 133 | 132 | 6 | 1765 | 0.502 | 0.957 (133/139) [0.909, 0.980] | 0.658 | 0.070 (132/1897) [0.059, 0.082] | 0.808 (6) | – |

The parse-failure column is for the LLM-only rows; for the hybrid rows see T5.

### T1u — Binary, unfiltered

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 452 | 11 | 499 | 0.115 | 0.843 (59/70) [0.740, 0.910] | 0.203 | 0.475 (452/951) [0.444, 0.507] | 0.766 (6) | – |
| rules | eval-02 | 60 | 451 | 9 | 495 | 0.117 | 0.870 (60/69) [0.770, 0.930] | 0.207 | 0.477 (451/946) [0.445, 0.509] | 0.778 (6) | – |
| rules | pooled | 119 | 903 | 20 | 994 | 0.116 | 0.856 (119/139) [0.788, 0.905] | 0.205 | 0.476 (903/1897) [0.454, 0.499] | 0.772 (6) | – |
| rules-low (H8) | eval-01 | 66 | 681 | 4 | 270 | 0.088 | 0.943 (66/70) [0.862, 0.978] | 0.162 | 0.716 (681/951) [0.687, 0.744] | 0.586 (6) | – |
| rules-low (H8) | eval-02 | 67 | 630 | 2 | 316 | 0.096 | 0.971 (67/69) [0.900, 0.992] | 0.175 | 0.666 (630/946) [0.635, 0.695] | 0.612 (6) | – |
| rules-low (H8) | pooled | 133 | 1311 | 6 | 586 | 0.092 | 0.957 (133/139) [0.909, 0.980] | 0.168 | 0.691 (1311/1897) [0.670, 0.711] | 0.597 (6) | – |
| gemma3:4b | eval-01 | 64 | 841 | 6 | 110 | 0.071 | 0.914 (64/70) [0.825, 0.960] | 0.131 | 0.884 (841/951) [0.862, 0.903] | 0.368 (6) | 0 (0.0% of 976 decided) |
| gemma3:4b | eval-02 | 64 | 850 | 5 | 96 | 0.070 | 0.928 (64/69) [0.841, 0.969] | 0.130 | 0.899 (850/946) [0.878, 0.916] | 0.362 (6) | 0 (0.0% of 973 decided) |
| gemma3:4b | pooled | 128 | 1691 | 11 | 206 | 0.070 | 0.921 (128/139) [0.864, 0.955] | 0.131 | 0.891 (1691/1897) [0.877, 0.905] | 0.364 (6) | 0 (0.0% of 1949 decided) |
| gemini-3.8-flash | eval-01 | 66 | 223 | 4 | 728 | 0.228 | 0.943 (66/70) [0.862, 0.978] | 0.368 | 0.234 (223/951) [0.209, 0.262] | 0.606 (6) | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) |
| gemini-3.8-flash | eval-02 | 63 | 214 | 6 | 732 | 0.227 | 0.913 (63/69) [0.823, 0.960] | 0.364 | 0.226 (214/946) [0.201, 0.254] | 0.607 (6) | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) |
| gemini-3.8-flash | pooled | 129 | 437 | 10 | 1460 | 0.228 | 0.928 (129/139) [0.873, 0.960] | 0.366 | 0.230 (437/1897) [0.212, 0.250] | 0.605 (6) | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) |
| hybrid gemma3:4b | eval-01 | 66 | 537 | 4 | 414 | 0.109 | 0.943 (66/70) [0.862, 0.978] | 0.196 | 0.565 (537/951) [0.533, 0.596] | 0.651 (6) | – |
| hybrid gemma3:4b | eval-02 | 67 | 501 | 2 | 445 | 0.118 | 0.971 (67/69) [0.900, 0.992] | 0.210 | 0.530 (501/946) [0.498, 0.561] | 0.688 (6) | – |
| hybrid gemma3:4b | pooled | 133 | 1038 | 6 | 859 | 0.114 | 0.957 (133/139) [0.909, 0.980] | 0.203 | 0.547 (1038/1897) [0.525, 0.569] | 0.667 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-01 | 66 | 644 | 4 | 307 | 0.093 | 0.943 (66/70) [0.862, 0.978] | 0.169 | 0.677 (644/951) [0.647, 0.706] | 0.625 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-02 | 67 | 608 | 2 | 338 | 0.099 | 0.971 (67/69) [0.900, 0.992] | 0.180 | 0.643 (608/946) [0.612, 0.673] | 0.639 (6) | – |
| hybrid gemma3:4b H1 (ablation) | pooled | 133 | 1252 | 6 | 645 | 0.096 | 0.957 (133/139) [0.909, 0.980] | 0.175 | 0.660 (1252/1897) [0.638, 0.681] | 0.631 (6) | – |
| hybrid gemini-3.8-flash | eval-01 | 66 | 493 | 4 | 458 | 0.118 | 0.943 (66/70) [0.862, 0.978] | 0.210 | 0.518 (493/951) [0.487, 0.550] | 0.693 (6) | – |
| hybrid gemini-3.8-flash | eval-02 | 66 | 495 | 3 | 451 | 0.118 | 0.957 (66/69) [0.880, 0.985] | 0.210 | 0.523 (495/946) [0.491, 0.555] | 0.692 (6) | – |
| hybrid gemini-3.8-flash | pooled | 132 | 988 | 7 | 909 | 0.118 | 0.950 (132/139) [0.900, 0.975] | 0.210 | 0.521 (988/1897) [0.498, 0.543] | 0.692 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | 66 | 516 | 4 | 435 | 0.113 | 0.943 (66/70) [0.862, 0.978] | 0.202 | 0.543 (516/951) [0.511, 0.574] | 0.663 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | 66 | 503 | 3 | 443 | 0.116 | 0.957 (66/69) [0.880, 0.985] | 0.207 | 0.532 (503/946) [0.500, 0.563] | 0.677 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | pooled | 132 | 1019 | 7 | 878 | 0.115 | 0.950 (132/139) [0.900, 0.975] | 0.205 | 0.537 (1019/1897) [0.515, 0.560] | 0.668 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 66 | 502 | 4 | 449 | 0.116 | 0.943 (66/70) [0.862, 0.978] | 0.207 | 0.528 (502/951) [0.496, 0.559] | 0.679 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 67 | 497 | 2 | 449 | 0.119 | 0.971 (67/69) [0.900, 0.992] | 0.212 | 0.525 (497/946) [0.494, 0.557] | 0.694 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 133 | 999 | 6 | 898 | 0.117 | 0.957 (133/139) [0.909, 0.980] | 0.209 | 0.527 (999/1897) [0.504, 0.549] | 0.686 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | 66 | 526 | 4 | 425 | 0.111 | 0.943 (66/70) [0.862, 0.978] | 0.199 | 0.553 (526/951) [0.521, 0.584] | 0.650 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | 67 | 506 | 2 | 440 | 0.117 | 0.971 (67/69) [0.900, 0.992] | 0.209 | 0.535 (506/946) [0.503, 0.566] | 0.677 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | pooled | 133 | 1032 | 6 | 865 | 0.114 | 0.957 (133/139) [0.909, 0.980] | 0.204 | 0.544 (1032/1897) [0.522, 0.566] | 0.661 (6) | – |

## T2 — Recall per class, after the filter

| class | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.818 (9/11) [0.523, 0.949] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.636 (7/11) [0.354, 0.848] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | eval-02 | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 1.000 (16/16) [0.806, 1.000] | 0.750 (12/16) [0.505, 0.898] | 1.000 (16/16) [0.806, 1.000] | 1.000 (16/16) [0.806, 1.000] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 1.000 (16/16) [0.806, 1.000] |
| HTTP_FLOOD | pooled | 0.938 (30/32) [0.799, 0.983] | 0.969 (31/32) [0.843, 0.994] | 1.000 (32/32) [0.893, 1.000] | 0.844 (27/32) [0.682, 0.931] | 0.969 (31/32) [0.843, 0.994] | 0.969 (31/32) [0.843, 0.994] | 0.938 (30/32) [0.799, 0.983] | 0.938 (30/32) [0.799, 0.983] | 0.969 (31/32) [0.843, 0.994] | 0.969 (31/32) [0.843, 0.994] |
| SSH_BRUTEFORCE | eval-01 | 0.500 (9/18) [0.290, 0.710] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | eval-02 | 0.556 (10/18) [0.337, 0.754] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | pooled | 0.528 (19/36) [0.370, 0.680] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] |

## T3 — FPR per source, after the filter

| source | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | 0.000 (0/453) [0.000, 0.008] | 0.503 (228/453) [0.457, 0.549] | 0.894 (405/453) [0.862, 0.919] | 0.163 (74/453) [0.132, 0.200] | 0.188 (85/453) [0.154, 0.226] | 0.424 (192/453) [0.379, 0.470] | 0.091 (41/453) [0.067, 0.120] | 0.141 (64/453) [0.112, 0.176] | 0.110 (50/453) [0.085, 0.143] | 0.163 (74/453) [0.132, 0.200] |
| client 192.168.56.40 | eval-02 | 0.000 (0/452) [0.000, 0.008] | 0.394 (178/452) [0.350, 0.440] | 0.923 (417/452) [0.894, 0.944] | 0.126 (57/452) [0.099, 0.160] | 0.111 (50/452) [0.085, 0.143] | 0.347 (157/452) [0.305, 0.392] | 0.097 (44/452) [0.073, 0.128] | 0.115 (52/452) [0.089, 0.148] | 0.102 (46/452) [0.077, 0.133] | 0.122 (55/452) [0.095, 0.155] |
| client 192.168.56.40 | pooled | 0.000 (0/905) [0.000, 0.004] | 0.449 (406/905) [0.417, 0.481] | 0.908 (822/905) [0.888, 0.925] | 0.145 (131/905) [0.123, 0.169] | 0.149 (135/905) [0.127, 0.174] | 0.386 (349/905) [0.354, 0.418] | 0.094 (85/905) [0.077, 0.115] | 0.128 (116/905) [0.108, 0.152] | 0.106 (96/905) [0.088, 0.128] | 0.143 (129/905) [0.121, 0.167] |
| Victim 192.168.56.20 (replies) | eval-01 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.825 (372/451) [0.787, 0.857] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | eval-02 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.752 (339/451) [0.710, 0.789] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | pooled | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.788 (711/902) [0.760, 0.814] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] |
| attacker 192.168.56.10 outside episodes | eval-01 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] |
| attacker 192.168.56.10 outside episodes | eval-02 | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] |
| attacker 192.168.56.10 outside episodes | pooled | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] |
| all BENIGN windows | eval-01 | 0.002 (2/951) [0.001, 0.008] | 0.242 (230/951) [0.216, 0.270] | 0.819 (779/951) [0.793, 0.842] | 0.080 (76/951) [0.064, 0.099] | 0.091 (87/951) [0.075, 0.111] | 0.204 (194/951) [0.180, 0.231] | 0.045 (43/951) [0.034, 0.060] | 0.069 (66/951) [0.055, 0.087] | 0.055 (52/951) [0.042, 0.071] | 0.080 (76/951) [0.064, 0.099] |
| all BENIGN windows | eval-02 | 0.001 (1/946) [0.000, 0.006] | 0.189 (179/946) [0.166, 0.215] | 0.800 (757/946) [0.774, 0.824] | 0.061 (58/946) [0.048, 0.078] | 0.054 (51/946) [0.041, 0.070] | 0.167 (158/946) [0.145, 0.192] | 0.048 (45/946) [0.036, 0.063] | 0.056 (53/946) [0.043, 0.073] | 0.050 (47/946) [0.038, 0.065] | 0.059 (56/946) [0.046, 0.076] |
| all BENIGN windows | pooled | 0.002 (3/1897) [0.001, 0.005] | 0.216 (409/1897) [0.198, 0.235] | 0.810 (1536/1897) [0.791, 0.827] | 0.071 (134/1897) [0.060, 0.083] | 0.073 (138/1897) [0.062, 0.085] | 0.186 (352/1897) [0.169, 0.204] | 0.046 (88/1897) [0.038, 0.057] | 0.063 (119/1897) [0.053, 0.075] | 0.052 (99/1897) [0.043, 0.063] | 0.070 (132/1897) [0.059, 0.082] |

### T3c — False positives per source by the class they fired as, after the filter

| source | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | – | SSH_BRUTEFORCE 174, HTTP_FLOOD 54 | HTTP_FLOOD 375, SSH_BRUTEFORCE 30 | HTTP_FLOOD 53, SSH_BRUTEFORCE 21 | HTTP_FLOOD 67, SSH_BRUTEFORCE 18 | HTTP_FLOOD 174, SSH_BRUTEFORCE 18 | SSH_BRUTEFORCE 21, HTTP_FLOOD 20 | HTTP_FLOOD 43, SSH_BRUTEFORCE 21 | SSH_BRUTEFORCE 28, HTTP_FLOOD 22 | HTTP_FLOOD 46, SSH_BRUTEFORCE 28 |
| client 192.168.56.40 | eval-02 | – | SSH_BRUTEFORCE 144, HTTP_FLOOD 34 | HTTP_FLOOD 392, SSH_BRUTEFORCE 25 | HTTP_FLOOD 30, SSH_BRUTEFORCE 27 | HTTP_FLOOD 35, SSH_BRUTEFORCE 15 | HTTP_FLOOD 142, SSH_BRUTEFORCE 15 | SSH_BRUTEFORCE 27, HTTP_FLOOD 17 | SSH_BRUTEFORCE 27, HTTP_FLOOD 25 | SSH_BRUTEFORCE 29, HTTP_FLOOD 17 | SSH_BRUTEFORCE 29, HTTP_FLOOD 26 |
| client 192.168.56.40 | pooled | – | SSH_BRUTEFORCE 318, HTTP_FLOOD 88 | HTTP_FLOOD 767, SSH_BRUTEFORCE 55 | HTTP_FLOOD 83, SSH_BRUTEFORCE 48 | HTTP_FLOOD 102, SSH_BRUTEFORCE 33 | HTTP_FLOOD 316, SSH_BRUTEFORCE 33 | SSH_BRUTEFORCE 48, HTTP_FLOOD 37 | HTTP_FLOOD 68, SSH_BRUTEFORCE 48 | SSH_BRUTEFORCE 57, HTTP_FLOOD 39 | HTTP_FLOOD 72, SSH_BRUTEFORCE 57 |
| Victim 192.168.56.20 (replies) | eval-01 | – | – | SYN_FLOOD 372 | – | – | – | – | – | – | – |
| Victim 192.168.56.20 (replies) | eval-02 | – | – | SYN_FLOOD 339 | – | – | – | – | – | – | – |
| Victim 192.168.56.20 (replies) | pooled | – | – | SYN_FLOOD 711 | – | – | – | – | – | – | – |
| attacker 192.168.56.10 outside episodes | eval-01 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 |
| attacker 192.168.56.10 outside episodes | eval-02 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 |
| attacker 192.168.56.10 outside episodes | pooled | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 |
| all BENIGN windows | eval-01 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 176, HTTP_FLOOD 54 | HTTP_FLOOD 375, SYN_FLOOD 372, SSH_BRUTEFORCE 32 | HTTP_FLOOD 53, SSH_BRUTEFORCE 23 | HTTP_FLOOD 67, SSH_BRUTEFORCE 20 | HTTP_FLOOD 174, SSH_BRUTEFORCE 20 | SSH_BRUTEFORCE 23, HTTP_FLOOD 20 | HTTP_FLOOD 43, SSH_BRUTEFORCE 23 | SSH_BRUTEFORCE 30, HTTP_FLOOD 22 | HTTP_FLOOD 46, SSH_BRUTEFORCE 30 |
| all BENIGN windows | eval-02 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 145, HTTP_FLOOD 34 | HTTP_FLOOD 392, SYN_FLOOD 339, SSH_BRUTEFORCE 26 | HTTP_FLOOD 30, SSH_BRUTEFORCE 28 | HTTP_FLOOD 35, SSH_BRUTEFORCE 16 | HTTP_FLOOD 142, SSH_BRUTEFORCE 16 | SSH_BRUTEFORCE 28, HTTP_FLOOD 17 | SSH_BRUTEFORCE 28, HTTP_FLOOD 25 | SSH_BRUTEFORCE 30, HTTP_FLOOD 17 | SSH_BRUTEFORCE 30, HTTP_FLOOD 26 |
| all BENIGN windows | pooled | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 321, HTTP_FLOOD 88 | HTTP_FLOOD 767, SYN_FLOOD 711, SSH_BRUTEFORCE 58 | HTTP_FLOOD 83, SSH_BRUTEFORCE 51 | HTTP_FLOOD 102, SSH_BRUTEFORCE 36 | HTTP_FLOOD 316, SSH_BRUTEFORCE 36 | SSH_BRUTEFORCE 51, HTTP_FLOOD 37 | HTTP_FLOOD 68, SSH_BRUTEFORCE 51 | SSH_BRUTEFORCE 60, HTTP_FLOOD 39 | HTTP_FLOOD 72, SSH_BRUTEFORCE 60 |

## T4 — Episodes, after the filter

`ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an attack within 60 s after `t_end`.

| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first | tail FP |
|---|---|---|---|---|---|---|---|---|
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | rules | 18 | 9 | 0.500 (9/18) [0.290, 0.710] | 35.0 | 9 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | rules-low (H8) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemma3:4b H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemini-3.8-flash H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | rules-low (H8) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | gemma3:4b | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 1.0 | 0 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | gemini-3.8-flash | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemma3:4b | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemma3:4b H1 (ablation) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemini-3.8-flash | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemini-3.8-flash H1 (ablation) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | rules | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | rules-low (H8) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | gemma3:4b | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | gemini-3.8-flash | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemma3:4b | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemma3:4b H1 (ablation) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemini-3.8-flash | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemini-3.8-flash H1 (ablation) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | gemma3:4b | 11 | 9 | 0.818 (9/11) [0.523, 0.949] | 3.0 | 1 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | gemma3:4b | 11 | 8 | 0.727 (8/11) [0.434, 0.903] | 3.0 | 1 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | rules | 18 | 10 | 0.556 (10/18) [0.337, 0.754] | 34.0 | 8 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | rules-low (H8) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemma3:4b H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemini-3.8-flash H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | rules-low (H8) | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | gemma3:4b | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | gemini-3.8-flash | 16 | 12 | 0.750 (12/16) [0.505, 0.898] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemma3:4b | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemma3:4b H1 (ablation) | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemini-3.8-flash | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemini-3.8-flash H1 (ablation) | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | gemma3:4b | 11 | 8 | 0.727 (8/11) [0.434, 0.903] | 4.0 | 1 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | rules-low (H8) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | gemma3:4b | 11 | 7 | 0.636 (7/11) [0.354, 0.848] | 8.0 | 3 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemma3:4b H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | rules | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | rules-low (H8) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | gemma3:4b | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | gemini-3.8-flash | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemma3:4b | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemma3:4b H1 (ablation) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemini-3.8-flash | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemini-3.8-flash H1 (ablation) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |

Per attack type (pooled = the episodes of both captures):

| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |
|---|---|---|---|---|---|---|
| SSH_BRUTEFORCE | eval-01 | rules | 1 | 35.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | rules-low (H8) | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | gemma3:4b | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | gemini-3.8-flash | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemma3:4b | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemini-3.8-flash | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-02 | rules | 1 | 34.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | rules-low (H8) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | gemma3:4b | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | gemini-3.8-flash | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemma3:4b | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemini-3.8-flash | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | pooled | rules | 2 | 34.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | rules-low (H8) | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | gemma3:4b | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | gemini-3.8-flash | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemma3:4b | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemini-3.8-flash | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 13.5 | 0 | 3 |
| HTTP_FLOOD | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | rules-low (H8) | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | gemma3:4b | 1 | 1.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | rules | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemini-3.8-flash | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | pooled | rules | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | rules-low (H8) | 2 | 2.5 | 0 | 0 |
| HTTP_FLOOD | pooled | gemma3:4b | 2 | 1.5 | 0 | 0 |
| HTTP_FLOOD | pooled | gemini-3.8-flash | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemma3:4b | 2 | 2.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 2.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemini-3.8-flash | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 2.5 | 0 | 0 |
| HTTP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | rules-low (H8) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | pooled | rules | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | rules-low (H8) | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | gemma3:4b | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | gemini-3.8-flash | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemma3:4b | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemini-3.8-flash | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 2.5 | 0 | 0 |
| SYN_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | rules-low (H8) | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemma3:4b | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | gemma3:4b | 1 | 8.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | rules-low (H8) | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | gemma3:4b | 2 | 5.5 | 0 | 0 |
| SYN_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemma3:4b | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | rules-low (H8) | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemma3:4b | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | gemma3:4b | 1 | 4.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | rules-low (H8) | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | gemma3:4b | 2 | 3.5 | 0 | 0 |
| UDP_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemma3:4b | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | rules-low (H8) | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | gemma3:4b | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemma3:4b | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemma3:4b H1 (ablation) | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | rules-low (H8) | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | gemma3:4b | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemma3:4b | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemma3:4b H1 (ablation) | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemini-3.8-flash H1 (ablation) | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 2 | 1.5 | 0 | 0 |

## T5 — Latency and cost

Hybrid rows: only the calls the router sends (CONFIRM + ESCALATE), with the latency and tokens those calls had in the 3B LLM-only run; cost at the price on that run's date. Parse failures of a hybrid row = sent calls that failed to parse (fail-open BENIGN).

| detector | capture | calls | parse failures (% of decided; cause) | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | total latency (s) | wall-clock (h:mm:ss) | runs | cost USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 1021 | – | 0.049 | 0.071 | – | – | – | 0.1 | – | – | – |
| rules | eval-02 | 1015 | – | 0.049 | 0.071 | – | – | – | 0.1 | – | – | – |
| rules | pooled | 2036 | – | 0.049 | 0.071 | – | – | – | 0.1 | – | – | – |
| rules-low (H8) | eval-01 | 1021 | – | 0.055 | 0.090 | – | – | – | 0.1 | – | – | – |
| rules-low (H8) | eval-02 | 1015 | – | 0.054 | 0.083 | – | – | – | 0.1 | – | – | – |
| rules-low (H8) | pooled | 2036 | – | 0.054 | 0.087 | – | – | – | 0.1 | – | – | – |
| gemma3:4b | eval-01 | 976 | 0 (0.0% of 976 decided) | 4228 | 4739 | 2697.3 | 46.3 | – | 4130.4 | n/a | 1 | – |
| gemma3:4b | eval-02 | 973 | 0 (0.0% of 973 decided) | 4193 | 4736 | 2697.0 | 45.3 | – | 4059.2 | n/a | 1 | – |
| gemma3:4b | pooled | 1949 | 0 (0.0% of 1949 decided) | 4216 | 4736 | 2697.2 | 45.8 | – | 8189.5 | n/a | 2 | – |
| gemini-3.8-flash | eval-01 | 976 | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) | 3495 | 5020 | 2682.3 | 41.0 | 94.5 | 3556.9 | n/a | 2 | 2.42 |
| gemini-3.8-flash | eval-02 | 973 | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) | 3485 | 5273 | 2682.0 | 40.7 | 98.3 | 3674.2 | n/a | 2 | 2.42 |
| gemini-3.8-flash | pooled | 1949 | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) | 3491 | 5219 | 2682.2 | 40.9 | 96.4 | 7231.1 | n/a | 4 | 4.84 |
| hybrid gemma3:4b | eval-01 | 242 | 0 (0.0% of 242 sent) | 4173 | 4878 | 2711.5 | 44.2 | – | 1020.2 | – | – | – |
| hybrid gemma3:4b | eval-02 | 192 | 0 (0.0% of 192 sent) | 3995 | 4881 | 2711.4 | 43.1 | – | 803.3 | – | – | – |
| hybrid gemma3:4b | pooled | 434 | 0 (0.0% of 434 sent) | 4111 | 4881 | 2711.5 | 43.8 | – | 1823.5 | – | – | – |
| hybrid gemma3:4b H1 (ablation) | eval-01 | 242 | 0 (0.0% of 242 sent) | 4173 | 4878 | 2711.5 | 44.2 | – | 1020.2 | – | – | – |
| hybrid gemma3:4b H1 (ablation) | eval-02 | 192 | 0 (0.0% of 192 sent) | 3995 | 4881 | 2711.4 | 43.1 | – | 803.3 | – | – | – |
| hybrid gemma3:4b H1 (ablation) | pooled | 434 | 0 (0.0% of 434 sent) | 4111 | 4881 | 2711.5 | 43.8 | – | 1823.5 | – | – | – |
| hybrid gemini-3.8-flash | eval-01 | 242 | 25 (10.3% of 242 sent) | 3453 | 5106 | 2696.5 | 40.1 | 50.8 | 869.4 | – | – | 0.56 |
| hybrid gemini-3.8-flash | eval-02 | 192 | 18 (9.4% of 192 sent) | 3324 | 5474 | 2696.4 | 40.6 | 47.4 | 727.8 | – | – | 0.44 |
| hybrid gemini-3.8-flash | pooled | 434 | 43 (9.9% of 434 sent) | 3391 | 5283 | 2696.5 | 40.3 | 49.3 | 1597.1 | – | – | 1.00 |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | 242 | 25 (10.3% of 242 sent) | 3453 | 5106 | 2696.5 | 40.1 | 50.8 | 869.4 | – | – | 0.56 |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | 192 | 18 (9.4% of 192 sent) | 3324 | 5474 | 2696.4 | 40.6 | 47.4 | 727.8 | – | – | 0.44 |
| hybrid gemini-3.8-flash H1 (ablation) | pooled | 434 | 43 (9.9% of 434 sent) | 3391 | 5283 | 2696.5 | 40.3 | 49.3 | 1597.1 | – | – | 1.00 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 242 | 0 (0.0% of 242 sent) | 3452 | 8494 | 2696.5 | 43.4 | 96.8 | 982.9 | – | – | 0.61 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 192 | 0 (0.0% of 192 sent) | 3324 | 10752 | 2696.4 | 43.7 | 102.5 | 821.8 | – | – | 0.48 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 434 | 0 (0.0% of 434 sent) | 3389 | 10040 | 2696.5 | 43.6 | 99.3 | 1804.7 | – | – | 1.09 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | 242 | 0 (0.0% of 242 sent) | 3452 | 8494 | 2696.5 | 43.4 | 96.8 | 982.9 | – | – | 0.61 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | 192 | 0 (0.0% of 192 sent) | 3324 | 10752 | 2696.4 | 43.7 | 102.5 | 821.8 | – | – | 0.48 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | pooled | 434 | 0 (0.0% of 434 sent) | 3389 | 10040 | 2696.5 | 43.6 | 99.3 | 1804.7 | – | – | 1.09 |

## T6 — Routing and LLM load

The router does not depend on the model, so the routes are the same for every hybrid row (checked). Windows per route and source; true BENIGN / attack in brackets.

| capture | route | attacker 192.168.56.10 | client 192.168.56.40 | Victim 192.168.56.20 | other (whitelisted) | total | % of windows |
|---|---|---|---|---|---|---|---|
| eval-01 | CLEAR_BENIGN | 4 (0 / 4) | 225 (225 / 0) | 1 (1 / 0) | 45 (45 / 0) | 275 | 26.9% |
| eval-01 | ESCALATE | 7 (0 / 7) | 228 (228 / 0) | 0 (0 / 0) | 0 (0 / 0) | 235 | 23.0% |
| eval-01 | CONFIRM | 7 (0 / 7) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 7 | 0.7% |
| eval-01 | CLEAR_ATTACK | 54 (2 / 52) | 0 (0 / 0) | 450 (450 / 0) | 0 (0 / 0) | 504 | 49.4% |
| eval-02 | CLEAR_BENIGN | 2 (0 / 2) | 274 (274 / 0) | 1 (1 / 0) | 42 (42 / 0) | 319 | 31.4% |
| eval-02 | ESCALATE | 7 (0 / 7) | 178 (178 / 0) | 0 (0 / 0) | 0 (0 / 0) | 185 | 18.2% |
| eval-02 | CONFIRM | 7 (0 / 7) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 7 | 0.7% |
| eval-02 | CLEAR_ATTACK | 54 (1 / 53) | 0 (0 / 0) | 450 (450 / 0) | 0 (0 / 0) | 504 | 49.7% |
| pooled | CLEAR_BENIGN | 6 (0 / 6) | 499 (499 / 0) | 2 (2 / 0) | 87 (87 / 0) | 594 | 29.2% |
| pooled | ESCALATE | 14 (0 / 14) | 406 (406 / 0) | 0 (0 / 0) | 0 (0 / 0) | 420 | 20.6% |
| pooled | CONFIRM | 14 (0 / 14) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 14 | 0.7% |
| pooled | CLEAR_ATTACK | 108 (3 / 105) | 0 (0 / 0) | 900 (900 / 0) | 0 (0 / 0) | 1008 | 49.5% |

LLM load and decisions inside the zones (the LLM's answer as each hybrid takes it, before the filter: for H1b an answer outside the window's zones counts as BENIGN):

| detector | capture | sent to the LLM (% of windows) | traffic minutes | LLM calls per minute | cost USD | CONFIRM: confirmed / rejected (rejected right / wrong) | ESCALATE: called attack (right / wrong) / BENIGN (right / missed) |
|---|---|---|---|---|---|---|---|
| hybrid gemma3:4b | eval-01 | 242 (23.7%) | 15.2 | 15.9 | – | 7 / 0 (0 / 0) | 92 (7 / 85) / 143 (143 / 0) |
| hybrid gemma3:4b | eval-02 | 192 (18.9%) | 15.1 | 12.7 | – | 7 / 0 (0 / 0) | 57 (7 / 50) / 128 (128 / 0) |
| hybrid gemma3:4b | pooled | 434 (21.3%) | 30.3 | 14.3 | – | 14 / 0 (0 / 0) | 149 (14 / 135) / 271 (271 / 0) |
| hybrid gemma3:4b H1 (ablation) | eval-01 | 242 (23.7%) | 15.2 | 15.9 | – | 7 / 0 (0 / 0) | 199 (7 / 192) / 36 (36 / 0) |
| hybrid gemma3:4b H1 (ablation) | eval-02 | 192 (18.9%) | 15.1 | 12.7 | – | 7 / 0 (0 / 0) | 164 (7 / 157) / 21 (21 / 0) |
| hybrid gemma3:4b H1 (ablation) | pooled | 434 (21.3%) | 30.3 | 14.3 | – | 14 / 0 (0 / 0) | 363 (14 / 349) / 57 (57 / 0) |
| hybrid gemini-3.8-flash | eval-01 | 242 (23.7%) | 15.2 | 15.9 | 0.56 | 7 / 0 (0 / 0) | 48 (7 / 41) / 187 (187 / 0) |
| hybrid gemini-3.8-flash | eval-02 | 192 (18.9%) | 15.1 | 12.7 | 0.44 | 7 / 0 (0 / 0) | 50 (6 / 44) / 135 (134 / 1) |
| hybrid gemini-3.8-flash | pooled | 434 (21.3%) | 30.3 | 14.3 | 1.00 | 14 / 0 (0 / 0) | 98 (13 / 85) / 322 (321 / 1) |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | 242 (23.7%) | 15.2 | 15.9 | 0.56 | 7 / 0 (0 / 0) | 71 (7 / 64) / 164 (164 / 0) |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | 192 (18.9%) | 15.1 | 12.7 | 0.44 | 7 / 0 (0 / 0) | 58 (6 / 52) / 127 (126 / 1) |
| hybrid gemini-3.8-flash H1 (ablation) | pooled | 434 (21.3%) | 30.3 | 14.3 | 1.00 | 14 / 0 (0 / 0) | 129 (13 / 116) / 291 (290 / 1) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 242 (23.7%) | 15.2 | 15.9 | 0.61 | 7 / 0 (0 / 0) | 57 (7 / 50) / 178 (178 / 0) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 192 (18.9%) | 15.1 | 12.7 | 0.48 | 7 / 0 (0 / 0) | 53 (7 / 46) / 132 (132 / 0) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 434 (21.3%) | 30.3 | 14.3 | 1.09 | 14 / 0 (0 / 0) | 110 (14 / 96) / 310 (310 / 0) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | 242 (23.7%) | 15.2 | 15.9 | 0.61 | 7 / 0 (0 / 0) | 81 (7 / 74) / 154 (154 / 0) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | 192 (18.9%) | 15.1 | 12.7 | 0.48 | 7 / 0 (0 / 0) | 62 (7 / 55) / 123 (123 / 0) |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | pooled | 434 (21.3%) | 30.3 | 14.3 | 1.09 | 14 / 0 (0 / 0) | 143 (14 / 129) / 277 (277 / 0) |

### T6b — Hybrid FPR per source, and the client's ESCALATE windows by zone

FPR per source of the hybrid rows (the same numbers as in T3, side by side):

| detector | capture | client 192.168.56.40 | attacker 192.168.56.10 outside episodes | all BENIGN windows |
|---|---|---|---|---|
| hybrid gemma3:4b | eval-01 | 0.188 (85/453) [0.154, 0.226] | 1.000 (2/2) [0.342, 1.000] | 0.091 (87/951) [0.075, 0.111] |
| hybrid gemma3:4b | eval-02 | 0.111 (50/452) [0.085, 0.143] | 1.000 (1/1) [0.207, 1.000] | 0.054 (51/946) [0.041, 0.070] |
| hybrid gemma3:4b | pooled | 0.149 (135/905) [0.127, 0.174] | 1.000 (3/3) [0.439, 1.000] | 0.073 (138/1897) [0.062, 0.085] |
| hybrid gemma3:4b H1 (ablation) | eval-01 | 0.424 (192/453) [0.379, 0.470] | 1.000 (2/2) [0.342, 1.000] | 0.204 (194/951) [0.180, 0.231] |
| hybrid gemma3:4b H1 (ablation) | eval-02 | 0.347 (157/452) [0.305, 0.392] | 1.000 (1/1) [0.207, 1.000] | 0.167 (158/946) [0.145, 0.192] |
| hybrid gemma3:4b H1 (ablation) | pooled | 0.386 (349/905) [0.354, 0.418] | 1.000 (3/3) [0.439, 1.000] | 0.186 (352/1897) [0.169, 0.204] |
| hybrid gemini-3.8-flash | eval-01 | 0.091 (41/453) [0.067, 0.120] | 1.000 (2/2) [0.342, 1.000] | 0.045 (43/951) [0.034, 0.060] |
| hybrid gemini-3.8-flash | eval-02 | 0.097 (44/452) [0.073, 0.128] | 1.000 (1/1) [0.207, 1.000] | 0.048 (45/946) [0.036, 0.063] |
| hybrid gemini-3.8-flash | pooled | 0.094 (85/905) [0.077, 0.115] | 1.000 (3/3) [0.439, 1.000] | 0.046 (88/1897) [0.038, 0.057] |
| hybrid gemini-3.8-flash H1 (ablation) | eval-01 | 0.141 (64/453) [0.112, 0.176] | 1.000 (2/2) [0.342, 1.000] | 0.069 (66/951) [0.055, 0.087] |
| hybrid gemini-3.8-flash H1 (ablation) | eval-02 | 0.115 (52/452) [0.089, 0.148] | 1.000 (1/1) [0.207, 1.000] | 0.056 (53/946) [0.043, 0.073] |
| hybrid gemini-3.8-flash H1 (ablation) | pooled | 0.128 (116/905) [0.108, 0.152] | 1.000 (3/3) [0.439, 1.000] | 0.063 (119/1897) [0.053, 0.075] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 0.110 (50/453) [0.085, 0.143] | 1.000 (2/2) [0.342, 1.000] | 0.055 (52/951) [0.042, 0.071] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 0.102 (46/452) [0.077, 0.133] | 1.000 (1/1) [0.207, 1.000] | 0.050 (47/946) [0.038, 0.065] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 0.106 (96/905) [0.088, 0.128] | 1.000 (3/3) [0.439, 1.000] | 0.052 (99/1897) [0.043, 0.063] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-01 | 0.163 (74/453) [0.132, 0.200] | 1.000 (2/2) [0.342, 1.000] | 0.080 (76/951) [0.064, 0.099] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | eval-02 | 0.122 (55/452) [0.095, 0.155] | 1.000 (1/1) [0.207, 1.000] | 0.059 (56/946) [0.046, 0.076] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | pooled | 0.143 (129/905) [0.121, 0.167] | 1.000 (3/3) [0.439, 1.000] | 0.070 (132/1897) [0.059, 0.082] |

The client's (192.168.56.40) ESCALATE windows by the zone whose ESCALATE band holds them (SSH: `ssh_bruteforce` [3, 9), web: `http_flood` [45, 78)), and how many each hybrid turned into a false positive (after the filter). All of them are true BENIGN (T6).

| capture | band | ESCALATE windows | FP hybrid gemma3:4b | FP hybrid gemma3:4b H1 (ablation) | FP hybrid gemini-3.8-flash | FP hybrid gemini-3.8-flash H1 (ablation) | FP hybrid gemini-3.8-flash maxtok2048 (sensitivity) | FP hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) |
|---|---|---|---|---|---|---|---|---|
| eval-01 | SSH only | 142 (62.3%) | 17 | 124 | 16 | 39 | 23 | 47 |
| eval-01 | web only | 48 (21.1%) | 40 | 40 | 3 | 3 | 5 | 5 |
| eval-01 | both | 38 (16.7%) | 28 | 28 | 22 | 22 | 22 | 22 |
| eval-02 | SSH only | 136 (76.4%) | 14 | 121 | 27 | 35 | 29 | 38 |
| eval-02 | web only | 28 (15.7%) | 23 | 23 | 7 | 7 | 7 | 7 |
| eval-02 | both | 14 (7.9%) | 13 | 13 | 10 | 10 | 10 | 10 |
| pooled | SSH only | 278 (68.5%) | 31 | 245 | 43 | 74 | 52 | 85 |
| pooled | web only | 76 (18.7%) | 63 | 63 | 10 | 10 | 12 | 12 |
| pooled | both | 52 (12.8%) | 41 | 41 | 32 | 32 | 32 | 32 |

## T7 — Per part of eval-03

Not applicable: eval-01/02 have no parts Σ/Μ/Κ. T7 is computed on eval-03 (A6).

## H8 — Hybrid against the rules with the lower threshold (pre-registered), pooled, after the filter

Spec H8: if the hybrid has a lower FPR at a similar recall than `rules-low (H8)`, the LLM adds discrimination; if not, the hybrid's value is only the early warning. Both outcomes are reported.

| detector | recall [95% CI] | FPR [95% CI] | FP | SSH_BRUTEFORCE recall | HTTP_FLOOD recall | SSH median ttd_s |
|---|---|---|---|---|---|---|
| rules | 0.856 (119/139) [0.788, 0.905] | 0.002 (3/1897) [0.001, 0.005] | 3 | 0.528 (19/36) [0.370, 0.680] | 0.938 (30/32) [0.799, 0.983] | 34.5 |
| rules-low (H8) | 0.957 (133/139) [0.909, 0.980] | 0.216 (409/1897) [0.198, 0.235] | 409 | 0.889 (32/36) [0.747, 0.956] | 0.969 (31/32) [0.843, 0.994] | 13.5 |
| hybrid gemma3:4b | 0.957 (133/139) [0.909, 0.980] | 0.073 (138/1897) [0.062, 0.085] | 138 | 0.889 (32/36) [0.747, 0.956] | 0.969 (31/32) [0.843, 0.994] | 13.5 |
| hybrid gemma3:4b H1 (ablation) | 0.957 (133/139) [0.909, 0.980] | 0.186 (352/1897) [0.169, 0.204] | 352 | 0.889 (32/36) [0.747, 0.956] | 0.969 (31/32) [0.843, 0.994] | 13.5 |
| hybrid gemini-3.8-flash | 0.950 (132/139) [0.900, 0.975] | 0.046 (88/1897) [0.038, 0.057] | 88 | 0.889 (32/36) [0.747, 0.956] | 0.938 (30/32) [0.799, 0.983] | 13.5 |
| hybrid gemini-3.8-flash H1 (ablation) | 0.950 (132/139) [0.900, 0.975] | 0.063 (119/1897) [0.053, 0.075] | 119 | 0.889 (32/36) [0.747, 0.956] | 0.938 (30/32) [0.799, 0.983] | 13.5 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 0.957 (133/139) [0.909, 0.980] | 0.052 (99/1897) [0.043, 0.063] | 99 | 0.889 (32/36) [0.747, 0.956] | 0.969 (31/32) [0.843, 0.994] | 13.5 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation) | 0.957 (133/139) [0.909, 0.980] | 0.070 (132/1897) [0.059, 0.082] | 132 | 0.889 (32/36) [0.747, 0.956] | 0.969 (31/32) [0.843, 0.994] | 13.5 |

## Detail per detector (after the filter)

### rules, eval-01

Windows: 1021 | accuracy (secondary): 0.987 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.989 | 0.998 | 0.993 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 1.000 | 0.938 | 0.968 |
| SSH_BRUTEFORCE | 18 | 0.818 | 0.500 | 0.621 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 949 | 0 | 0 | 0 | 0 | 0 | 2 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 9 | 0 | 0 | 0 | 0 | 0 | 9 |

### rules, eval-02

Windows: 1015 | accuracy (secondary): 0.990 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.991 | 0.999 | 0.995 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 1.000 | 0.938 | 0.968 |
| SSH_BRUTEFORCE | 18 | 0.909 | 0.556 | 0.690 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 945 | 0 | 0 | 0 | 0 | 0 | 1 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 10 |

### rules, pooled

Windows: 2036 | accuracy (secondary): 0.989 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.990 | 0.998 | 0.994 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 1.000 | 0.938 | 0.968 |
| SSH_BRUTEFORCE | 36 | 0.864 | 0.528 | 0.655 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1894 | 0 | 0 | 0 | 0 | 0 | 3 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 2 | 0 | 0 | 0 | 0 | 30 | 0 |
| SSH_BRUTEFORCE | 17 | 0 | 0 | 0 | 0 | 0 | 19 |

### rules-low (H8), eval-01

Windows: 1021 | accuracy (secondary): 0.771 | windows with >1 alert: 38

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.994 | 0.758 | 0.860 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.217 | 0.938 | 0.353 |
| SSH_BRUTEFORCE | 18 | 0.083 | 0.889 | 0.152 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 721 | 0 | 0 | 0 | 0 | 54 | 176 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### rules-low (H8), eval-02

Windows: 1015 | accuracy (secondary): 0.822 | windows with >1 alert: 14

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.997 | 0.811 | 0.894 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.320 | 1.000 | 0.485 |
| SSH_BRUTEFORCE | 18 | 0.099 | 0.889 | 0.179 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 767 | 0 | 0 | 0 | 0 | 34 | 145 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### rules-low (H8), pooled

Windows: 2036 | accuracy (secondary): 0.796 | windows with >1 alert: 52

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.996 | 0.784 | 0.878 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.261 | 0.969 | 0.411 |
| SSH_BRUTEFORCE | 36 | 0.091 | 0.889 | 0.165 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1488 | 0 | 0 | 0 | 0 | 88 | 321 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 31 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### gemma3:4b, eval-01

Windows: 1021 | accuracy (secondary): 0.229 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.966 | 0.181 | 0.305 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 0.024 | 0.818 | 0.046 |
| UDP_FLOOD | 11 | 1.000 | 0.727 | 0.842 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.041 | 1.000 | 0.078 |
| SSH_BRUTEFORCE | 18 | 0.333 | 0.889 | 0.485 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 172 | 0 | 372 | 0 | 0 | 375 | 32 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 9 | 0 | 0 | 2 | 0 |
| UDP_FLOOD | 3 | 0 | 0 | 8 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### gemma3:4b, eval-02

Windows: 1015 | accuracy (secondary): 0.245 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.974 | 0.200 | 0.332 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 0.020 | 0.636 | 0.039 |
| UDP_FLOOD | 11 | 1.000 | 0.727 | 0.842 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.039 | 1.000 | 0.075 |
| SSH_BRUTEFORCE | 18 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 189 | 0 | 339 | 0 | 0 | 392 | 26 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 7 | 0 | 0 | 0 | 4 |
| UDP_FLOOD | 3 | 0 | 0 | 8 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### gemma3:4b, pooled

Windows: 2036 | accuracy (secondary): 0.237 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.970 | 0.190 | 0.318 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 0.022 | 0.727 | 0.043 |
| UDP_FLOOD | 22 | 1.000 | 0.727 | 0.842 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.040 | 1.000 | 0.077 |
| SSH_BRUTEFORCE | 36 | 0.340 | 0.889 | 0.492 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 361 | 0 | 711 | 0 | 0 | 767 | 58 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 16 | 0 | 0 | 2 | 4 |
| UDP_FLOOD | 6 | 0 | 0 | 16 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 32 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### gemini-3.8-flash, eval-01

Windows: 1021 | accuracy (secondary): 0.922 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.995 | 0.920 | 0.956 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.221 | 0.938 | 0.357 |
| SSH_BRUTEFORCE | 18 | 0.410 | 0.889 | 0.561 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 875 | 0 | 0 | 0 | 0 | 53 | 23 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### gemini-3.8-flash, eval-02

Windows: 1015 | accuracy (secondary): 0.937 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.993 | 0.939 | 0.965 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.286 | 0.750 | 0.414 |
| SSH_BRUTEFORCE | 18 | 0.364 | 0.889 | 0.516 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 888 | 0 | 0 | 0 | 0 | 30 | 28 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 4 | 0 | 0 | 0 | 0 | 12 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### gemini-3.8-flash, pooled

Windows: 2036 | accuracy (secondary): 0.929 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.994 | 0.929 | 0.961 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.245 | 0.844 | 0.380 |
| SSH_BRUTEFORCE | 36 | 0.386 | 0.889 | 0.538 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1763 | 0 | 0 | 0 | 0 | 83 | 51 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 5 | 0 | 0 | 0 | 0 | 27 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemma3:4b, eval-01

Windows: 1021 | accuracy (secondary): 0.911 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.995 | 0.909 | 0.950 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.183 | 0.938 | 0.306 |
| SSH_BRUTEFORCE | 18 | 0.444 | 0.889 | 0.593 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 864 | 0 | 0 | 0 | 0 | 67 | 20 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemma3:4b, eval-02

Windows: 1015 | accuracy (secondary): 0.948 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.998 | 0.946 | 0.971 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.314 | 1.000 | 0.478 |
| SSH_BRUTEFORCE | 18 | 0.500 | 0.889 | 0.640 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 895 | 0 | 0 | 0 | 0 | 35 | 16 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemma3:4b, pooled

Windows: 2036 | accuracy (secondary): 0.929 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.997 | 0.927 | 0.961 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.233 | 0.969 | 0.376 |
| SSH_BRUTEFORCE | 36 | 0.471 | 0.889 | 0.615 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1759 | 0 | 0 | 0 | 0 | 102 | 36 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 31 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemma3:4b H1 (ablation), eval-01

Windows: 1021 | accuracy (secondary): 0.806 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.995 | 0.796 | 0.884 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.079 | 0.938 | 0.146 |
| SSH_BRUTEFORCE | 18 | 0.444 | 0.889 | 0.593 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 757 | 0 | 0 | 0 | 0 | 174 | 20 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemma3:4b H1 (ablation), eval-02

Windows: 1015 | accuracy (secondary): 0.842 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.997 | 0.833 | 0.908 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.101 | 1.000 | 0.184 |
| SSH_BRUTEFORCE | 18 | 0.500 | 0.889 | 0.640 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 788 | 0 | 0 | 0 | 0 | 142 | 16 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemma3:4b H1 (ablation), pooled

Windows: 2036 | accuracy (secondary): 0.824 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.996 | 0.814 | 0.896 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.089 | 0.969 | 0.164 |
| SSH_BRUTEFORCE | 36 | 0.471 | 0.889 | 0.615 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1545 | 0 | 0 | 0 | 0 | 316 | 36 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 31 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemini-3.8-flash, eval-01

Windows: 1021 | accuracy (secondary): 0.954 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.996 | 0.955 | 0.975 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.429 | 0.938 | 0.588 |
| SSH_BRUTEFORCE | 18 | 0.410 | 0.889 | 0.561 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 908 | 0 | 0 | 0 | 0 | 20 | 23 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash, eval-02

Windows: 1015 | accuracy (secondary): 0.953 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.997 | 0.952 | 0.974 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.469 | 0.938 | 0.625 |
| SSH_BRUTEFORCE | 18 | 0.364 | 0.889 | 0.516 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 901 | 0 | 0 | 0 | 0 | 17 | 28 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash, pooled

Windows: 2036 | accuracy (secondary): 0.953 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.996 | 0.954 | 0.974 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.448 | 0.938 | 0.606 |
| SSH_BRUTEFORCE | 36 | 0.386 | 0.889 | 0.538 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1809 | 0 | 0 | 0 | 0 | 37 | 51 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 2 | 0 | 0 | 0 | 0 | 30 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemini-3.8-flash H1 (ablation), eval-01

Windows: 1021 | accuracy (secondary): 0.931 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.996 | 0.931 | 0.962 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.259 | 0.938 | 0.405 |
| SSH_BRUTEFORCE | 18 | 0.410 | 0.889 | 0.561 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 885 | 0 | 0 | 0 | 0 | 43 | 23 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash H1 (ablation), eval-02

Windows: 1015 | accuracy (secondary): 0.945 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.997 | 0.944 | 0.970 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.375 | 0.938 | 0.536 |
| SSH_BRUTEFORCE | 18 | 0.364 | 0.889 | 0.516 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 893 | 0 | 0 | 0 | 0 | 25 | 28 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash H1 (ablation), pooled

Windows: 2036 | accuracy (secondary): 0.938 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.996 | 0.937 | 0.966 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.306 | 0.938 | 0.462 |
| SSH_BRUTEFORCE | 36 | 0.386 | 0.889 | 0.538 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1778 | 0 | 0 | 0 | 0 | 68 | 51 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 2 | 0 | 0 | 0 | 0 | 30 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity), eval-01

Windows: 1021 | accuracy (secondary): 0.945 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.996 | 0.945 | 0.970 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.405 | 0.938 | 0.566 |
| SSH_BRUTEFORCE | 18 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 899 | 0 | 0 | 0 | 0 | 22 | 30 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity), eval-02

Windows: 1015 | accuracy (secondary): 0.952 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.998 | 0.950 | 0.973 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.485 | 1.000 | 0.653 |
| SSH_BRUTEFORCE | 18 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 899 | 0 | 0 | 0 | 0 | 17 | 30 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity), pooled

Windows: 2036 | accuracy (secondary): 0.948 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.997 | 0.948 | 0.972 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.443 | 0.969 | 0.608 |
| SSH_BRUTEFORCE | 36 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1798 | 0 | 0 | 0 | 0 | 39 | 60 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 31 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation), eval-01

Windows: 1021 | accuracy (secondary): 0.922 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.995 | 0.920 | 0.956 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.246 | 0.938 | 0.390 |
| SSH_BRUTEFORCE | 18 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 875 | 0 | 0 | 0 | 0 | 46 | 30 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation), eval-02

Windows: 1015 | accuracy (secondary): 0.943 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.998 | 0.941 | 0.968 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 0.381 | 1.000 | 0.552 |
| SSH_BRUTEFORCE | 18 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 890 | 0 | 0 | 0 | 0 | 26 | 30 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| SSH_BRUTEFORCE | 2 | 0 | 0 | 0 | 0 | 0 | 16 |

### hybrid gemini-3.8-flash maxtok2048 (sensitivity) H1 (ablation), pooled

Windows: 2036 | accuracy (secondary): 0.932 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.997 | 0.930 | 0.962 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 0.301 | 0.969 | 0.459 |
| SSH_BRUTEFORCE | 36 | 0.348 | 0.889 | 0.500 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 1765 | 0 | 0 | 0 | 0 | 72 | 60 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 31 | 0 |
| SSH_BRUTEFORCE | 4 | 0 | 0 | 0 | 0 | 0 | 32 |
