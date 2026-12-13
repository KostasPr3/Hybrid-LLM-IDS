# Phase 3B evaluation summary (spec E4)

Generated 2026-10-21T22:25:54Z by `python -m ptyxiaki.eval compare`, code `dac33569bd24fd9c5cdfaaf24e00d31e154dd003`. Every number in the thesis comes from this file.

Conventions (fixed before any result was seen; module docstring of `ptyxiaki.eval.compare`):

- Headline = after the shared evaluation filter (3A D10: cooldown 0, min_conf 0.5, whitelist {.1, .30}, protected {.20} drops only port_scan/icmp_flood). Unfiltered tables T1u-T3u follow.
- Rates print as `rate (hits/total) [95% Wilson interval]`. `pooled` = the sum of both captures' counts, not an average of rates.
- Binary: attack = any of the six classes (Suricata: also ATTACK_OTHER). A TP may have the wrong class.
- Suricata rows (spec E5 amendments of 2026-10-21): `suricata` = HOME_NET [192.168.56.20] with engine/decoder events ("SURICATA ...") excluded, the main row; `suricata-all-alerts` = the same run, every alert; `suricata-home24` = HOME_NET [192.168.56.0/24] as E5 was first written, every alert (for transparency); `suricata-tuned` = E5b, ET Open + local.rules, HOME_NET [192.168.56.20], engine events excluded, the local port scan (sid 1000001) counted for its dest_ip. Same windows, filter and metrics as every detector; in T2 and T4 only a mapped class counts.
- Macro-F1 = scikit-learn macro F1 over the attack classes present (true or predicted) in that scope; the number of classes averaged is in brackets.

## Inputs

| detector | capture | input | SHA-256 | model / options | E2 |
|---|---|---|---|---|---|
| labels | eval-01 | `data/evaluation/eval-01.labelled.jsonl` | `25aa8bda6c95` | 1021 records, 6 episodes | – |
| labels | eval-02 | `data/evaluation/eval-02.labelled.jsonl` | `54d23cbe805b` | 1015 records, 6 episodes | – |
| rules | eval-01 | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| rules | eval-02 | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| gemma3:4b | eval-01 | `experiments/llm/eval/eval-01.ollama.gemma3-4b.predictions.jsonl` | `7105a80df41e` | gemma3:4b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1021/1021 rows, decided 976, skipped 45, parse failures 0, transient 0, http_400 0, runs 1 |
| gemma3:4b | eval-02 | `experiments/llm/eval/eval-02.ollama.gemma3-4b.predictions.jsonl` | `8dede9ca6ea9` | gemma3:4b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1015/1015 rows, decided 973, skipped 42, parse failures 0, transient 0, http_400 0, runs 1 |
| gemma3:1b | eval-01 | `experiments/llm/eval/eval-01.ollama.gemma3-1b.predictions.jsonl` | `4429aac02f4d` | gemma3:1b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1021/1021 rows, decided 976, skipped 45, parse failures 0, transient 0, http_400 0, runs 3 |
| gemma3:1b | eval-02 | `experiments/llm/eval/eval-02.ollama.gemma3-1b.predictions.jsonl` | `caf5c180197c` | gemma3:1b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1015/1015 rows, decided 973, skipped 42, parse failures 0, transient 0, http_400 0, runs 4 |
| gemini-3.8-flash | eval-01 | `experiments/llm/eval/eval-01.gemini.gemini-3.8-flash.predictions.jsonl` | `cebbb19dc110` | gemini-3.8-flash, prompt `ecb3d765b246`, temperature 0, seed 42, max_output_tokens 512, thinking_config {'thinkingLevel': 'low'} | pass: 1021/1021 rows, decided 976, skipped 45, parse failures 76, transient 0, http_400 0, runs 2 |
| gemini-3.8-flash | eval-02 | `experiments/llm/eval/eval-02.gemini.gemini-3.8-flash.predictions.jsonl` | `42adc53e1d8a` | gemini-3.8-flash, prompt `ecb3d765b246`, temperature 0, seed 42, max_output_tokens 512, thinking_config {'thinkingLevel': 'low'} | pass: 1015/1015 rows, decided 973, skipped 42, parse failures 85, transient 0, http_400 0, runs 2 |
| suricata | eval-01 | `experiments/suricata/eval-01/home20/eve-alerts.json.gz` | `c47a4c117a77` | engine events excluded | |
| suricata | eval-02 | `experiments/suricata/eval-02/home20/eve-alerts.json.gz` | `a313f35b9130` | engine events excluded | |
| suricata-all-alerts | eval-01 | `experiments/suricata/eval-01/home20/eve-alerts.json.gz` | `c47a4c117a77` | all alerts | |
| suricata-all-alerts | eval-02 | `experiments/suricata/eval-02/home20/eve-alerts.json.gz` | `a313f35b9130` | all alerts | |
| suricata-home24 | eval-01 | `experiments/suricata/eval-01/home24/eve-alerts.json.gz` | `bfb69a624f30` | all alerts | |
| suricata-home24 | eval-02 | `experiments/suricata/eval-02/home24/eve-alerts.json.gz` | `92b3fdae0e76` | all alerts | |
| suricata-tuned | eval-01 | `experiments/suricata/eval-01/tuned/eve-alerts.json.gz` | `92ab25af542b` | engine events excluded | |
| suricata-tuned | eval-02 | `experiments/suricata/eval-02/tuned/eve-alerts.json.gz` | `1838a5b8ac7a` | engine events excluded | |

**Note on the SHA-256 of the LLM predictions files (added 2026-10-28).** The hashes of the LLM predictions
in this table, and in the table of the post-hoc sensitivity analysis below, are of the Windows working
copies. The runs wrote those files in text mode, so with CRLF line ends. Git stores them with LF
(`.gitattributes`), so `sha256sum` on a checkout gives a different hash. The content is the same line for
line; only the line ends differ. The Phase 4A development summary (`experiments/evaluation-4a-dev-summary.md`)
checks this automatically for the files it uses. From Phase 4A on, `PredictionsFile` writes LF on every
OS, so the hash is the same on Windows and in git. The two forms of every file:

| predictions file | SHA-256 here (CRLF) | SHA-256 in git (LF) |
|---|---|---|
| `eval-01.ollama.gemma3-4b.predictions.jsonl` | `7105a80df41e` | `0088de393366` |
| `eval-02.ollama.gemma3-4b.predictions.jsonl` | `8dede9ca6ea9` | `2a52776e2332` |
| `eval-01.ollama.gemma3-1b.predictions.jsonl` | `4429aac02f4d` | `d91c093d34ec` |
| `eval-02.ollama.gemma3-1b.predictions.jsonl` | `caf5c180197c` | `1dbdb2d6fcb4` |
| `eval-01.gemini.gemini-3.8-flash.predictions.jsonl` | `cebbb19dc110` | `af1a2a0446be` |
| `eval-02.gemini.gemini-3.8-flash.predictions.jsonl` | `42adc53e1d8a` | `131b79e6a0ae` |
| `eval-01.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `556849b6c3b3` | `bd3135a57e8e` |
| `eval-02.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `42184fbc4c33` | `1eadb221ad6f` |

## T1 — Binary (attack vs BENIGN), after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 2 | 11 | 949 | 0.967 | 0.843 (59/70) [0.740, 0.910] | 0.901 | 0.002 (2/951) [0.001, 0.008] | 0.898 (6) | – |
| rules | eval-02 | 60 | 1 | 9 | 945 | 0.984 | 0.870 (60/69) [0.770, 0.930] | 0.923 | 0.001 (1/946) [0.000, 0.006] | 0.943 (6) | – |
| rules | pooled | 119 | 3 | 20 | 1894 | 0.975 | 0.856 (119/139) [0.788, 0.905] | 0.912 | 0.002 (3/1897) [0.001, 0.005] | 0.919 (6) | – |
| gemma3:4b | eval-01 | 64 | 779 | 6 | 172 | 0.076 | 0.914 (64/70) [0.825, 0.960] | 0.140 | 0.819 (779/951) [0.793, 0.842] | 0.542 (6) | 0 (0.0% of 976 decided) |
| gemma3:4b | eval-02 | 64 | 757 | 5 | 189 | 0.078 | 0.928 (64/69) [0.841, 0.969] | 0.144 | 0.800 (757/946) [0.774, 0.824] | 0.576 (6) | 0 (0.0% of 973 decided) |
| gemma3:4b | pooled | 128 | 1536 | 11 | 361 | 0.077 | 0.921 (128/139) [0.864, 0.955] | 0.142 | 0.810 (1536/1897) [0.791, 0.827] | 0.557 (6) | 0 (0.0% of 1949 decided) |
| gemma3:1b | eval-01 | 57 | 902 | 13 | 49 | 0.059 | 0.814 (57/70) [0.708, 0.888] | 0.111 | 0.948 (902/951) [0.933, 0.961] | 0.004 (6) | 0 (0.0% of 976 decided) |
| gemma3:1b | eval-02 | 55 | 900 | 14 | 46 | 0.058 | 0.797 (55/69) [0.688, 0.875] | 0.107 | 0.951 (900/946) [0.936, 0.963] | 0.007 (6) | 0 (0.0% of 973 decided) |
| gemma3:1b | pooled | 112 | 1802 | 27 | 95 | 0.059 | 0.806 (112/139) [0.732, 0.863] | 0.109 | 0.950 (1802/1897) [0.939, 0.959] | 0.005 (6) | 0 (0.0% of 1949 decided) |
| gemini-3.8-flash | eval-01 | 66 | 76 | 4 | 875 | 0.465 | 0.943 (66/70) [0.862, 0.978] | 0.623 | 0.080 (76/951) [0.064, 0.099] | 0.786 (6) | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) |
| gemini-3.8-flash | eval-02 | 63 | 58 | 6 | 888 | 0.521 | 0.913 (63/69) [0.823, 0.960] | 0.663 | 0.061 (58/946) [0.048, 0.078] | 0.822 (6) | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) |
| gemini-3.8-flash | pooled | 129 | 134 | 10 | 1763 | 0.490 | 0.928 (129/139) [0.873, 0.960] | 0.642 | 0.071 (134/1897) [0.060, 0.083] | 0.801 (6) | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) |
| suricata | eval-01 | 8 | 102 | 62 | 849 | 0.073 | 0.114 (8/70) [0.059, 0.210] | 0.089 | 0.107 (102/951) [0.089, 0.129] | 0.013 (6) | – |
| suricata | eval-02 | 8 | 97 | 61 | 849 | 0.076 | 0.116 (8/69) [0.060, 0.212] | 0.092 | 0.103 (97/946) [0.085, 0.124] | 0.013 (6) | – |
| suricata | pooled | 16 | 199 | 123 | 1698 | 0.074 | 0.115 (16/139) [0.072, 0.179] | 0.090 | 0.105 (199/1897) [0.092, 0.119] | 0.013 (6) | – |
| suricata-all-alerts | eval-01 | 29 | 147 | 41 | 804 | 0.165 | 0.414 (29/70) [0.306, 0.531] | 0.236 | 0.155 (147/951) [0.133, 0.179] | 0.013 (6) | – |
| suricata-all-alerts | eval-02 | 28 | 133 | 41 | 813 | 0.174 | 0.406 (28/69) [0.298, 0.524] | 0.243 | 0.141 (133/946) [0.120, 0.164] | 0.013 (6) | – |
| suricata-all-alerts | pooled | 57 | 280 | 82 | 1617 | 0.169 | 0.410 (57/139) [0.332, 0.493] | 0.239 | 0.148 (280/1897) [0.132, 0.164] | 0.013 (6) | – |
| suricata-home24 | eval-01 | 28 | 60 | 42 | 891 | 0.318 | 0.400 (28/70) [0.293, 0.517] | 0.354 | 0.063 (60/951) [0.049, 0.080] | 0.000 (6) | – |
| suricata-home24 | eval-02 | 27 | 50 | 42 | 896 | 0.351 | 0.391 (27/69) [0.285, 0.509] | 0.370 | 0.053 (50/946) [0.040, 0.069] | 0.000 (6) | – |
| suricata-home24 | pooled | 55 | 110 | 84 | 1787 | 0.333 | 0.396 (55/139) [0.318, 0.479] | 0.362 | 0.058 (110/1897) [0.048, 0.069] | 0.000 (6) | – |
| suricata-tuned | eval-01 | 55 | 102 | 15 | 849 | 0.350 | 0.786 (55/70) [0.676, 0.866] | 0.485 | 0.107 (102/951) [0.089, 0.129] | 0.832 (6) | – |
| suricata-tuned | eval-02 | 55 | 97 | 14 | 849 | 0.362 | 0.797 (55/69) [0.688, 0.875] | 0.498 | 0.103 (97/946) [0.085, 0.124] | 0.638 (6) | – |
| suricata-tuned | pooled | 110 | 199 | 29 | 1698 | 0.356 | 0.791 (110/139) [0.716, 0.851] | 0.491 | 0.105 (199/1897) [0.092, 0.119] | 0.750 (6) | – |

Parse failures count as BENIGN (fail-open, 3A D4); see the parse-failure table (T1p) for their effect.

`suricata-all-alerts` without engine events: 255 alerts (eval-01 128, eval-02 127).

`suricata-home24` without engine events: 0 alerts (eval-01 0, eval-02 0).

### T1p — Parse failures by true label and source

Each cell: parse failures whose window was truly BENIGN (fail-open scored them correct by chance, as TN) / truly an attack (an attack lost, scored as FN). Only decided rows can fail (whitelisted sources are never sent).

| detector | capture | client 192.168.56.40: BENIGN / attack | Victim 192.168.56.20: BENIGN / attack | attacker 192.168.56.10: BENIGN / attack | total: BENIGN (TN by fail-open) / attack (lost, FN) | attack classes lost |
|---|---|---|---|---|---|---|
| gemma3:4b | eval-01 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemma3:4b | eval-02 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemma3:4b | pooled | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemma3:1b | eval-01 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemma3:1b | eval-02 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemma3:1b | pooled | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | – |
| gemini-3.8-flash | eval-01 | 70 / 0 | 6 / 0 | 0 / 0 | 76 / 0 | – |
| gemini-3.8-flash | eval-02 | 72 / 0 | 10 / 0 | 0 / 3 | 82 / 3 | HTTP_FLOOD 3 |
| gemini-3.8-flash | pooled | 142 / 0 | 16 / 0 | 0 / 3 | 158 / 3 | HTTP_FLOOD 3 |

### T1u — Binary, unfiltered

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 452 | 11 | 499 | 0.115 | 0.843 (59/70) [0.740, 0.910] | 0.203 | 0.475 (452/951) [0.444, 0.507] | 0.766 (6) | – |
| rules | eval-02 | 60 | 451 | 9 | 495 | 0.117 | 0.870 (60/69) [0.770, 0.930] | 0.207 | 0.477 (451/946) [0.445, 0.509] | 0.778 (6) | – |
| rules | pooled | 119 | 903 | 20 | 994 | 0.116 | 0.856 (119/139) [0.788, 0.905] | 0.205 | 0.476 (903/1897) [0.454, 0.499] | 0.772 (6) | – |
| gemma3:4b | eval-01 | 64 | 841 | 6 | 110 | 0.071 | 0.914 (64/70) [0.825, 0.960] | 0.131 | 0.884 (841/951) [0.862, 0.903] | 0.368 (6) | 0 (0.0% of 976 decided) |
| gemma3:4b | eval-02 | 64 | 850 | 5 | 96 | 0.070 | 0.928 (64/69) [0.841, 0.969] | 0.130 | 0.899 (850/946) [0.878, 0.916] | 0.362 (6) | 0 (0.0% of 973 decided) |
| gemma3:4b | pooled | 128 | 1691 | 11 | 206 | 0.070 | 0.921 (128/139) [0.864, 0.955] | 0.131 | 0.891 (1691/1897) [0.877, 0.905] | 0.364 (6) | 0 (0.0% of 1949 decided) |
| gemma3:1b | eval-01 | 57 | 903 | 13 | 48 | 0.059 | 0.814 (57/70) [0.708, 0.888] | 0.111 | 0.950 (903/951) [0.934, 0.962] | 0.004 (6) | 0 (0.0% of 976 decided) |
| gemma3:1b | eval-02 | 55 | 901 | 14 | 45 | 0.058 | 0.797 (55/69) [0.688, 0.875] | 0.107 | 0.952 (901/946) [0.937, 0.964] | 0.007 (6) | 0 (0.0% of 973 decided) |
| gemma3:1b | pooled | 112 | 1804 | 27 | 93 | 0.058 | 0.806 (112/139) [0.732, 0.863] | 0.109 | 0.951 (1804/1897) [0.940, 0.960] | 0.005 (6) | 0 (0.0% of 1949 decided) |
| gemini-3.8-flash | eval-01 | 66 | 223 | 4 | 728 | 0.228 | 0.943 (66/70) [0.862, 0.978] | 0.368 | 0.234 (223/951) [0.209, 0.262] | 0.606 (6) | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) |
| gemini-3.8-flash | eval-02 | 63 | 214 | 6 | 732 | 0.227 | 0.913 (63/69) [0.823, 0.960] | 0.364 | 0.226 (214/946) [0.201, 0.254] | 0.607 (6) | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) |
| gemini-3.8-flash | pooled | 129 | 437 | 10 | 1460 | 0.228 | 0.928 (129/139) [0.873, 0.960] | 0.366 | 0.230 (437/1897) [0.212, 0.250] | 0.605 (6) | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) |
| suricata | eval-01 | 8 | 102 | 62 | 849 | 0.073 | 0.114 (8/70) [0.059, 0.210] | 0.089 | 0.107 (102/951) [0.089, 0.129] | 0.013 (6) | – |
| suricata | eval-02 | 8 | 97 | 61 | 849 | 0.076 | 0.116 (8/69) [0.060, 0.212] | 0.092 | 0.103 (97/946) [0.085, 0.124] | 0.013 (6) | – |
| suricata | pooled | 16 | 199 | 123 | 1698 | 0.074 | 0.115 (16/139) [0.072, 0.179] | 0.090 | 0.105 (199/1897) [0.092, 0.119] | 0.013 (6) | – |
| suricata-all-alerts | eval-01 | 29 | 192 | 41 | 759 | 0.131 | 0.414 (29/70) [0.306, 0.531] | 0.199 | 0.202 (192/951) [0.178, 0.229] | 0.013 (6) | – |
| suricata-all-alerts | eval-02 | 28 | 175 | 41 | 771 | 0.138 | 0.406 (28/69) [0.298, 0.524] | 0.206 | 0.185 (175/946) [0.162, 0.211] | 0.013 (6) | – |
| suricata-all-alerts | pooled | 57 | 367 | 82 | 1530 | 0.134 | 0.410 (57/139) [0.332, 0.493] | 0.202 | 0.193 (367/1897) [0.176, 0.212] | 0.013 (6) | – |
| suricata-home24 | eval-01 | 28 | 105 | 42 | 846 | 0.211 | 0.400 (28/70) [0.293, 0.517] | 0.276 | 0.110 (105/951) [0.092, 0.132] | 0.000 (6) | – |
| suricata-home24 | eval-02 | 27 | 92 | 42 | 854 | 0.227 | 0.391 (27/69) [0.285, 0.509] | 0.287 | 0.097 (92/946) [0.080, 0.118] | 0.000 (6) | – |
| suricata-home24 | pooled | 55 | 197 | 84 | 1700 | 0.218 | 0.396 (55/139) [0.318, 0.479] | 0.281 | 0.104 (197/1897) [0.091, 0.118] | 0.000 (6) | – |
| suricata-tuned | eval-01 | 55 | 113 | 15 | 838 | 0.327 | 0.786 (55/70) [0.676, 0.866] | 0.462 | 0.119 (113/951) [0.100, 0.141] | 0.776 (6) | – |
| suricata-tuned | eval-02 | 55 | 108 | 14 | 838 | 0.337 | 0.797 (55/69) [0.688, 0.875] | 0.474 | 0.114 (108/946) [0.095, 0.136] | 0.582 (6) | – |
| suricata-tuned | pooled | 110 | 221 | 29 | 1676 | 0.332 | 0.791 (110/139) [0.716, 0.851] | 0.468 | 0.116 (221/1897) [0.103, 0.132] | 0.694 (6) | – |

Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.

## T2 — Recall per class, after the filter

| class | capture | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.000 (0/3) [0.000, 0.561] | 0.667 (2/3) [0.208, 0.939] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.000 (0/5) [0.000, 0.434] | 0.800 (4/5) [0.376, 0.964] | 0.000 (0/5) [0.000, 0.434] | 0.000 (0/5) [0.000, 0.434] | 0.000 (0/5) [0.000, 0.434] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.818 (9/11) [0.523, 0.949] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 0.636 (7/11) [0.354, 0.848] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 0.062 (1/16) [0.011, 0.283] | 0.938 (15/16) [0.717, 0.989] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | eval-02 | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 0.188 (3/16) [0.066, 0.430] | 0.750 (12/16) [0.505, 0.898] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] |
| HTTP_FLOOD | pooled | 0.938 (30/32) [0.799, 0.983] | 1.000 (32/32) [0.893, 1.000] | 0.125 (4/32) [0.050, 0.281] | 0.844 (27/32) [0.682, 0.931] | 0.000 (0/32) [0.000, 0.107] | 0.000 (0/32) [0.000, 0.107] | 0.000 (0/32) [0.000, 0.107] | 0.469 (15/32) [0.309, 0.636] |
| SSH_BRUTEFORCE | eval-01 | 0.500 (9/18) [0.290, 0.710] | 0.889 (16/18) [0.672, 0.969] | 0.278 (5/18) [0.125, 0.509] | 0.889 (16/18) [0.672, 0.969] | 0.056 (1/18) [0.010, 0.258] | 0.056 (1/18) [0.010, 0.258] | 0.000 (0/18) [0.000, 0.176] | 0.167 (3/18) [0.058, 0.392] |
| SSH_BRUTEFORCE | eval-02 | 0.556 (10/18) [0.337, 0.754] | 0.889 (16/18) [0.672, 0.969] | 0.222 (4/18) [0.090, 0.452] | 0.889 (16/18) [0.672, 0.969] | 0.056 (1/18) [0.010, 0.258] | 0.056 (1/18) [0.010, 0.258] | 0.000 (0/18) [0.000, 0.176] | 0.167 (3/18) [0.058, 0.392] |
| SSH_BRUTEFORCE | pooled | 0.528 (19/36) [0.370, 0.680] | 0.889 (32/36) [0.747, 0.956] | 0.250 (9/36) [0.138, 0.411] | 0.889 (32/36) [0.747, 0.956] | 0.056 (2/36) [0.015, 0.181] | 0.056 (2/36) [0.015, 0.181] | 0.000 (0/36) [0.000, 0.096] | 0.167 (6/36) [0.079, 0.319] |

### T2u — Recall per class, unfiltered

| class | capture | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.000 (0/3) [0.000, 0.561] | 0.667 (2/3) [0.208, 0.939] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.000 (0/5) [0.000, 0.434] | 0.800 (4/5) [0.376, 0.964] | 0.000 (0/5) [0.000, 0.434] | 0.000 (0/5) [0.000, 0.434] | 0.000 (0/5) [0.000, 0.434] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.818 (9/11) [0.523, 0.949] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 0.636 (7/11) [0.354, 0.848] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 0.727 (8/11) [0.434, 0.903] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.727 (16/22) [0.518, 0.868] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] | 1.000 (22/22) [0.851, 1.000] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 0.062 (1/16) [0.011, 0.283] | 0.938 (15/16) [0.717, 0.989] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | eval-02 | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 0.188 (3/16) [0.066, 0.430] | 0.750 (12/16) [0.505, 0.898] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] |
| HTTP_FLOOD | pooled | 0.938 (30/32) [0.799, 0.983] | 1.000 (32/32) [0.893, 1.000] | 0.125 (4/32) [0.050, 0.281] | 0.844 (27/32) [0.682, 0.931] | 0.000 (0/32) [0.000, 0.107] | 0.000 (0/32) [0.000, 0.107] | 0.000 (0/32) [0.000, 0.107] | 0.469 (15/32) [0.309, 0.636] |
| SSH_BRUTEFORCE | eval-01 | 0.500 (9/18) [0.290, 0.710] | 0.889 (16/18) [0.672, 0.969] | 0.278 (5/18) [0.125, 0.509] | 0.889 (16/18) [0.672, 0.969] | 0.056 (1/18) [0.010, 0.258] | 0.056 (1/18) [0.010, 0.258] | 0.000 (0/18) [0.000, 0.176] | 0.167 (3/18) [0.058, 0.392] |
| SSH_BRUTEFORCE | eval-02 | 0.556 (10/18) [0.337, 0.754] | 0.889 (16/18) [0.672, 0.969] | 0.222 (4/18) [0.090, 0.452] | 0.889 (16/18) [0.672, 0.969] | 0.056 (1/18) [0.010, 0.258] | 0.056 (1/18) [0.010, 0.258] | 0.000 (0/18) [0.000, 0.176] | 0.167 (3/18) [0.058, 0.392] |
| SSH_BRUTEFORCE | pooled | 0.528 (19/36) [0.370, 0.680] | 0.889 (32/36) [0.747, 0.956] | 0.250 (9/36) [0.138, 0.411] | 0.889 (32/36) [0.747, 0.956] | 0.056 (2/36) [0.015, 0.181] | 0.056 (2/36) [0.015, 0.181] | 0.000 (0/36) [0.000, 0.096] | 0.167 (6/36) [0.079, 0.319] |

Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.

## T3 — FPR per source, after the filter

BENIGN windows that fired / BENIGN windows of that source.

| source | capture | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | 0.000 (0/453) [0.000, 0.008] | 0.894 (405/453) [0.862, 0.919] | 1.000 (453/453) [0.992, 1.000] | 0.163 (74/453) [0.132, 0.200] | 0.225 (102/453) [0.189, 0.266] | 0.258 (117/453) [0.220, 0.300] | 0.066 (30/453) [0.047, 0.093] | 0.225 (102/453) [0.189, 0.266] |
| client 192.168.56.40 | eval-02 | 0.000 (0/452) [0.000, 0.008] | 0.923 (417/452) [0.894, 0.944] | 0.998 (451/452) [0.988, 1.000] | 0.126 (57/452) [0.099, 0.160] | 0.215 (97/452) [0.179, 0.255] | 0.239 (108/452) [0.202, 0.280] | 0.055 (25/452) [0.038, 0.080] | 0.215 (97/452) [0.179, 0.255] |
| client 192.168.56.40 | pooled | 0.000 (0/905) [0.000, 0.004] | 0.908 (822/905) [0.888, 0.925] | 0.999 (904/905) [0.994, 1.000] | 0.145 (131/905) [0.123, 0.169] | 0.220 (199/905) [0.194, 0.248] | 0.249 (225/905) [0.222, 0.278] | 0.061 (55/905) [0.047, 0.078] | 0.220 (199/905) [0.194, 0.248] |
| Victim 192.168.56.20 (replies) | eval-01 | 0.000 (0/451) [0.000, 0.008] | 0.825 (372/451) [0.787, 0.857] | 0.996 (449/451) [0.984, 0.999] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.067 (30/451) [0.047, 0.093] | 0.067 (30/451) [0.047, 0.093] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | eval-02 | 0.000 (0/451) [0.000, 0.008] | 0.752 (339/451) [0.710, 0.789] | 0.996 (449/451) [0.984, 0.999] | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.055 (25/451) [0.038, 0.081] | 0.055 (25/451) [0.038, 0.081] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | pooled | 0.000 (0/902) [0.000, 0.004] | 0.788 (711/902) [0.760, 0.814] | 0.996 (898/902) [0.989, 0.998] | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.061 (55/902) [0.047, 0.079] | 0.061 (55/902) [0.047, 0.079] | 0.000 (0/902) [0.000, 0.004] |
| attacker 192.168.56.10 outside episodes | eval-01 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] |
| attacker 192.168.56.10 outside episodes | eval-02 | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 0.000 (0/1) [0.000, 0.793] | 1.000 (1/1) [0.207, 1.000] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] |
| attacker 192.168.56.10 outside episodes | pooled | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 0.000 (0/3) [0.000, 0.561] | 1.000 (3/3) [0.439, 1.000] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] |
| all BENIGN windows | eval-01 | 0.002 (2/951) [0.001, 0.008] | 0.819 (779/951) [0.793, 0.842] | 0.948 (902/951) [0.933, 0.961] | 0.080 (76/951) [0.064, 0.099] | 0.107 (102/951) [0.089, 0.129] | 0.155 (147/951) [0.133, 0.179] | 0.063 (60/951) [0.049, 0.080] | 0.107 (102/951) [0.089, 0.129] |
| all BENIGN windows | eval-02 | 0.001 (1/946) [0.000, 0.006] | 0.800 (757/946) [0.774, 0.824] | 0.951 (900/946) [0.936, 0.963] | 0.061 (58/946) [0.048, 0.078] | 0.103 (97/946) [0.085, 0.124] | 0.141 (133/946) [0.120, 0.164] | 0.053 (50/946) [0.040, 0.069] | 0.103 (97/946) [0.085, 0.124] |
| all BENIGN windows | pooled | 0.002 (3/1897) [0.001, 0.005] | 0.810 (1536/1897) [0.791, 0.827] | 0.950 (1802/1897) [0.939, 0.959] | 0.071 (134/1897) [0.060, 0.083] | 0.105 (199/1897) [0.092, 0.119] | 0.148 (280/1897) [0.132, 0.164] | 0.058 (110/1897) [0.048, 0.069] | 0.105 (199/1897) [0.092, 0.119] |

### T3c — False positives per source by the class they fired as, after the filter

The FP of T3 (BENIGN windows that fired), split by predicted class. Added after the results were seen (descriptive; it changes no number of T1-T5).

| source | capture | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | – | HTTP_FLOOD 375, SSH_BRUTEFORCE 30 | SSH_BRUTEFORCE 374, HTTP_FLOOD 79 | HTTP_FLOOD 53, SSH_BRUTEFORCE 21 | ATTACK_OTHER 96, SSH_BRUTEFORCE 6 | ATTACK_OTHER 111, SSH_BRUTEFORCE 6 | ATTACK_OTHER 30 | ATTACK_OTHER 96, SSH_BRUTEFORCE 6 |
| client 192.168.56.40 | eval-02 | – | HTTP_FLOOD 392, SSH_BRUTEFORCE 25 | SSH_BRUTEFORCE 379, HTTP_FLOOD 72 | HTTP_FLOOD 30, SSH_BRUTEFORCE 27 | ATTACK_OTHER 92, SSH_BRUTEFORCE 5 | ATTACK_OTHER 103, SSH_BRUTEFORCE 5 | ATTACK_OTHER 25 | ATTACK_OTHER 92, SSH_BRUTEFORCE 5 |
| client 192.168.56.40 | pooled | – | HTTP_FLOOD 767, SSH_BRUTEFORCE 55 | SSH_BRUTEFORCE 753, HTTP_FLOOD 151 | HTTP_FLOOD 83, SSH_BRUTEFORCE 48 | ATTACK_OTHER 188, SSH_BRUTEFORCE 11 | ATTACK_OTHER 214, SSH_BRUTEFORCE 11 | ATTACK_OTHER 55 | ATTACK_OTHER 188, SSH_BRUTEFORCE 11 |
| Victim 192.168.56.20 (replies) | eval-01 | – | SYN_FLOOD 372 | SSH_BRUTEFORCE 324, HTTP_FLOOD 125 | – | – | ATTACK_OTHER 30 | ATTACK_OTHER 30 | – |
| Victim 192.168.56.20 (replies) | eval-02 | – | SYN_FLOOD 339 | SSH_BRUTEFORCE 361, HTTP_FLOOD 88 | – | – | ATTACK_OTHER 25 | ATTACK_OTHER 25 | – |
| Victim 192.168.56.20 (replies) | pooled | – | SYN_FLOOD 711 | SSH_BRUTEFORCE 685, HTTP_FLOOD 213 | – | – | ATTACK_OTHER 55 | ATTACK_OTHER 55 | – |
| attacker 192.168.56.10 outside episodes | eval-01 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 2 | – | SSH_BRUTEFORCE 2 | – | – | – | – |
| attacker 192.168.56.10 outside episodes | eval-02 | SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 1 | – | SSH_BRUTEFORCE 1 | – | – | – | – |
| attacker 192.168.56.10 outside episodes | pooled | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 3 | – | SSH_BRUTEFORCE 3 | – | – | – | – |
| all BENIGN windows | eval-01 | SSH_BRUTEFORCE 2 | HTTP_FLOOD 375, SYN_FLOOD 372, SSH_BRUTEFORCE 32 | SSH_BRUTEFORCE 698, HTTP_FLOOD 204 | HTTP_FLOOD 53, SSH_BRUTEFORCE 23 | ATTACK_OTHER 96, SSH_BRUTEFORCE 6 | ATTACK_OTHER 141, SSH_BRUTEFORCE 6 | ATTACK_OTHER 60 | ATTACK_OTHER 96, SSH_BRUTEFORCE 6 |
| all BENIGN windows | eval-02 | SSH_BRUTEFORCE 1 | HTTP_FLOOD 392, SYN_FLOOD 339, SSH_BRUTEFORCE 26 | SSH_BRUTEFORCE 740, HTTP_FLOOD 160 | HTTP_FLOOD 30, SSH_BRUTEFORCE 28 | ATTACK_OTHER 92, SSH_BRUTEFORCE 5 | ATTACK_OTHER 128, SSH_BRUTEFORCE 5 | ATTACK_OTHER 50 | ATTACK_OTHER 92, SSH_BRUTEFORCE 5 |
| all BENIGN windows | pooled | SSH_BRUTEFORCE 3 | HTTP_FLOOD 767, SYN_FLOOD 711, SSH_BRUTEFORCE 58 | SSH_BRUTEFORCE 1438, HTTP_FLOOD 364 | HTTP_FLOOD 83, SSH_BRUTEFORCE 51 | ATTACK_OTHER 188, SSH_BRUTEFORCE 11 | ATTACK_OTHER 269, SSH_BRUTEFORCE 11 | ATTACK_OTHER 110 | ATTACK_OTHER 188, SSH_BRUTEFORCE 11 |

### T3t — The attacker's BENIGN windows and the episode before them

Each BENIGN window of the attacker (outside its episodes), the attacker episode that ended last before the window starts, and what each detector predicted (after the filter).

| capture | window | previous attacker episode (t_end) | s after t_end | in the 60 s tail | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| eval-01 | 2026-10-17T11:50:32Z–11:50:34Z | SSH_BRUTEFORCE (2026-10-17T11:50:31Z) | 1 | yes | SSH_BRUTEFORCE | SSH_BRUTEFORCE | BENIGN | SSH_BRUTEFORCE | BENIGN | BENIGN | BENIGN | BENIGN |
| eval-01 | 2026-10-17T11:50:34Z–11:50:36Z | SSH_BRUTEFORCE (2026-10-17T11:50:31Z) | 3 | yes | SSH_BRUTEFORCE | SSH_BRUTEFORCE | BENIGN | SSH_BRUTEFORCE | BENIGN | BENIGN | BENIGN | BENIGN |
| eval-02 | 2026-10-18T00:13:18Z–00:13:20Z | SSH_BRUTEFORCE (2026-10-18T00:13:17Z) | 1 | yes | SSH_BRUTEFORCE | SSH_BRUTEFORCE | BENIGN | SSH_BRUTEFORCE | BENIGN | BENIGN | BENIGN | BENIGN |

3 of 3 BENIGN windows of the attacker start within 60 s after the end of one of its episodes (after: SSH_BRUTEFORCE 3); a fired one is also a tail FP in T4.

### T3u — FPR per source, unfiltered

| source | capture | rules | gemma3:4b | gemma3:1b | gemini-3.8-flash | suricata | suricata-all-alerts | suricata-home24 | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | 0.000 (0/453) [0.000, 0.008] | 0.894 (405/453) [0.862, 0.919] | 1.000 (453/453) [0.992, 1.000] | 0.163 (74/453) [0.132, 0.200] | 0.225 (102/453) [0.189, 0.266] | 0.258 (117/453) [0.220, 0.300] | 0.066 (30/453) [0.047, 0.093] | 0.225 (102/453) [0.189, 0.266] |
| client 192.168.56.40 | eval-02 | 0.000 (0/452) [0.000, 0.008] | 0.923 (417/452) [0.894, 0.944] | 0.998 (451/452) [0.988, 1.000] | 0.126 (57/452) [0.099, 0.160] | 0.215 (97/452) [0.179, 0.255] | 0.239 (108/452) [0.202, 0.280] | 0.055 (25/452) [0.038, 0.080] | 0.215 (97/452) [0.179, 0.255] |
| client 192.168.56.40 | pooled | 0.000 (0/905) [0.000, 0.004] | 0.908 (822/905) [0.888, 0.925] | 0.999 (904/905) [0.994, 1.000] | 0.145 (131/905) [0.123, 0.169] | 0.220 (199/905) [0.194, 0.248] | 0.249 (225/905) [0.222, 0.278] | 0.061 (55/905) [0.047, 0.078] | 0.220 (199/905) [0.194, 0.248] |
| Victim 192.168.56.20 (replies) | eval-01 | 0.998 (450/451) [0.988, 1.000] | 0.962 (434/451) [0.940, 0.976] | 0.998 (450/451) [0.988, 1.000] | 0.326 (147/451) [0.284, 0.371] | 0.000 (0/451) [0.000, 0.008] | 0.067 (30/451) [0.047, 0.093] | 0.067 (30/451) [0.047, 0.093] | 0.024 (11/451) [0.014, 0.043] |
| Victim 192.168.56.20 (replies) | eval-02 | 0.998 (450/451) [0.988, 1.000] | 0.958 (432/451) [0.935, 0.973] | 0.998 (450/451) [0.988, 1.000] | 0.346 (156/451) [0.303, 0.391] | 0.000 (0/451) [0.000, 0.008] | 0.055 (25/451) [0.038, 0.081] | 0.055 (25/451) [0.038, 0.081] | 0.024 (11/451) [0.014, 0.043] |
| Victim 192.168.56.20 (replies) | pooled | 0.998 (900/902) [0.992, 0.999] | 0.960 (866/902) [0.945, 0.971] | 0.998 (900/902) [0.992, 0.999] | 0.336 (303/902) [0.306, 0.367] | 0.000 (0/902) [0.000, 0.004] | 0.061 (55/902) [0.047, 0.079] | 0.061 (55/902) [0.047, 0.079] | 0.024 (22/902) [0.016, 0.037] |
| attacker 192.168.56.10 outside episodes | eval-01 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] |
| attacker 192.168.56.10 outside episodes | eval-02 | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 0.000 (0/1) [0.000, 0.793] | 1.000 (1/1) [0.207, 1.000] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] | 0.000 (0/1) [0.000, 0.793] |
| attacker 192.168.56.10 outside episodes | pooled | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] | 0.000 (0/3) [0.000, 0.561] | 1.000 (3/3) [0.439, 1.000] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] | 0.000 (0/3) [0.000, 0.561] |
| all BENIGN windows | eval-01 | 0.475 (452/951) [0.444, 0.507] | 0.884 (841/951) [0.862, 0.903] | 0.950 (903/951) [0.934, 0.962] | 0.234 (223/951) [0.209, 0.262] | 0.107 (102/951) [0.089, 0.129] | 0.202 (192/951) [0.178, 0.229] | 0.110 (105/951) [0.092, 0.132] | 0.119 (113/951) [0.100, 0.141] |
| all BENIGN windows | eval-02 | 0.477 (451/946) [0.445, 0.509] | 0.899 (850/946) [0.878, 0.916] | 0.952 (901/946) [0.937, 0.964] | 0.226 (214/946) [0.201, 0.254] | 0.103 (97/946) [0.085, 0.124] | 0.185 (175/946) [0.162, 0.211] | 0.097 (92/946) [0.080, 0.118] | 0.114 (108/946) [0.095, 0.136] |
| all BENIGN windows | pooled | 0.476 (903/1897) [0.454, 0.499] | 0.891 (1691/1897) [0.877, 0.905] | 0.951 (1804/1897) [0.940, 0.960] | 0.230 (437/1897) [0.212, 0.250] | 0.105 (199/1897) [0.092, 0.119] | 0.193 (367/1897) [0.176, 0.212] | 0.104 (197/1897) [0.091, 0.118] | 0.116 (221/1897) [0.103, 0.132] |

Not fully symmetric: the rules also judge the whitelisted Defender .30 (and .1) before the filter, while an LLM never sees them (whitelist pre-filter, D10) and they count as BENIGN.

## T4 — Episodes (3A D11), after the filter

Traffic time; `ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an attack within 60 s after `t_end`. SSH and HTTP episodes first.

| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first | tail FP |
|---|---|---|---|---|---|---|---|---|
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | rules | 18 | 9 | 0.500 (9/18) [0.290, 0.710] | 35.0 | 9 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | gemma3:1b | 18 | 5 | 0.278 (5/18) [0.125, 0.509] | 13.0 | 2 | 0 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 13.0 | 2 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | suricata | 18 | 1 | 0.056 (1/18) [0.010, 0.258] | 13.0 | 2 | 0 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | suricata-all-alerts | 18 | 1 | 0.056 (1/18) [0.010, 0.258] | 13.0 | 2 | 0 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | suricata-home24 | 18 | 0 | 0.000 (0/18) [0.000, 0.176] | n/a | n/a | 0 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | suricata-tuned | 18 | 3 | 0.167 (3/18) [0.058, 0.392] | 13.0 | 2 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | gemma3:4b | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 1.0 | 0 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | gemma3:1b | 16 | 1 | 0.062 (1/16) [0.011, 0.283] | 5.0 | 2 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | gemini-3.8-flash | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | suricata | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | suricata-all-alerts | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | suricata-home24 | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | suricata-tuned | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | rules | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | gemma3:4b | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | gemma3:1b | 3 | 0 | 0.000 (0/3) [0.000, 0.561] | n/a | n/a | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | gemini-3.8-flash | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | suricata | 3 | 0 | 0.000 (0/3) [0.000, 0.561] | n/a | n/a | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | suricata-all-alerts | 3 | 0 | 0.000 (0/3) [0.000, 0.561] | n/a | n/a | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | suricata-home24 | 3 | 0 | 0.000 (0/3) [0.000, 0.561] | n/a | n/a | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | suricata-tuned | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | gemma3:4b | 11 | 9 | 0.818 (9/11) [0.523, 0.949] | 3.0 | 1 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | gemma3:4b | 11 | 8 | 0.727 (8/11) [0.434, 0.903] | 3.0 | 1 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | rules | 18 | 10 | 0.556 (10/18) [0.337, 0.754] | 34.0 | 8 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | gemma3:4b | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | gemma3:1b | 18 | 4 | 0.222 (4/18) [0.090, 0.452] | 14.0 | 2 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | gemini-3.8-flash | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | suricata | 18 | 1 | 0.056 (1/18) [0.010, 0.258] | 14.0 | 2 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | suricata-all-alerts | 18 | 1 | 0.056 (1/18) [0.010, 0.258] | 14.0 | 2 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | suricata-home24 | 18 | 0 | 0.000 (0/18) [0.000, 0.176] | n/a | n/a | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | suricata-tuned | 18 | 3 | 0.167 (3/18) [0.058, 0.392] | 14.0 | 2 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | gemma3:4b | 16 | 16 | 1.000 (16/16) [0.806, 1.000] | 2.0 | 0 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | gemma3:1b | 16 | 3 | 0.188 (3/16) [0.066, 0.430] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | gemini-3.8-flash | 16 | 12 | 0.750 (12/16) [0.505, 0.898] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | suricata | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | suricata-all-alerts | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | suricata-home24 | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | suricata-tuned | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | gemma3:4b | 11 | 8 | 0.727 (8/11) [0.434, 0.903] | 4.0 | 1 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | gemma3:4b | 11 | 7 | 0.636 (7/11) [0.354, 0.848] | 8.0 | 3 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | gemma3:1b | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | suricata-all-alerts | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | suricata-home24 | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | suricata-tuned | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | rules | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | gemma3:4b | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | gemma3:1b | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | gemini-3.8-flash | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | suricata | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | suricata-all-alerts | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | suricata-home24 | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | suricata-tuned | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |

Per attack type (pooled = the episodes of both captures):

| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |
|---|---|---|---|---|---|---|
| SSH_BRUTEFORCE | eval-01 | rules | 1 | 35.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | gemma3:4b | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | gemma3:1b | 1 | 13.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-01 | gemini-3.8-flash | 1 | 13.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | suricata | 1 | 13.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-01 | suricata-all-alerts | 1 | 13.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| SSH_BRUTEFORCE | eval-01 | suricata-tuned | 1 | 13.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-02 | rules | 1 | 34.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | gemma3:4b | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | gemma3:1b | 1 | 14.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-02 | gemini-3.8-flash | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | suricata | 1 | 14.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-02 | suricata-all-alerts | 1 | 14.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| SSH_BRUTEFORCE | eval-02 | suricata-tuned | 1 | 14.0 | 0 | 0 |
| SSH_BRUTEFORCE | pooled | rules | 2 | 34.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | gemma3:4b | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | gemma3:1b | 2 | 13.5 | 0 | 0 |
| SSH_BRUTEFORCE | pooled | gemini-3.8-flash | 2 | 13.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | suricata | 2 | 13.5 | 0 | 0 |
| SSH_BRUTEFORCE | pooled | suricata-all-alerts | 2 | 13.5 | 0 | 0 |
| SSH_BRUTEFORCE | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| SSH_BRUTEFORCE | pooled | suricata-tuned | 2 | 13.5 | 0 | 0 |
| HTTP_FLOOD | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | gemma3:4b | 1 | 1.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | gemma3:1b | 1 | 5.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | suricata | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-01 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-01 | suricata-tuned | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | rules | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | gemma3:1b | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | suricata | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-02 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-02 | suricata-tuned | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | pooled | rules | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | gemma3:4b | 2 | 1.5 | 0 | 0 |
| HTTP_FLOOD | pooled | gemma3:1b | 2 | 4.5 | 0 | 0 |
| HTTP_FLOOD | pooled | gemini-3.8-flash | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | suricata | 2 | n/a | 2 | 0 |
| HTTP_FLOOD | pooled | suricata-all-alerts | 2 | n/a | 2 | 0 |
| HTTP_FLOOD | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| HTTP_FLOOD | pooled | suricata-tuned | 2 | 3.0 | 1 | 0 |
| PORT_SCAN | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | gemma3:1b | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-01 | gemini-3.8-flash | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | suricata | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-01 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-01 | suricata-tuned | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | gemma3:1b | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | suricata | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-02 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-02 | suricata-tuned | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | pooled | rules | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | gemma3:4b | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | gemma3:1b | 2 | n/a | 2 | 0 |
| PORT_SCAN | pooled | gemini-3.8-flash | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | suricata | 2 | n/a | 2 | 0 |
| PORT_SCAN | pooled | suricata-all-alerts | 2 | n/a | 2 | 0 |
| PORT_SCAN | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| PORT_SCAN | pooled | suricata-tuned | 2 | 2.5 | 0 | 0 |
| SYN_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | gemma3:1b | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | suricata | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-01 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-01 | suricata-tuned | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | gemma3:4b | 1 | 8.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | gemma3:1b | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | suricata | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | suricata-tuned | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | gemma3:4b | 2 | 5.5 | 0 | 0 |
| SYN_FLOOD | pooled | gemma3:1b | 2 | n/a | 2 | 0 |
| SYN_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | suricata | 2 | n/a | 2 | 0 |
| SYN_FLOOD | pooled | suricata-all-alerts | 2 | n/a | 2 | 0 |
| SYN_FLOOD | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| SYN_FLOOD | pooled | suricata-tuned | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | gemma3:4b | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | gemma3:1b | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | suricata | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-01 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-01 | suricata-tuned | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | gemma3:4b | 1 | 4.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | gemma3:1b | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | suricata | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-02 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-02 | suricata-tuned | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | gemma3:4b | 2 | 3.5 | 0 | 0 |
| UDP_FLOOD | pooled | gemma3:1b | 2 | n/a | 2 | 0 |
| UDP_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | suricata | 2 | n/a | 2 | 0 |
| UDP_FLOOD | pooled | suricata-all-alerts | 2 | n/a | 2 | 0 |
| UDP_FLOOD | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| UDP_FLOOD | pooled | suricata-tuned | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | gemma3:4b | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | gemma3:1b | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-01 | gemini-3.8-flash | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | suricata | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-01 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-01 | suricata-home24 | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-01 | suricata-tuned | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | gemma3:1b | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-02 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | suricata | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-02 | suricata-all-alerts | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-02 | suricata-home24 | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-02 | suricata-tuned | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | gemma3:4b | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | gemma3:1b | 2 | n/a | 2 | 0 |
| ICMP_FLOOD | pooled | gemini-3.8-flash | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | suricata | 2 | n/a | 2 | 0 |
| ICMP_FLOOD | pooled | suricata-all-alerts | 2 | n/a | 2 | 0 |
| ICMP_FLOOD | pooled | suricata-home24 | 2 | n/a | 2 | 0 |
| ICMP_FLOOD | pooled | suricata-tuned | 2 | 1.5 | 0 | 0 |

## T5 — Latency and cost (RQ3)

LLM: per decided call (whitelisted sources are never sent). Rules: in-process engine + filter time per record on this machine. Total latency = sum of every call's latency, retries included. Wall-clock = START to END of each run in `experiments/llm/eval/logs/progress.txt`, resumes and pauses included (pooled = the sum). Gemini cost from `usageMetadata` at the price in force on the run date (USD per 1M tokens: 0.75 input / 3.75 output incl. thoughts / 0.075 cached, introductory until 2026-12-31); the warm-up probe of each run is not in the rows.

| detector | capture | calls | parse failures (% of decided; cause) | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | total latency (s) | wall-clock (h:mm:ss) | runs | cost USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 1021 | – | 0.073 | 0.187 | – | – | – | 0.1 | – | – | – |
| rules | eval-02 | 1015 | – | 0.053 | 0.100 | – | – | – | 0.1 | – | – | – |
| rules | pooled | 2036 | – | 0.059 | 0.137 | – | – | – | 0.2 | – | – | – |
| gemma3:4b | eval-01 | 976 | 0 (0.0% of 976 decided) | 4228 | 4739 | 2697.3 | 46.3 | – | 4130.4 | 1:09:31 | 1 | – |
| gemma3:4b | eval-02 | 973 | 0 (0.0% of 973 decided) | 4193 | 4736 | 2697.0 | 45.3 | – | 4059.2 | 1:07:42 | 1 | – |
| gemma3:4b | pooled | 1949 | 0 (0.0% of 1949 decided) | 4216 | 4736 | 2697.2 | 45.8 | – | 8189.5 | 2:17:13 | 2 | – |
| gemma3:1b | eval-01 | 976 | 0 (0.0% of 976 decided) | 1867 | 2160 | 2695.3 | 39.8 | – | 1936.3 | 1:04:56 | 3 | – |
| gemma3:1b | eval-02 | 973 | 0 (0.0% of 973 decided) | 1806 | 1912 | 2695.0 | 40.1 | – | 1774.0 | 0:38:14 | 4 | – |
| gemma3:1b | pooled | 1949 | 0 (0.0% of 1949 decided) | 1815 | 2114 | 2695.2 | 40.0 | – | 3710.3 | 1:43:10 | 7 | – |
| gemini-3.8-flash | eval-01 | 976 | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) | 3495 | 5020 | 2682.3 | 41.0 | 94.5 | 3556.9 | 0:59:31 | 2 | 2.42 |
| gemini-3.8-flash | eval-02 | 973 | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) | 3485 | 5273 | 2682.0 | 40.7 | 98.3 | 3674.2 | 1:01:29 | 2 | 2.42 |
| gemini-3.8-flash | pooled | 1949 | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) | 3491 | 5219 | 2682.2 | 40.9 | 96.4 | 7231.1 | 2:01:00 | 4 | 4.84 |

## Post-hoc sensitivity analysis: parse failures re-run (deviation from E8)

**Post-hoc, deviation from E8; not a headline result.** Approved 2026-10-21 after the results were seen (spec, "Deviation from E8"). The 161 `gemini-3.8-flash` rows that failed to parse (finishReason MAX_TOKENS at max_output_tokens 512) were re-run once with max_output_tokens 2048; prompt, thinking, temperature 0 and seed 42 the same. `gemini-3.8-flash` = the original run, as in T1-T5; `gemini-3.8-flash (re-run rows)` = the same run with those rows replaced by the re-run's answers. Every other row and every table above are unchanged. Gemini is not fully deterministic at temperature 0, so a changed answer is not attributed to the cap alone. Added in summary v1.1.

| capture | re-run input | SHA-256 | predictions | SHA-256 | options | E2 (on the subset) |
|---|---|---|---|---|---|---|
| eval-01 | `data/evaluation/maxtok2048-eval-01.jsonl` | `4e7402c37d7d` | `experiments/llm/eval/eval-01.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `556849b6c3b3` | max_output_tokens 2048, prompt `ecb3d765b246` | pass: 76/76 rows, parse failures 0, transient 0, http_400 0, runs 1 |
| eval-02 | `data/evaluation/maxtok2048-eval-02.jsonl` | `de1ef568013b` | `experiments/llm/eval/eval-02.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl` | `42184fbc4c33` | max_output_tokens 2048, prompt `ecb3d765b246` | pass: 85/85 rows, parse failures 0, transient 0, http_400 0, runs 1 |

### S1 — Binary, after the filter (as T1)

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| gemini-3.8-flash | eval-01 | 66 | 76 | 4 | 875 | 0.465 | 0.943 (66/70) [0.862, 0.978] | 0.623 | 0.080 (76/951) [0.064, 0.099] | 0.786 (6) | 76 (7.8% of 976 decided; truncated/MAX_TOKENS 76) |
| gemini-3.8-flash | eval-02 | 63 | 58 | 6 | 888 | 0.521 | 0.913 (63/69) [0.823, 0.960] | 0.663 | 0.061 (58/946) [0.048, 0.078] | 0.822 (6) | 85 (8.7% of 973 decided; truncated/MAX_TOKENS 85) |
| gemini-3.8-flash | pooled | 129 | 134 | 10 | 1763 | 0.490 | 0.928 (129/139) [0.873, 0.960] | 0.642 | 0.071 (134/1897) [0.060, 0.083] | 0.801 (6) | 161 (8.3% of 1949 decided; truncated/MAX_TOKENS 161) |
| gemini-3.8-flash (re-run rows) | eval-01 | 66 | 87 | 4 | 864 | 0.431 | 0.943 (66/70) [0.862, 0.978] | 0.592 | 0.091 (87/951) [0.075, 0.111] | 0.773 (6) | 0 (0.0% of 976 decided) |
| gemini-3.8-flash (re-run rows) | eval-02 | 66 | 62 | 3 | 884 | 0.516 | 0.957 (66/69) [0.880, 0.985] | 0.670 | 0.066 (62/946) [0.051, 0.083] | 0.829 (6) | 0 (0.0% of 973 decided) |
| gemini-3.8-flash (re-run rows) | pooled | 132 | 149 | 7 | 1748 | 0.470 | 0.950 (132/139) [0.900, 0.975] | 0.629 | 0.079 (149/1897) [0.067, 0.092] | 0.798 (6) | 0 (0.0% of 1949 decided) |

### S2 — Recall per class, after the filter (as T2)

| class | capture | gemini-3.8-flash | gemini-3.8-flash (re-run rows) |
|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | eval-02 | 0.750 (12/16) [0.505, 0.898] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | pooled | 0.844 (27/32) [0.682, 0.931] | 0.938 (30/32) [0.799, 0.983] |
| SSH_BRUTEFORCE | eval-01 | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | eval-02 | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | pooled | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] |

### S3 — FPR per source, after the filter (as T3)

| source | capture | gemini-3.8-flash | gemini-3.8-flash (re-run rows) |
|---|---|---|---|
| client 192.168.56.40 | eval-01 | 0.163 (74/453) [0.132, 0.200] | 0.188 (85/453) [0.154, 0.226] |
| client 192.168.56.40 | eval-02 | 0.126 (57/452) [0.099, 0.160] | 0.135 (61/452) [0.107, 0.170] |
| client 192.168.56.40 | pooled | 0.145 (131/905) [0.123, 0.169] | 0.161 (146/905) [0.139, 0.187] |
| Victim 192.168.56.20 (replies) | eval-01 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | eval-02 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] |
| Victim 192.168.56.20 (replies) | pooled | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] |
| attacker 192.168.56.10 outside episodes | eval-01 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] |
| attacker 192.168.56.10 outside episodes | eval-02 | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] |
| attacker 192.168.56.10 outside episodes | pooled | 1.000 (3/3) [0.439, 1.000] | 1.000 (3/3) [0.439, 1.000] |
| all BENIGN windows | eval-01 | 0.080 (76/951) [0.064, 0.099] | 0.091 (87/951) [0.075, 0.111] |
| all BENIGN windows | eval-02 | 0.061 (58/946) [0.048, 0.078] | 0.066 (62/946) [0.051, 0.083] |
| all BENIGN windows | pooled | 0.071 (134/1897) [0.060, 0.083] | 0.079 (149/1897) [0.067, 0.092] |

### S4 — The re-run rows by true label and re-run answer

Answer = the re-run's label; counted = the prediction after the evaluation filter, as in S1-S3.

| capture | true label | rows | answer BENIGN | answer HTTP_FLOOD | answer SSH_BRUTEFORCE | still unparsed |
|---|---|---|---|---|---|---|
| eval-01 | BENIGN | 76 | 65 | 4 | 7 | 0 |
| eval-02 | BENIGN | 82 | 78 | 2 | 2 | 0 |
| eval-02 | HTTP_FLOOD | 3 | 0 | 3 | 0 | 0 |
| pooled | BENIGN | 158 | 143 | 6 | 9 | 0 |
| pooled | HTTP_FLOOD | 3 | 0 | 3 | 0 | 0 |

Re-run rows answered as an attack: 18 of 161.

| capture | ts | src_ip | true label | answer | counted after the filter | outcome |
|---|---|---|---|---|---|---|
| eval-01 | 2026-10-17T11:37:44Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-01 | 2026-10-17T11:37:46Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-01 | 2026-10-17T11:37:48Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-01 | 2026-10-17T11:37:56Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:40:54Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:43:24Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:46:10Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:46:40Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-01 | 2026-10-17T11:48:40Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:50:58Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-01 | 2026-10-17T11:51:12Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-02 | 2026-10-18T00:10:34Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-02 | 2026-10-18T00:11:52Z | 192.168.56.40 | BENIGN | HTTP_FLOOD | HTTP_FLOOD | FP |
| eval-02 | 2026-10-18T00:14:16Z | 192.168.56.10 | HTTP_FLOOD | HTTP_FLOOD | HTTP_FLOOD | TP, class right |
| eval-02 | 2026-10-18T00:14:16Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |
| eval-02 | 2026-10-18T00:14:36Z | 192.168.56.10 | HTTP_FLOOD | HTTP_FLOOD | HTTP_FLOOD | TP, class right |
| eval-02 | 2026-10-18T00:14:42Z | 192.168.56.10 | HTTP_FLOOD | HTTP_FLOOD | HTTP_FLOOD | TP, class right |
| eval-02 | 2026-10-18T00:19:48Z | 192.168.56.40 | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | FP |

Cost of the re-run alone (not in T5):

| capture | calls | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | wall-clock (h:mm:ss) | cost USD |
|---|---|---|---|---|---|---|---|---|
| eval-01 | 76 | 8383 | 17720 | 2690.7 | 42.1 | 871.6 | 0:11:21 | 0.41 |
| eval-02 | 85 | 9011 | 14685 | 2689.3 | 42.6 | 912.1 | 0:13:08 | 0.47 |
| pooled | 161 | 8628 | 14685 | 2690.0 | 42.4 | 893.0 | 0:24:29 | 0.89 |

## Suricata signatures and their class (E5)

Every row lists all its signatures. In a row that excludes engine/decoder events (signature starting with "SURICATA ") they are counted here but never mapped to a window (spec E5 amendment of 2026-10-21). Windows = distinct windows the signature's alerts were mapped to, before the filter.

### suricata (engine events excluded)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-01 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1192 | 0 |
| eval-01 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 105 | 100 |
| eval-01 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-01 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-01 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-01 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |
| eval-02 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1449 | 0 |
| eval-02 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 104 | 99 |
| eval-02 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-02 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-02 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-02 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

### suricata-all-alerts (all alerts)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-01 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | ATTACK_OTHER | 1192 | 133 |
| eval-01 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 105 | 100 |
| eval-01 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-01 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-01 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-01 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |
| eval-02 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | ATTACK_OTHER | 1449 | 119 |
| eval-02 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 104 | 99 |
| eval-02 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-02 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-02 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-02 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

### suricata-home24 (all alerts)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-01 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | ATTACK_OTHER | 1192 | 133 |
| eval-01 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |
| eval-02 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | ATTACK_OTHER | 1449 | 119 |
| eval-02 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

### suricata-tuned (engine events excluded)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-01 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1192 | 0 |
| eval-01 | LOCAL PORT_SCAN - port scan, 20 closed-port RST-ACK replies within 2 s to one destination |  | PORT_SCAN | 148 | 2 |
| eval-01 | LOCAL ICMP_FLOOD - ICMP flood, 200 ICMP packets within 2 s from one source |  | ICMP_FLOOD | 130 | 22 |
| eval-01 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 105 | 100 |
| eval-01 | LOCAL SYN_FLOOD - SYN flood, 200 SYN within 2 s from one source |  | SYN_FLOOD | 70 | 13 |
| eval-01 | LOCAL UDP_FLOOD - UDP flood, 400 UDP packets within 2 s from one source |  | UDP_FLOOD | 60 | 11 |
| eval-01 | LOCAL HTTP_FLOOD - HTTP flood, 156 requests within 2 s from one source |  | HTTP_FLOOD | 30 | 15 |
| eval-01 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-01 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-01 | LOCAL SSH_BRUTEFORCE - SSH brute force, 9 connections to 22 within 60 s from one source |  | SSH_BRUTEFORCE | 5 | 2 |
| eval-01 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-01 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |
| eval-02 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1449 | 0 |
| eval-02 | LOCAL ICMP_FLOOD - ICMP flood, 200 ICMP packets within 2 s from one source |  | ICMP_FLOOD | 154 | 22 |
| eval-02 | LOCAL PORT_SCAN - port scan, 20 closed-port RST-ACK replies within 2 s to one destination |  | PORT_SCAN | 149 | 2 |
| eval-02 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 104 | 99 |
| eval-02 | LOCAL SYN_FLOOD - SYN flood, 200 SYN within 2 s from one source |  | SYN_FLOOD | 98 | 28 |
| eval-02 | LOCAL UDP_FLOOD - UDP flood, 400 UDP packets within 2 s from one source |  | UDP_FLOOD | 60 | 11 |
| eval-02 | LOCAL HTTP_FLOOD - HTTP flood, 156 requests within 2 s from one source |  | HTTP_FLOOD | 30 | 15 |
| eval-02 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-02 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 7 | 7 |
| eval-02 | LOCAL SSH_BRUTEFORCE - SSH brute force, 9 connections to 22 within 60 s from one source |  | SSH_BRUTEFORCE | 5 | 2 |
| eval-02 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 1 | 1 |
| eval-02 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

## Detail per detector (E3.1, after the filter)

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

### gemma3:1b, eval-01

Windows: 1021 | accuracy (secondary): 0.054 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.790 | 0.052 | 0.097 |
| PORT_SCAN | 3 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | 0.004 | 0.062 | 0.008 |
| SSH_BRUTEFORCE | 18 | 0.007 | 0.278 | 0.013 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 49 | 0 | 0 | 0 | 0 | 204 | 698 |
| PORT_SCAN | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 5 | 6 |
| UDP_FLOOD | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 10 | 1 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 1 | 15 |
| SSH_BRUTEFORCE | 12 | 0 | 0 | 0 | 0 | 1 | 5 |

### gemma3:1b, eval-02

Windows: 1015 | accuracy (secondary): 0.052 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.767 | 0.049 | 0.091 |
| PORT_SCAN | 2 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | 0.016 | 0.188 | 0.030 |
| SSH_BRUTEFORCE | 18 | 0.005 | 0.222 | 0.010 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 46 | 0 | 0 | 0 | 0 | 160 | 740 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| UDP_FLOOD | 1 | 0 | 0 | 0 | 0 | 10 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 3 | 13 |
| SSH_BRUTEFORCE | 13 | 0 | 0 | 0 | 0 | 1 | 4 |

### gemma3:1b, pooled

Windows: 2036 | accuracy (secondary): 0.053 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.779 | 0.050 | 0.094 |
| PORT_SCAN | 5 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 22 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 32 | 0.010 | 0.125 | 0.018 |
| SSH_BRUTEFORCE | 36 | 0.006 | 0.250 | 0.012 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 95 | 0 | 0 | 0 | 0 | 364 | 1438 |
| PORT_SCAN | 1 | 0 | 0 | 0 | 0 | 1 | 3 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 5 | 17 |
| UDP_FLOOD | 1 | 0 | 0 | 0 | 0 | 21 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 21 | 1 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 4 | 28 |
| SSH_BRUTEFORCE | 25 | 0 | 0 | 0 | 0 | 2 | 9 |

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

### suricata, eval-01

Windows: 1021 | accuracy (secondary): 0.833 | windows with >1 alert: 15

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.932 | 0.893 | 0.912 |
| PORT_SCAN | 3 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 849 | 0 | 0 | 0 | 0 | 0 | 6 | 96 |
| PORT_SCAN | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 16 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata, eval-02

Windows: 1015 | accuracy (secondary): 0.837 | windows with >1 alert: 18

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.933 | 0.897 | 0.915 |
| PORT_SCAN | 2 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 849 | 0 | 0 | 0 | 0 | 0 | 5 | 92 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 16 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata, pooled

Windows: 2036 | accuracy (secondary): 0.835 | windows with >1 alert: 33

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.932 | 0.895 | 0.913 |
| PORT_SCAN | 5 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 22 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 32 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 36 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 1698 | 0 | 0 | 0 | 0 | 0 | 11 | 188 |
| PORT_SCAN | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| SYN_FLOOD | 20 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| UDP_FLOOD | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| ICMP_FLOOD | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| HTTP_FLOOD | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SSH_BRUTEFORCE | 32 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-all-alerts, eval-01

Windows: 1021 | accuracy (secondary): 0.788 | windows with >1 alert: 51

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.951 | 0.845 | 0.895 |
| PORT_SCAN | 3 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 804 | 0 | 0 | 0 | 0 | 0 | 6 | 141 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 16 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-all-alerts, eval-02

Windows: 1015 | accuracy (secondary): 0.802 | windows with >1 alert: 54

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.952 | 0.859 | 0.903 |
| PORT_SCAN | 2 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 813 | 0 | 0 | 0 | 0 | 0 | 5 | 128 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 10 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 16 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-all-alerts, pooled

Windows: 2036 | accuracy (secondary): 0.795 | windows with >1 alert: 105

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.952 | 0.852 | 0.899 |
| PORT_SCAN | 5 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 22 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 32 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 36 | 0.143 | 0.056 | 0.080 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 1617 | 0 | 0 | 0 | 0 | 0 | 11 | 269 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 21 |
| UDP_FLOOD | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 22 |
| HTTP_FLOOD | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SSH_BRUTEFORCE | 32 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-home24, eval-01

Windows: 1021 | accuracy (secondary): 0.873 | windows with >1 alert: 22

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.955 | 0.937 | 0.946 |
| PORT_SCAN | 3 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | n/a | 0.000 | 0.000 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 891 | 0 | 0 | 0 | 0 | 0 | 0 | 60 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-home24, eval-02

Windows: 1015 | accuracy (secondary): 0.883 | windows with >1 alert: 23

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.955 | 0.947 | 0.951 |
| PORT_SCAN | 2 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 11 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | n/a | 0.000 | 0.000 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 896 | 0 | 0 | 0 | 0 | 0 | 0 | 50 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| HTTP_FLOOD | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-home24, pooled

Windows: 2036 | accuracy (secondary): 0.878 | windows with >1 alert: 45

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.955 | 0.942 | 0.949 |
| PORT_SCAN | 5 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 22 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 22 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 32 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 36 | n/a | 0.000 | 0.000 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 1787 | 0 | 0 | 0 | 0 | 0 | 0 | 110 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| SYN_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 22 |
| UDP_FLOOD | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 22 |
| HTTP_FLOOD | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SSH_BRUTEFORCE | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-tuned, eval-01

Windows: 1021 | accuracy (secondary): 0.883 | windows with >1 alert: 65

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.983 | 0.893 | 0.936 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 1.000 | 0.938 | 0.968 |
| SSH_BRUTEFORCE | 18 | 0.333 | 0.167 | 0.222 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 849 | 0 | 0 | 0 | 0 | 0 | 6 | 96 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 15 | 0 | 1 |
| SSH_BRUTEFORCE | 14 | 0 | 0 | 0 | 0 | 0 | 3 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-tuned, eval-02

Windows: 1015 | accuracy (secondary): 0.874 | windows with >1 alert: 67

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 946 | 0.984 | 0.897 | 0.939 |
| PORT_SCAN | 2 | 1.000 | 1.000 | 1.000 |
| SYN_FLOOD | 11 | 0.423 | 1.000 | 0.595 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 18 | 0.375 | 0.167 | 0.231 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 849 | 0 | 0 | 0 | 0 | 0 | 5 | 92 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 15 | 0 | 0 | 0 | 0 | 1 |
| SSH_BRUTEFORCE | 14 | 0 | 0 | 0 | 0 | 0 | 3 | 1 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-tuned, pooled

Windows: 2036 | accuracy (secondary): 0.879 | windows with >1 alert: 132

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 1897 | 0.983 | 0.895 | 0.937 |
| PORT_SCAN | 5 | 1.000 | 0.800 | 0.889 |
| SYN_FLOOD | 22 | 0.595 | 1.000 | 0.746 |
| UDP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 22 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 32 | 1.000 | 0.469 | 0.638 |
| SSH_BRUTEFORCE | 36 | 0.353 | 0.167 | 0.226 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 1698 | 0 | 0 | 0 | 0 | 0 | 11 | 188 |
| PORT_SCAN | 1 | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 22 | 0 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 22 | 0 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 22 | 0 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 15 | 0 | 0 | 15 | 0 | 2 |
| SSH_BRUTEFORCE | 28 | 0 | 0 | 0 | 0 | 0 | 6 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |


## E6 — Explainability of the LLM `reason` (spec E6, B4)

Generated by `python -m ptyxiaki.eval.explain report` from `experiments/explainability/rating-sheet.xlsx` (grades), `experiments/explainability/key.csv` (key) and `experiments/explainability/auto-check.csv` (automatic check). Rules: spec E6, "E6 details" and "Report (B4)"; rating guide `docs/specs/e6-rating-guide.md`. Grades: C (Σ) correct, P (Μ) partial, H (Ε) hallucinated or wrong. The H rule as clarified at R016: H only when the record contradicts the explanation, not for calling a true value "many". Each cell: share (count/rated) [95% Wilson interval].

### E6.1 — Grades per model and outcome

| model | outcome | rated | C (Σ) | P (Μ) | H (Ε) |
|---|---|---|---|---|---|
| gemma3:4b | TP | 30 | 0.933 (28/30) [0.787, 0.982] | 0.067 (2/30) [0.018, 0.213] | 0.000 (0/30) [0.000, 0.114] |
| gemma3:4b | FP | 40 | 0.350 (14/40) [0.221, 0.505] | 0.050 (2/40) [0.014, 0.165] | 0.600 (24/40) [0.446, 0.737] |
| gemma3:4b | FN | 11 | 0.455 (5/11) [0.213, 0.720] | 0.000 (0/11) [0.000, 0.259] | 0.545 (6/11) [0.280, 0.787] |
| gemma3:4b | all rated (sample mix) | 81 | 0.580 (47/81) [0.472, 0.682] | 0.049 (4/81) [0.019, 0.120] | 0.370 (30/81) [0.273, 0.479] |
| gemini-3.8-flash | TP | 30 | 0.833 (25/30) [0.664, 0.927] | 0.133 (4/30) [0.053, 0.297] | 0.033 (1/30) [0.006, 0.167] |
| gemini-3.8-flash | FP | 40 | 0.725 (29/40) [0.572, 0.839] | 0.150 (6/40) [0.071, 0.291] | 0.125 (5/40) [0.055, 0.261] |
| gemini-3.8-flash | FN | 7 | 0.857 (6/7) [0.487, 0.974] | 0.143 (1/7) [0.026, 0.513] | 0.000 (0/7) [0.000, 0.354] |
| gemini-3.8-flash | all rated (sample mix) | 77 | 0.779 (60/77) [0.675, 0.857] | 0.143 (11/77) [0.082, 0.238] | 0.078 (6/77) [0.036, 0.160] |

The `all` rows are the sample's mix (all FN, FP capped at 40, 30 random TP), not an estimate over every reason of the model.

### E6.2 — Comments

8 of 158 rated rows have a comment. Identical comments (spaces, final full stop and case aside) are counted together; the text is the first spelling, verbatim.

| comment | count | grades | models | outcomes | ids |
|---|---|---|---|---|---|
| UDP FLOOD | 3 | H 3 | gemma3:4b 3 | FN 3 | R021, R046, R053 |
| PORT SCAN | 2 | H 2 | gemma3:4b 2 | FP 2 | R054, R062 |
| αγνοεί UDP | 1 | H 1 | gemma3:4b 1 | FN 1 | R005 |
| ΑΠΑΝΤΗΣΕΙΣ VICITM | 1 | H 1 | gemma3:4b 1 | FP 1 | R009 |
| PORT 80 ΕΠΙΘΕΣΗ | 1 | H 1 | gemini-3.8-flash 1 | FP 1 | R013 |

### E6.3 — Automatic check, next to the grades

Every parsed reason of the two runs, all outcomes (spec "Automatic check, scope"). A reason is flagged for a number or field name that is not in its record, within the rounding tolerance. Parse failures have no reason and are counted apart.

| model | outcome | reasons checked | wrong number | wrong field | either | parse failures (no reason) |
|---|---|---|---|---|---|---|
| gemma3:4b | TP | 128 | 0.000 (0/128) [0.000, 0.029] | 0.000 (0/128) [0.000, 0.029] | 0.000 (0/128) [0.000, 0.029] | 0 |
| gemma3:4b | FP | 1536 | 0.004 (6/1536) [0.002, 0.008] | 0.000 (0/1536) [0.000, 0.002] | 0.004 (6/1536) [0.002, 0.008] | 0 |
| gemma3:4b | FN | 11 | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] | 0 |
| gemma3:4b | TN | 274 | 0.000 (0/274) [0.000, 0.014] | 0.000 (0/274) [0.000, 0.014] | 0.000 (0/274) [0.000, 0.014] | 0 |
| gemma3:4b | all | 1949 | 0.003 (6/1949) [0.001, 0.007] | 0.000 (0/1949) [0.000, 0.002] | 0.003 (6/1949) [0.001, 0.007] | 0 |
| gemini-3.8-flash | TP | 129 | 0.000 (0/129) [0.000, 0.029] | 0.000 (0/129) [0.000, 0.029] | 0.000 (0/129) [0.000, 0.029] | 0 |
| gemini-3.8-flash | FP | 134 | 0.000 (0/134) [0.000, 0.028] | 0.000 (0/134) [0.000, 0.028] | 0.000 (0/134) [0.000, 0.028] | 0 |
| gemini-3.8-flash | FN | 7 | 0.000 (0/7) [0.000, 0.354] | 0.000 (0/7) [0.000, 0.354] | 0.000 (0/7) [0.000, 0.354] | 3 |
| gemini-3.8-flash | TN | 1518 | 0.000 (0/1518) [0.000, 0.003] | 0.000 (0/1518) [0.000, 0.003] | 0.000 (0/1518) [0.000, 0.003] | 158 |
| gemini-3.8-flash | all | 1788 | 0.000 (0/1788) [0.000, 0.002] | 0.000 (0/1788) [0.000, 0.002] | 0.000 (0/1788) [0.000, 0.002] | 161 |

In the rating sample, rows the check flagged (wrong number or field), per grade:

| model | C (Σ) | P (Μ) | H (Ε) |
|---|---|---|---|
| gemma3:4b | 0/47 | 0/4 | 0/30 |
| gemini-3.8-flash | 0/60 | 0/11 | 0/6 |

### E6.4 — Examples, quoted verbatim

Drawn with `random.Random(20261020)` from the rows in id order: one H and one P per model, then one C (spec "Report (B4)"). The record is the one the rater saw.

**R139** · gemma3:4b · FP · true label BENIGN · model label SYN_FLOOD · grade H (Ε)

- record: `packet_count: 284; packet_rate: 142.0; window_seconds: 2.0; syn_count: 71; ack_count: 284; syn_ack_ratio: 0.25; unique_ports: 71; conns_per_ip: 71; protocol_counts: tcp 284, udp 0, icmp 0; new_conns: 0; new_conns_per_port: —; completed_conns_per_port: —; http_requests: 0; recent_horizon_seconds: 60.0; recent_new_conns_per_port: —; recent_completed_conns_per_port: —`
- reason: "syn_count 71, ack_count 284, syn_ack_ratio 0.25: many SYN packets without corresponding ACK replies."

**R119** · gemma3:4b · TP · true label SYN_FLOOD · model label SYN_FLOOD · grade P (Μ)

- record: `packet_count: 3008; packet_rate: 1504.0; window_seconds: 2.0; syn_count: 1488; ack_count: 32; syn_ack_ratio: 46.5; unique_ports: 2; conns_per_ip: 2; protocol_counts: tcp 3008, udp 0, icmp 0; new_conns: 1488; new_conns_per_port: 22:1488; completed_conns_per_port: —; http_requests: 0; recent_horizon_seconds: 60.0; recent_new_conns_per_port: 22:7939; recent_completed_conns_per_port: —`
- reason: "syn_count 1488, unique_ports 2, ack_count 32: many SYNs without ACK."

**R099** · gemini-3.8-flash · TP · true label SYN_FLOOD · model label SYN_FLOOD · grade H (Ε)

- record: `packet_count: 2980; packet_rate: 1490.0; window_seconds: 2.0; syn_count: 1474; ack_count: 31; syn_ack_ratio: 47.548; unique_ports: 2; conns_per_ip: 2; protocol_counts: tcp 2980, udp 0, icmp 0; new_conns: 1474; new_conns_per_port: 22:1474; completed_conns_per_port: —; http_requests: 0; recent_horizon_seconds: 60.0; recent_new_conns_per_port: 22:2065; recent_completed_conns_per_port: —`
- reason: "syn_count 1474 to port 22 with 0 completed connections: SYN flood targeting SSH."

**R102** · gemini-3.8-flash · TP · true label SSH_BRUTEFORCE · model label SSH_BRUTEFORCE · grade P (Μ)

- record: `packet_count: 54; packet_rate: 27.0; window_seconds: 2.0; syn_count: 5; ack_count: 49; syn_ack_ratio: 0.102; unique_ports: 2; conns_per_ip: 2; protocol_counts: tcp 54, udp 0, icmp 0; new_conns: 5; new_conns_per_port: 22:5; completed_conns_per_port: 22:5; http_requests: 0; recent_horizon_seconds: 60.0; recent_new_conns_per_port: 22:5; recent_completed_conns_per_port: 22:5`
- reason: "completed_conns_per_port on port 22 is 5 in 2s with recent count 5: rapid SSH connections."

**R156** · gemma3:4b · TP · true label ICMP_FLOOD · model label ICMP_FLOOD · grade C (Σ)

- record: `packet_count: 1665; packet_rate: 832.5; window_seconds: 2.0; syn_count: 0; ack_count: 27; syn_ack_ratio: 0.0; unique_ports: 1; conns_per_ip: 1; protocol_counts: tcp 27, udp 0, icmp 1638; new_conns: 0; new_conns_per_port: —; completed_conns_per_port: —; http_requests: 0; recent_horizon_seconds: 60.0; recent_new_conns_per_port: —; recent_completed_conns_per_port: —`
- reason: "protocol_counts icmp 1638 at packet_rate 832.5: an ICMP stream."

## E7 — Live demonstration (spec E7, B5; not a metric)

Written by hand from `experiments/llm/e7-live-demo-note.md`, not by `compare` or `explain`: `compare` rewrites the whole summary, so after it re-add this section and the next one from that note. Added in summary v1.2. These numbers are a demonstration of the live path, not detection metrics; none of them enters T1-T5.

Run 2026-10-25, Defender on `08beae0`: SSH brute force t4 and HTTP flood from `.10` against the Victim, background traffic from the Client `.40`, live gemma3:4b (prompt `ecb3d765b246`) with `--mitigate dry-run`; the rules replayed the same capture afterwards. Capture 0 kernel drops; PCAP SHA-256 `fac6980d9efa537766229aa322bffdb9ff9d1b4de2f31bf278d5647fe6f4852d` (kept on the Defender).

| | SSH_BRUTEFORCE t4 | HTTP_FLOOD |
|---|---|---|
| attack start (manifest `t_start`) | 21:31:35 (traffic from ≈ 21:31:45: hydra waited 10 s on an old `hydra.restore`) | 21:33:35 |
| 1st rules alert (`window_end`) | 21:32:10 | 21:33:38 |
| 1st LLM alert for `.10`: `window_end` / output (wall clock) | 21:31:48 / 21:34:44.7 | none |

| LLM live (gemma3:4b) | value |
|---|---|
| records / decisions / queue dropped / skipped (whitelist) | 294 / 123 / 161 / 10 |
| queue wait p50 / p95 | 208.0 s / 280.1 s |
| inference p50 / p95 | 4.4 s / 4.9 s |
| IPs that would be blocked (dry-run) | LLM 2: `.40` (benign Client, the first block of the run) and `.10`; rules 1: `.10` |
| false positives per source (alerts) | LLM: `.40` 49, `.20` 39 (refused by the never-block guard), `.10` 0; rules: 0 |

## Acceptance (3B), status at the merge

- B1: all runs complete by E2 and committed (the E2 column of "Inputs").
- B2: this file, T1-T5 from `python -m ptyxiaki.eval compare`.
- B3: section "Suricata signatures and their class (E5)" (mapping table); Suricata 8.0.3 in `experiments/suricata/eval-0N/*/run.txt`, the ET Open ruleset SHA-256 in the spec (E5b).
- B4: section "E6".
- B5: section "E7" and `experiments/llm/e7-live-demo-note.md`.
- B6: material ready; the thesis text (§8.4, §8.5, §9) is written in the thesis-writing phase.
