# Phase 4A evaluation summary: eval-03, the blind test (spec A6, run list step 11)

Generated 2026-11-01T19:51:45Z by `python -m ptyxiaki.eval compare-eval03`, code `da25de2ef8f0cf77aa104a8767f6e40b9354b9ac`.

**Test set (spec H9).** eval-03 is the only blind test, pre-registered under the tag `prereg-eval-03` (H11): the detectors, the tables T1-T7 and the hypotheses were fixed before the capture. Every analysis that is not pre-registered is in the section "Post-hoc".

Conventions: as in the 3B and dev summaries (`ptyxiaki.eval.compare`): headline after the shared evaluation filter, `rate (hits/total) [95% Wilson interval]`, any attack class on an attack window is a binary TP. One capture, so there is no pooled row.

- Zones: `config/hybrid-zones.json`, SHA-256 `81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc` (frozen 2026-10-26).
- `hybrid <model>` = H1b, the main hybrid (zone consistency, spec H1b): the real hybrid run (H7, run list steps 4 and 7). `hybrid <model> H1 (ablation)` = the original H1 from the same file (`alerts` + `rejected_alerts`).
- `gemma3:4b` / `gemini-3.8-flash` = LLM-only (steps 5 and 10). The Gemini LLM-only run reuses the hybrid run's answers on the CONFIRM / ESCALATE windows (H13 amendment of 2026-10-28), so on those windows the two are the same by construction and differ only on the CLEAR windows.
- `rules-low (H8)` = the rules with thresholds `ssh_bruteforce` min_attempts 3, `http_flood` min_http_rate 45 (the ESCALATE bounds), no LLM.
- `suricata` = Suricata default (ET Open, HOME_NET [192.168.56.20], engine events excluded); `suricata-tuned` = ET Open + `local.rules` (E5b). Step 6.
- Gemini: `maxOutputTokens` 2048 (H12), one setting different from eval-01/02.

## Inputs

| detector | capture | input | SHA-256 | model / options | E2 |
|---|---|---|---|---|---|
| labels | eval-03 | `data/evaluation/eval-03.labelled.jsonl` | `fdb261da0851` | 1125 records, 12 episodes | – |
| gemma3:4b | eval-03 | `experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl` | `a4599795a95d` | gemma3:4b, prompt `ecb3d765b246`, temperature 0, seed 42, num_ctx 8192, num_predict 96 | pass: 1125/1125 rows, decided 1067, skipped 58, parse failures 0, transient 0, http_400 0, runs 1 |
| gemini-3.8-flash | eval-03 | `experiments/llm/eval/eval-03.gemini.gemini-3.8-flash.predictions.jsonl` | `64ae65a79f73` | gemini-3.8-flash, prompt `ecb3d765b246`, temperature 0, seed 42, max_output_tokens 2048, thinking_config {'thinkingLevel': 'low'} | pass: 1125/1125 rows, decided 1067, skipped 58, parse failures 0, transient 0, http_400 0, runs 1 |
| rules | eval-03 | in-process `run_rules` | – | cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| rules-low (H8) | eval-03 | in-process `run_rules` | – | thresholds `http_flood` min_http_rate 45, `ssh_bruteforce` min_attempts 3, otherwise as `rules` | – |
| hybrid gemma3:4b | eval-03 | `experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl` | `4d891e12b4d1` | hybrid run, ollama `gemma3:4b`, prompt `ecb3d765b246`; zones `81cb65316363` | pass: E2, frozen zones, the same routes and CLEAR rows as the router and rules now |
| hybrid gemma3:4b H1 (ablation) | eval-03 | `experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl` | `4d891e12b4d1` | hybrid run, ollama `gemma3:4b`, prompt `ecb3d765b246`; zones `81cb65316363` | pass: E2, frozen zones, the same routes and CLEAR rows as the router and rules now |
| hybrid gemini-3.8-flash | eval-03 | `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `2f03c4e8f75c` | hybrid run, gemini `gemini-3.8-flash`, prompt `ecb3d765b246`; zones `81cb65316363` | pass: E2, frozen zones, the same routes and CLEAR rows as the router and rules now |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` | `2f03c4e8f75c` | hybrid run, gemini `gemini-3.8-flash`, prompt `ecb3d765b246`; zones `81cb65316363` | pass: E2, frozen zones, the same routes and CLEAR rows as the router and rules now |
| suricata | eval-03 | `experiments/suricata/eval-03/home20/eve-alerts.json.gz` | `593fe11750dc` | engine events excluded | |
| suricata-tuned | eval-03 | `experiments/suricata/eval-03/tuned/eve-alerts.json.gz` | `aee273234181` | engine events excluded | |

- `hybrid gemma3:4b`: `detect.hybrid check` pass (E2, frozen zones, the same routes and CLEAR rows as the router and rules now); 1125 rows, 474 sent to the LLM, 0 parse failures, 0 truncated, 52 answers rejected by H1b (`rejected_inconsistent`).
- `hybrid gemini-3.8-flash`: `detect.hybrid check` pass (E2, frozen zones, the same routes and CLEAR rows as the router and rules now); 1125 rows, 474 sent to the LLM, 0 parse failures, 0 truncated, 1 answers rejected by H1b (`rejected_inconsistent`).

## T1 — Binary (attack vs BENIGN), after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-03 | 78 | 3 | 70 | 974 | 0.963 | 0.527 (78/148) [0.447, 0.606] | 0.681 | 0.003 (3/977) [0.001, 0.009] | 0.791 (6) | – |
| rules-low (H8) | eval-03 | 136 | 394 | 12 | 583 | 0.257 | 0.919 (136/148) [0.864, 0.953] | 0.401 | 0.403 (394/977) [0.373, 0.434] | 0.723 (6) | – |
| gemma3:4b | eval-03 | 143 | 629 | 5 | 348 | 0.185 | 0.966 (143/148) [0.923, 0.985] | 0.311 | 0.644 (629/977) [0.613, 0.673] | 0.568 (6) | 0 (0.0% of 1067 decided) |
| gemini-3.8-flash | eval-03 | 138 | 72 | 10 | 905 | 0.657 | 0.932 (138/148) [0.880, 0.963] | 0.771 | 0.074 (72/977) [0.059, 0.092] | 0.860 (6) | 0 (0.0% of 1067 decided) |
| hybrid gemma3:4b | eval-03 | 136 | 191 | 12 | 786 | 0.416 | 0.919 (136/148) [0.864, 0.953] | 0.573 | 0.195 (191/977) [0.172, 0.222] | 0.801 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-03 | 136 | 243 | 12 | 734 | 0.359 | 0.919 (136/148) [0.864, 0.953] | 0.516 | 0.249 (243/977) [0.223, 0.277] | 0.784 (6) | – |
| hybrid gemini-3.8-flash | eval-03 | 136 | 66 | 12 | 911 | 0.673 | 0.919 (136/148) [0.864, 0.953] | 0.777 | 0.068 (66/977) [0.053, 0.085] | 0.855 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | 136 | 67 | 12 | 910 | 0.670 | 0.919 (136/148) [0.864, 0.953] | 0.775 | 0.069 (67/977) [0.054, 0.086] | 0.854 (6) | – |
| suricata | eval-03 | 15 | 102 | 133 | 875 | 0.128 | 0.101 (15/148) [0.062, 0.160] | 0.113 | 0.104 (102/977) [0.087, 0.125] | 0.015 (6) | – |
| suricata-tuned | eval-03 | 78 | 106 | 70 | 871 | 0.424 | 0.527 (78/148) [0.447, 0.606] | 0.470 | 0.108 (106/977) [0.091, 0.130] | 0.757 (6) | – |

The parse-failure column is for the LLM-only rows; for the hybrid rows see the Inputs lines and T5.

### T1u — Binary, unfiltered

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-03 | 78 | 453 | 70 | 524 | 0.147 | 0.527 (78/148) [0.447, 0.606] | 0.230 | 0.464 (453/977) [0.433, 0.495] | 0.659 (6) | – |
| rules-low (H8) | eval-03 | 136 | 857 | 12 | 120 | 0.137 | 0.919 (136/148) [0.864, 0.953] | 0.238 | 0.877 (857/977) [0.855, 0.896] | 0.589 (6) | – |
| gemma3:4b | eval-03 | 143 | 747 | 5 | 230 | 0.161 | 0.966 (143/148) [0.923, 0.985] | 0.276 | 0.765 (747/977) [0.737, 0.790] | 0.411 (6) | 0 (0.0% of 1067 decided) |
| gemini-3.8-flash | eval-03 | 138 | 232 | 10 | 745 | 0.373 | 0.932 (138/148) [0.880, 0.963] | 0.533 | 0.237 (232/977) [0.212, 0.265] | 0.679 (6) | 0 (0.0% of 1067 decided) |
| hybrid gemma3:4b | eval-03 | 136 | 641 | 12 | 336 | 0.175 | 0.919 (136/148) [0.864, 0.953] | 0.294 | 0.656 (641/977) [0.626, 0.685] | 0.669 (6) | – |
| hybrid gemma3:4b H1 (ablation) | eval-03 | 136 | 693 | 12 | 284 | 0.164 | 0.919 (136/148) [0.864, 0.953] | 0.278 | 0.709 (693/977) [0.680, 0.737] | 0.652 (6) | – |
| hybrid gemini-3.8-flash | eval-03 | 136 | 516 | 12 | 461 | 0.209 | 0.919 (136/148) [0.864, 0.953] | 0.340 | 0.528 (516/977) [0.497, 0.559] | 0.723 (6) | – |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | 136 | 517 | 12 | 460 | 0.208 | 0.919 (136/148) [0.864, 0.953] | 0.340 | 0.529 (517/977) [0.498, 0.560] | 0.723 (6) | – |
| suricata | eval-03 | 15 | 102 | 133 | 875 | 0.128 | 0.101 (15/148) [0.062, 0.160] | 0.113 | 0.104 (102/977) [0.087, 0.125] | 0.015 (6) | – |
| suricata-tuned | eval-03 | 78 | 117 | 70 | 860 | 0.400 | 0.527 (78/148) [0.447, 0.606] | 0.455 | 0.120 (117/977) [0.101, 0.142] | 0.702 (6) | – |

## T2 — Recall per class, after the filter

Known issue K13: in the LLM-only rows the UDP / ICMP windows of part S still carry the port-80 memory of the HTTP flood 200 before them; the binary result is not affected.

| class | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|
| PORT_SCAN | eval-03 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] |
| SYN_FLOOD | eval-03 | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 0.200 (2/10) [0.057, 0.510] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 0.000 (0/10) [0.000, 0.278] | 1.000 (10/10) [0.722, 1.000] |
| UDP_FLOOD | eval-03 | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] | 0.727 (8/11) [0.434, 0.903] | 1.000 (11/11) [0.741, 1.000] | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] | 0.000 (0/11) [0.000, 0.259] | 0.909 (10/11) [0.623, 0.984] |
| ICMP_FLOOD | eval-03 | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 0.800 (8/10) [0.490, 0.943] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 1.000 (10/10) [0.722, 1.000] | 0.000 (0/10) [0.000, 0.278] | 1.000 (10/10) [0.722, 1.000] |
| HTTP_FLOOD | eval-03 | 0.596 (34/57) [0.467, 0.714] | 0.947 (54/57) [0.856, 0.982] | 1.000 (57/57) [0.937, 1.000] | 0.965 (55/57) [0.881, 0.990] | 0.947 (54/57) [0.856, 0.982] | 0.947 (54/57) [0.856, 0.982] | 0.947 (54/57) [0.856, 0.982] | 0.947 (54/57) [0.856, 0.982] | 0.000 (0/57) [0.000, 0.063] | 0.596 (34/57) [0.467, 0.714] |
| SSH_BRUTEFORCE | eval-03 | 0.207 (12/58) [0.123, 0.328] | 0.862 (50/58) [0.751, 0.928] | 1.000 (58/58) [0.938, 1.000] | 0.862 (50/58) [0.751, 0.928] | 0.862 (50/58) [0.751, 0.928] | 0.862 (50/58) [0.751, 0.928] | 0.862 (50/58) [0.751, 0.928] | 0.862 (50/58) [0.751, 0.928] | 0.052 (3/58) [0.018, 0.141] | 0.086 (5/58) [0.037, 0.186] |

## T3 — FPR per source, after the filter

BENIGN windows that fired / BENIGN windows of that source. The attacker's row counts only its windows outside the episodes.

| source | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-03 | 0.000 (0/456) [0.000, 0.008] | 0.851 (388/456) [0.815, 0.881] | 0.647 (295/456) [0.602, 0.689] | 0.143 (65/456) [0.113, 0.178] | 0.406 (185/456) [0.362, 0.451] | 0.520 (237/456) [0.474, 0.565] | 0.132 (60/456) [0.104, 0.166] | 0.134 (61/456) [0.106, 0.168] | 0.224 (102/456) [0.188, 0.264] | 0.224 (102/456) [0.188, 0.264] |
| Victim 192.168.56.20 (replies) | eval-03 | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.716 (326/455) [0.673, 0.756] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] | 0.000 (0/455) [0.000, 0.008] |
| attacker 192.168.56.10 outside episodes | eval-03 | 0.375 (3/8) [0.137, 0.694] | 0.750 (6/8) [0.409, 0.929] | 1.000 (8/8) [0.676, 1.000] | 0.875 (7/8) [0.529, 0.978] | 0.750 (6/8) [0.409, 0.929] | 0.750 (6/8) [0.409, 0.929] | 0.750 (6/8) [0.409, 0.929] | 0.750 (6/8) [0.409, 0.929] | 0.000 (0/8) [0.000, 0.324] | 0.500 (4/8) [0.215, 0.785] |
| all BENIGN windows | eval-03 | 0.003 (3/977) [0.001, 0.009] | 0.403 (394/977) [0.373, 0.434] | 0.644 (629/977) [0.613, 0.673] | 0.074 (72/977) [0.059, 0.092] | 0.195 (191/977) [0.172, 0.222] | 0.249 (243/977) [0.223, 0.277] | 0.068 (66/977) [0.053, 0.085] | 0.069 (67/977) [0.054, 0.086] | 0.104 (102/977) [0.087, 0.125] | 0.108 (106/977) [0.091, 0.130] |

### T3c — False positives per source by the class they fired as, after the filter

| source | capture | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|
| client 192.168.56.40 | eval-03 | – | HTTP_FLOOD 209, SSH_BRUTEFORCE 179 | HTTP_FLOOD 258, SSH_BRUTEFORCE 37 | HTTP_FLOOD 36, SSH_BRUTEFORCE 29 | HTTP_FLOOD 162, SSH_BRUTEFORCE 23 | HTTP_FLOOD 205, SSH_BRUTEFORCE 32 | HTTP_FLOOD 31, SSH_BRUTEFORCE 29 | HTTP_FLOOD 32, SSH_BRUTEFORCE 29 | ATTACK_OTHER 95, SSH_BRUTEFORCE 7 | ATTACK_OTHER 95, SSH_BRUTEFORCE 7 |
| Victim 192.168.56.20 (replies) | eval-03 | – | – | SYN_FLOOD 326 | – | – | – | – | – | – | – |
| attacker 192.168.56.10 outside episodes | eval-03 | PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 | HTTP_FLOOD 3, PORT_SCAN 2, SSH_BRUTEFORCE 2, ICMP_FLOOD 1 | HTTP_FLOOD 2, SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 | – | PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 |
| all BENIGN windows | eval-03 | PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | HTTP_FLOOD 210, SSH_BRUTEFORCE 181, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | SYN_FLOOD 326, HTTP_FLOOD 261, SSH_BRUTEFORCE 39, PORT_SCAN 2, ICMP_FLOOD 1 | HTTP_FLOOD 38, SSH_BRUTEFORCE 31, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | HTTP_FLOOD 163, SSH_BRUTEFORCE 25, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | HTTP_FLOOD 206, SSH_BRUTEFORCE 34, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | HTTP_FLOOD 32, SSH_BRUTEFORCE 31, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | HTTP_FLOOD 33, SSH_BRUTEFORCE 31, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1 | ATTACK_OTHER 95, SSH_BRUTEFORCE 7 | ATTACK_OTHER 95, SSH_BRUTEFORCE 7, PORT_SCAN 1, SYN_FLOOD 1, ICMP_FLOOD 1, HTTP_FLOOD 1 |

## T4 — Episodes, after the filter

`ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an attack within 60 s after `t_end`.

| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first | tail FP |
|---|---|---|---|---|---|---|---|---|
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | rules | 18 | 12 | 0.667 (12/18) [0.437, 0.837] | 26.0 | 6 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | rules-low (H8) | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | gemma3:4b | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | gemini-3.8-flash | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | hybrid gemma3:4b | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | hybrid gemma3:4b H1 (ablation) | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | hybrid gemini-3.8-flash | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | hybrid gemini-3.8-flash H1 (ablation) | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 2.0 | 0 | 1 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | suricata | 18 | 1 | 0.056 (1/18) [0.010, 0.258] | 2.0 | 0 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:29:40Z–16:30:40Z | suricata-tuned | 18 | 3 | 0.167 (3/18) [0.058, 0.392] | 2.0 | 0 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | rules | 21 | 0 | 0.000 (0/21) [0.000, 0.155] | n/a | n/a | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | rules-low (H8) | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | gemma3:4b | 21 | 21 | 1.000 (21/21) [0.845, 1.000] | 1.0 | 0 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | gemini-3.8-flash | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | hybrid gemma3:4b | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | hybrid gemma3:4b H1 (ablation) | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | hybrid gemini-3.8-flash | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | hybrid gemini-3.8-flash H1 (ablation) | 21 | 14 | 0.667 (14/21) [0.454, 0.828] | 19.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | suricata | 21 | 1 | 0.048 (1/21) [0.008, 0.227] | 55.0 | 18 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:35:05Z–16:36:05Z | suricata-tuned | 21 | 1 | 0.048 (1/21) [0.008, 0.227] | 55.0 | 18 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | rules | 19 | 0 | 0.000 (0/19) [0.000, 0.168] | n/a | n/a | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | rules-low (H8) | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | gemma3:4b | 19 | 19 | 1.000 (19/19) [0.832, 1.000] | 1.0 | 0 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | gemini-3.8-flash | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | hybrid gemma3:4b | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | hybrid gemma3:4b H1 (ablation) | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | hybrid gemini-3.8-flash | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | hybrid gemini-3.8-flash H1 (ablation) | 19 | 18 | 0.947 (18/19) [0.754, 0.991] | 3.0 | 1 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | suricata | 19 | 1 | 0.053 (1/19) [0.009, 0.246] | 25.0 | 7 | 0 |
| eval-03 | SSH_BRUTEFORCE 192.168.56.10 2026-10-31T16:37:15Z–16:38:15Z | suricata-tuned | 19 | 1 | 0.053 (1/19) [0.009, 0.246] | 25.0 | 7 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | rules | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | rules-low (H8) | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | gemma3:4b | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | gemini-3.8-flash | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | hybrid gemma3:4b | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | hybrid gemma3:4b H1 (ablation) | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | hybrid gemini-3.8-flash | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | hybrid gemini-3.8-flash H1 (ablation) | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | suricata | 15 | 0 | 0.000 (0/15) [0.000, 0.204] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:28:00Z–16:28:30Z | suricata-tuned | 15 | 15 | 1.000 (15/15) [0.796, 1.000] | 2.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | rules | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | rules-low (H8) | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | gemma3:4b | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | hybrid gemma3:4b | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | hybrid gemma3:4b H1 (ablation) | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | hybrid gemini-3.8-flash | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | hybrid gemini-3.8-flash H1 (ablation) | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | suricata | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:31:50Z–16:32:10Z | suricata-tuned | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | rules | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | rules-low (H8) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | gemini-3.8-flash | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | hybrid gemma3:4b H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | hybrid gemini-3.8-flash | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:32:25Z–16:32:45Z | suricata-tuned | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | rules | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | rules-low (H8) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | gemma3:4b | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | hybrid gemma3:4b | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | hybrid gemma3:4b H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | hybrid gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | hybrid gemini-3.8-flash H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | suricata | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:00Z–16:33:20Z | suricata-tuned | 10 | 9 | 0.900 (9/10) [0.596, 0.982] | 4.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | rules | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | rules-low (H8) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | gemma3:4b | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | gemini-3.8-flash | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | hybrid gemma3:4b H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | hybrid gemini-3.8-flash | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-03 | HTTP_FLOOD 192.168.56.10 2026-10-31T16:33:35Z–16:33:55Z | suricata-tuned | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | rules | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | rules-low (H8) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | gemma3:4b | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | gemini-3.8-flash | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | hybrid gemma3:4b | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | hybrid gemma3:4b H1 (ablation) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | hybrid gemini-3.8-flash | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | hybrid gemini-3.8-flash H1 (ablation) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | suricata | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-03 | PORT_SCAN 192.168.56.10 2026-10-31T16:26:15Z–16:26:18Z | suricata-tuned | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 1.0 | 0 | 1 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | rules | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | rules-low (H8) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | gemma3:4b | 10 | 2 | 0.200 (2/10) [0.057, 0.510] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | hybrid gemma3:4b | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | hybrid gemma3:4b H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | hybrid gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | hybrid gemini-3.8-flash H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | suricata | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | SYN_FLOOD 192.168.56.10 2026-10-31T16:26:30Z–16:26:50Z | suricata-tuned | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | rules | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | rules-low (H8) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | gemma3:4b | 11 | 8 | 0.727 (8/11) [0.434, 0.903] | 5.0 | 2 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | gemini-3.8-flash | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | hybrid gemma3:4b H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | hybrid gemini-3.8-flash | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | hybrid gemini-3.8-flash H1 (ablation) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-03 | UDP_FLOOD 192.168.56.10 2026-10-31T16:28:37Z–16:28:57Z | suricata-tuned | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 1 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | rules | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | rules-low (H8) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | gemma3:4b | 10 | 8 | 0.800 (8/10) [0.490, 0.943] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | hybrid gemma3:4b | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | hybrid gemma3:4b H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | hybrid gemini-3.8-flash | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | hybrid gemini-3.8-flash H1 (ablation) | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | suricata | 10 | 0 | 0.000 (0/10) [0.000, 0.278] | n/a | n/a | 0 |
| eval-03 | ICMP_FLOOD 192.168.56.10 2026-10-31T16:29:04Z–16:29:24Z | suricata-tuned | 10 | 10 | 1.000 (10/10) [0.722, 1.000] | 2.0 | 0 | 0 |

Per attack type (pooled = the episodes of both captures):

| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |
|---|---|---|---|---|---|---|
| SSH_BRUTEFORCE | eval-03 | rules | 3 | 26.0 | 2 | 0 |
| SSH_BRUTEFORCE | eval-03 | rules-low (H8) | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | gemma3:4b | 3 | 1.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | gemini-3.8-flash | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | hybrid gemma3:4b | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | hybrid gemma3:4b H1 (ablation) | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | hybrid gemini-3.8-flash | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 3 | 3.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-03 | suricata | 3 | 25.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-03 | suricata-tuned | 3 | 25.0 | 0 | 0 |
| HTTP_FLOOD | eval-03 | rules | 5 | 3.0 | 2 | 1 |
| HTTP_FLOOD | eval-03 | rules-low (H8) | 5 | 3.0 | 0 | 1 |
| HTTP_FLOOD | eval-03 | gemma3:4b | 5 | 2.0 | 0 | 2 |
| HTTP_FLOOD | eval-03 | gemini-3.8-flash | 5 | 2.0 | 0 | 2 |
| HTTP_FLOOD | eval-03 | hybrid gemma3:4b | 5 | 3.0 | 0 | 1 |
| HTTP_FLOOD | eval-03 | hybrid gemma3:4b H1 (ablation) | 5 | 3.0 | 0 | 1 |
| HTTP_FLOOD | eval-03 | hybrid gemini-3.8-flash | 5 | 3.0 | 0 | 1 |
| HTTP_FLOOD | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 5 | 3.0 | 0 | 1 |
| HTTP_FLOOD | eval-03 | suricata | 5 | n/a | 5 | 0 |
| HTTP_FLOOD | eval-03 | suricata-tuned | 5 | 3.0 | 2 | 1 |
| PORT_SCAN | eval-03 | rules | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | rules-low (H8) | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | gemma3:4b | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | gemini-3.8-flash | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | hybrid gemma3:4b | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | hybrid gemma3:4b H1 (ablation) | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | hybrid gemini-3.8-flash | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 1.0 | 0 | 1 |
| PORT_SCAN | eval-03 | suricata | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-03 | suricata-tuned | 1 | 1.0 | 0 | 1 |
| SYN_FLOOD | eval-03 | rules | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-03 | suricata | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-03 | suricata-tuned | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-03 | rules | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | rules-low (H8) | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | gemma3:4b | 1 | 5.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | gemini-3.8-flash | 1 | 1.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | hybrid gemma3:4b | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | hybrid gemma3:4b H1 (ablation) | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | hybrid gemini-3.8-flash | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 3.0 | 0 | 1 |
| UDP_FLOOD | eval-03 | suricata | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-03 | suricata-tuned | 1 | 3.0 | 0 | 1 |
| ICMP_FLOOD | eval-03 | rules | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | rules-low (H8) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | gemma3:4b | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | hybrid gemma3:4b | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | hybrid gemma3:4b H1 (ablation) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | hybrid gemini-3.8-flash | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | hybrid gemini-3.8-flash H1 (ablation) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-03 | suricata | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-03 | suricata-tuned | 1 | 2.0 | 0 | 0 |

### T4s — The episodes by their scenario step

The T4 numbers again, one line per episode with the rate (HTTP) or the hydra tasks (SSH) of `scenarios/eval-03.json`.

Each cell: `ttd_s` (windows detected / windows of the episode), or `missed`. The same numbers as T4.

| part | episode (scenario) | t_start–t_end | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S | PORT_SCAN | 2026-10-31T16:26:15Z–16:26:18Z | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | 1.0 (2/2) | missed (0/2) | 1.0 (2/2) |
| S | SYN_FLOOD | 2026-10-31T16:26:30Z–16:26:50Z | 2.0 (10/10) | 2.0 (10/10) | 2.0 (2/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | missed (0/10) | 2.0 (10/10) |
| S | HTTP_FLOOD 200 rps | 2026-10-31T16:28:00Z–16:28:30Z | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | 2.0 (15/15) | missed (0/15) | 2.0 (15/15) |
| S | UDP_FLOOD | 2026-10-31T16:28:37Z–16:28:57Z | 3.0 (10/11) | 3.0 (10/11) | 5.0 (8/11) | 1.0 (11/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | 3.0 (10/11) |
| S | ICMP_FLOOD | 2026-10-31T16:29:04Z–16:29:24Z | 2.0 (10/10) | 2.0 (10/10) | 2.0 (8/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | missed (0/10) | 2.0 (10/10) |
| S | SSH_BRUTEFORCE -t 4 | 2026-10-31T16:29:40Z–16:30:40Z | 26.0 (12/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (18/18) | 2.0 (1/18) | 2.0 (3/18) |
| M | HTTP_FLOOD 60 rps | 2026-10-31T16:31:50Z–16:32:10Z | missed (0/10) | 4.0 (9/10) | 2.0 (10/10) | 2.0 (10/10) | 4.0 (9/10) | 4.0 (9/10) | 4.0 (9/10) | 4.0 (9/10) | missed (0/10) | missed (0/10) |
| M | HTTP_FLOOD 74 rps | 2026-10-31T16:32:25Z–16:32:45Z | missed (0/11) | 3.0 (10/11) | 1.0 (11/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | missed (0/11) |
| M | HTTP_FLOOD 82 rps | 2026-10-31T16:33:00Z–16:33:20Z | 4.0 (9/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | 2.0 (10/10) | missed (0/10) | 4.0 (9/10) |
| M | HTTP_FLOOD 92 rps | 2026-10-31T16:33:35Z–16:33:55Z | 3.0 (10/11) | 3.0 (10/11) | 1.0 (11/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | 3.0 (10/11) |
| M | SSH_BRUTEFORCE -t 1 | 2026-10-31T16:35:05Z–16:36:05Z | missed (0/21) | 19.0 (14/21) | 1.0 (21/21) | 19.0 (14/21) | 19.0 (14/21) | 19.0 (14/21) | 19.0 (14/21) | 19.0 (14/21) | 55.0 (1/21) | 55.0 (1/21) |
| M | SSH_BRUTEFORCE -t 2 | 2026-10-31T16:37:15Z–16:38:15Z | missed (0/19) | 3.0 (18/19) | 1.0 (19/19) | 3.0 (18/19) | 3.0 (18/19) | 3.0 (18/19) | 3.0 (18/19) | 3.0 (18/19) | 25.0 (1/19) | 25.0 (1/19) |

## T5 — Latency and cost

LLM-only rows: per decided call, as in 3B (no progress log for eval-03, so no wall-clock). Hybrid rows: only the calls the router sends (CONFIRM + ESCALATE). Gemini cost from `usageMetadata` at the price in force on the run date (0.75 input / 3.75 output incl. thoughts / 0.075 cached USD per 1M tokens).

| detector | capture | calls | parse failures (% of decided; cause) | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | total latency (s) | wall-clock (h:mm:ss) | runs | cost USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-03 | 1125 | – | 0.052 | 0.106 | – | – | – | 0.1 | – | – | – |
| rules-low (H8) | eval-03 | 1125 | – | 0.064 | 0.100 | – | – | – | 0.1 | – | – | – |
| gemma3:4b | eval-03 | 1067 | 0 (0.0% of 1067 decided) | 4358 | 4928 | 2697.7 | 47.0 | – | 4661.4 | n/a | 1 | – |
| gemini-3.8-flash | eval-03 | 1067 | 0 (0.0% of 1067 decided) | 3450 | 11494 | 2682.7 | 43.0 | 214.8 | 4818.1 | n/a | 1 | 3.15 |
| hybrid gemma3:4b | eval-03 | 474 | 0 (0.0% of 474 sent) | 4429 | 5134 | 2707.0 | 45.9 | – | 2108.4 | – | – | – |
| hybrid gemma3:4b H1 (ablation) | eval-03 | 474 | 0 (0.0% of 474 sent) | 4429 | 5134 | 2707.0 | 45.9 | – | 2108.4 | – | – | – |
| hybrid gemini-3.8-flash | eval-03 | 474 | 0 (0.0% of 474 sent) | 3459 | 15370 | 2692.0 | 42.5 | 330.6 | 2572.7 | – | – | 1.61 |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | 474 | 0 (0.0% of 474 sent) | 3459 | 15370 | 2692.0 | 42.5 | 330.6 | 2572.7 | – | – | 1.61 |

The `gemini-3.8-flash` LLM-only row counts every decided row of its file, as in 3B, the 474 rows reused from the hybrid run included; T5g and Post-hoc P2 count each call once.

### T5g — Gemini cost on eval-03: usageMetadata and the AI Studio balance

Gemini cost: `usageMetadata` (at the price of the run date, as in 3B) next to the AI Studio balance the user read on 2026-11-01 (no file; `AI_STUDIO_BALANCE`). The LLM-only file's 474 reused rows carry the hybrid run's usage, so they are not counted again here.

| Gemini run | calls | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | cost from usageMetadata USD | USD per call | AI Studio balance change USD |
|---|---|---|---|---|---|---|---|---|---|
| hybrid (step 7) | 474 | 3459 | 15370 | 2692.0 | 42.5 | 330.6 | 1.61 | 0.0034 | 3.70 → 2.00: 1.70 |
| determinism sample (step 9) | 50 | 3251 | 16377 | 2693.1 | 42.1 | 358.2 | 0.18 | 0.0035 | with step 10 |
| LLM-only, new calls only (step 10) | 593 | 3441 | 5721 | 2675.3 | 43.3 | 122.2 | 1.54 | 0.0026 | steps 9 + 10: 2.00 → 0.20: 1.80 |
| total eval-03 | 1117 | | | | | | 3.33 | | 3.70 → 0.20: 3.50 |

Step 8 estimate (`detect.hybrid estimate`, as the user reported it): 0.0034 USD per call of the hybrid run, 2.19 USD for steps 9-10 against a balance of 2.00 USD; the user chose to go on, no top-up.

## T6 — Routing and LLM load

The router does not depend on the model, so the routes are the same for every hybrid row (checked). Windows per route and source; true BENIGN / attack in brackets.

| capture | route | attacker 192.168.56.10 | client 192.168.56.40 | Victim 192.168.56.20 | other (whitelisted) | total | % of windows |
|---|---|---|---|---|---|---|---|
| eval-03 | CLEAR_BENIGN | 14 (2 / 12) | 68 (68 / 0) | 5 (5 / 0) | 58 (58 / 0) | 145 | 12.9% |
| eval-03 | ESCALATE | 61 (3 / 58) | 388 (388 / 0) | 0 (0 / 0) | 0 (0 / 0) | 449 | 39.9% |
| eval-03 | CONFIRM | 25 (0 / 25) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 25 | 2.2% |
| eval-03 | CLEAR_ATTACK | 56 (3 / 53) | 0 (0 / 0) | 450 (450 / 0) | 0 (0 / 0) | 506 | 45.0% |

LLM load and decisions inside the zones (the LLM's answer as each hybrid takes it, before the filter: for H1b an answer outside the window's zones counts as BENIGN):

| detector | capture | sent to the LLM (% of windows) | traffic minutes | LLM calls per minute | cost USD | CONFIRM: confirmed / rejected (rejected right / wrong) | ESCALATE: called attack (right / wrong) / BENIGN (right / missed) |
|---|---|---|---|---|---|---|---|
| hybrid gemma3:4b | eval-03 | 474 (42.1%) | 15.5 | 30.5 | – | 25 / 0 (0 / 0) | 246 (58 / 188) / 203 (203 / 0) |
| hybrid gemma3:4b H1 (ablation) | eval-03 | 474 (42.1%) | 15.5 | 30.5 | – | 25 / 0 (0 / 0) | 298 (58 / 240) / 151 (151 / 0) |
| hybrid gemini-3.8-flash | eval-03 | 474 (42.1%) | 15.5 | 30.5 | 1.61 | 25 / 0 (0 / 0) | 121 (58 / 63) / 328 (328 / 0) |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | 474 (42.1%) | 15.5 | 30.5 | 1.61 | 25 / 0 (0 / 0) | 122 (58 / 64) / 327 (327 / 0) |

Cost USD = `usageMetadata`; the AI Studio balance is in T5g.

### T6b — Hybrid FPR per source, and the client's ESCALATE windows by zone

FPR per source of the hybrid rows (the same numbers as in T3, side by side):

| detector | capture | client 192.168.56.40 | attacker 192.168.56.10 outside episodes | all BENIGN windows |
|---|---|---|---|---|
| hybrid gemma3:4b | eval-03 | 0.406 (185/456) [0.362, 0.451] | 0.750 (6/8) [0.409, 0.929] | 0.195 (191/977) [0.172, 0.222] |
| hybrid gemma3:4b H1 (ablation) | eval-03 | 0.520 (237/456) [0.474, 0.565] | 0.750 (6/8) [0.409, 0.929] | 0.249 (243/977) [0.223, 0.277] |
| hybrid gemini-3.8-flash | eval-03 | 0.132 (60/456) [0.104, 0.166] | 0.750 (6/8) [0.409, 0.929] | 0.068 (66/977) [0.053, 0.085] |
| hybrid gemini-3.8-flash H1 (ablation) | eval-03 | 0.134 (61/456) [0.106, 0.168] | 0.750 (6/8) [0.409, 0.929] | 0.069 (67/977) [0.054, 0.086] |

The client's (192.168.56.40) ESCALATE windows by the zone whose ESCALATE band holds them (SSH: `ssh_bruteforce` [3, 9), web: `http_flood` [45, 78)), and how many each hybrid turned into a false positive (after the filter). All of them are true BENIGN (T6).

| capture | band | ESCALATE windows | FP hybrid gemma3:4b | FP hybrid gemma3:4b H1 (ablation) | FP hybrid gemini-3.8-flash | FP hybrid gemini-3.8-flash H1 (ablation) |
|---|---|---|---|---|---|---|
| eval-03 | SSH only | 83 (21.4%) | 11 | 54 | 16 | 17 |
| eval-03 | web only | 187 (48.2%) | 105 | 114 | 12 | 12 |
| eval-03 | both | 118 (30.4%) | 69 | 69 | 32 | 32 |

## T7 — Per part of eval-03 (Σ = S, Μ = M, Κ = K), after the filter

`eval/parts.py`, written before the tag. The same predictions as T1-T4, split by part.

| capture | part | detector | windows | recall [95% CI] | FPR [95% CI] | FP | FPR client 192.168.56.40 | episodes detected | median ttd_s |
|---|---|---|---|---|---|---|---|---|---|
| eval-03 | S | rules | 403 | 0.894 (59/66) [0.797, 0.948] | 0.009 (3/337) [0.003, 0.026] | 3 | 0.000 (0/145) [0.000, 0.026] | 6/6 | 2.0 |
| eval-03 | S | rules-low (H8) | 403 | 0.985 (65/66) [0.919, 0.997] | 0.371 (125/337) [0.321, 0.424] | 125 | 0.821 (119/145) [0.750, 0.875] | 6/6 | 2.0 |
| eval-03 | S | gemma3:4b | 403 | 0.924 (61/66) [0.835, 0.967] | 0.614 (207/337) [0.561, 0.665] | 207 | 0.655 (95/145) [0.575, 0.728] | 6/6 | 2.0 |
| eval-03 | S | gemini-3.8-flash | 403 | 1.000 (66/66) [0.945, 1.000] | 0.107 (36/337) [0.078, 0.144] | 36 | 0.207 (30/145) [0.149, 0.280] | 6/6 | 2.0 |
| eval-03 | S | hybrid gemma3:4b | 403 | 0.985 (65/66) [0.919, 0.997] | 0.196 (66/337) [0.157, 0.242] | 66 | 0.414 (60/145) [0.337, 0.495] | 6/6 | 2.0 |
| eval-03 | S | hybrid gemma3:4b H1 (ablation) | 403 | 0.985 (65/66) [0.919, 0.997] | 0.231 (78/337) [0.190, 0.279] | 78 | 0.497 (72/145) [0.416, 0.577] | 6/6 | 2.0 |
| eval-03 | S | hybrid gemini-3.8-flash | 403 | 0.985 (65/66) [0.919, 0.997] | 0.098 (33/337) [0.071, 0.134] | 33 | 0.186 (27/145) [0.131, 0.257] | 6/6 | 2.0 |
| eval-03 | S | hybrid gemini-3.8-flash H1 (ablation) | 403 | 0.985 (65/66) [0.919, 0.997] | 0.101 (34/337) [0.073, 0.138] | 34 | 0.193 (28/145) [0.137, 0.265] | 6/6 | 2.0 |
| eval-03 | S | suricata | 403 | 0.106 (7/66) [0.052, 0.203] | 0.098 (33/337) [0.071, 0.134] | 33 | 0.228 (33/145) [0.167, 0.302] | 1/6 | 2.0 |
| eval-03 | S | suricata-tuned | 403 | 0.773 (51/66) [0.658, 0.857] | 0.110 (37/337) [0.081, 0.148] | 37 | 0.228 (33/145) [0.167, 0.302] | 6/6 | 2.0 |
| eval-03 | M | rules | 550 | 0.232 (19/82) [0.154, 0.334] | 0.000 (0/468) [0.000, 0.008] | 0 | 0.000 (0/227) [0.000, 0.017] | 2/6 | 3.5 |
| eval-03 | M | rules-low (H8) | 550 | 0.866 (71/82) [0.776, 0.923] | 0.415 (194/468) [0.371, 0.460] | 194 | 0.855 (194/227) [0.803, 0.895] | 6/6 | 3.0 |
| eval-03 | M | gemma3:4b | 550 | 1.000 (82/82) [0.955, 1.000] | 0.660 (309/468) [0.616, 0.702] | 309 | 0.643 (146/227) [0.579, 0.703] | 6/6 | 1.0 |
| eval-03 | M | gemini-3.8-flash | 550 | 0.878 (72/82) [0.790, 0.932] | 0.041 (19/468) [0.026, 0.063] | 19 | 0.079 (18/227) [0.051, 0.122] | 6/6 | 3.0 |
| eval-03 | M | hybrid gemma3:4b | 550 | 0.866 (71/82) [0.776, 0.923] | 0.197 (92/468) [0.163, 0.235] | 92 | 0.405 (92/227) [0.344, 0.470] | 6/6 | 3.0 |
| eval-03 | M | hybrid gemma3:4b H1 (ablation) | 550 | 0.866 (71/82) [0.776, 0.923] | 0.254 (119/468) [0.217, 0.296] | 119 | 0.524 (119/227) [0.459, 0.588] | 6/6 | 3.0 |
| eval-03 | M | hybrid gemini-3.8-flash | 550 | 0.866 (71/82) [0.776, 0.923] | 0.034 (16/468) [0.021, 0.055] | 16 | 0.070 (16/227) [0.044, 0.111] | 6/6 | 3.0 |
| eval-03 | M | hybrid gemini-3.8-flash H1 (ablation) | 550 | 0.866 (71/82) [0.776, 0.923] | 0.034 (16/468) [0.021, 0.055] | 16 | 0.070 (16/227) [0.044, 0.111] | 6/6 | 3.0 |
| eval-03 | M | suricata | 550 | 0.098 (8/82) [0.050, 0.181] | 0.107 (50/468) [0.082, 0.138] | 50 | 0.220 (50/227) [0.171, 0.279] | 2/6 | 40.0 |
| eval-03 | M | suricata-tuned | 550 | 0.329 (27/82) [0.237, 0.437] | 0.107 (50/468) [0.082, 0.138] | 50 | 0.220 (50/227) [0.171, 0.279] | 4/6 | 14.5 |
| eval-03 | K | rules | 160 | n/a (0/0) | 0.000 (0/160) [0.000, 0.023] | 0 | 0.000 (0/78) [0.000, 0.047] | – | n/a |
| eval-03 | K | rules-low (H8) | 160 | n/a (0/0) | 0.431 (69/160) [0.357, 0.509] | 69 | 0.885 (69/78) [0.795, 0.938] | – | n/a |
| eval-03 | K | gemma3:4b | 160 | n/a (0/0) | 0.700 (112/160) [0.625, 0.766] | 112 | 0.692 (54/78) [0.583, 0.784] | – | n/a |
| eval-03 | K | gemini-3.8-flash | 160 | n/a (0/0) | 0.075 (12/160) [0.043, 0.127] | 12 | 0.154 (12/78) [0.090, 0.250] | – | n/a |
| eval-03 | K | hybrid gemma3:4b | 160 | n/a (0/0) | 0.206 (33/160) [0.151, 0.275] | 33 | 0.423 (33/78) [0.320, 0.534] | – | n/a |
| eval-03 | K | hybrid gemma3:4b H1 (ablation) | 160 | n/a (0/0) | 0.287 (46/160) [0.223, 0.362] | 46 | 0.590 (46/78) [0.479, 0.692] | – | n/a |
| eval-03 | K | hybrid gemini-3.8-flash | 160 | n/a (0/0) | 0.075 (12/160) [0.043, 0.127] | 12 | 0.154 (12/78) [0.090, 0.250] | – | n/a |
| eval-03 | K | hybrid gemini-3.8-flash H1 (ablation) | 160 | n/a (0/0) | 0.075 (12/160) [0.043, 0.127] | 12 | 0.154 (12/78) [0.090, 0.250] | – | n/a |
| eval-03 | K | suricata | 160 | n/a (0/0) | 0.119 (19/160) [0.077, 0.178] | 19 | 0.244 (19/78) [0.162, 0.349] | – | n/a |
| eval-03 | K | suricata-tuned | 160 | n/a (0/0) | 0.119 (19/160) [0.077, 0.178] | 19 | 0.244 (19/78) [0.162, 0.349] | – | n/a |

eval-03: 12 windows outside every part (before the benign start or after the end); they are in T1, not in a part row.

`ttd_s` per episode (as in T4; `missed`: no window predicted as the episode's class):

| capture | part | episode | rules | rules-low (H8) | gemma3:4b | gemini-3.8-flash | hybrid gemma3:4b | hybrid gemma3:4b H1 (ablation) | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash H1 (ablation) | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| eval-03 | S | PORT_SCAN 2026-10-31T16:26:15Z–16:26:18Z | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | missed | 1.0 |
| eval-03 | S | SYN_FLOOD 2026-10-31T16:26:30Z–16:26:50Z | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | missed | 2.0 |
| eval-03 | S | HTTP_FLOOD 2026-10-31T16:28:00Z–16:28:30Z | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | missed | 2.0 |
| eval-03 | S | UDP_FLOOD 2026-10-31T16:28:37Z–16:28:57Z | 3.0 | 3.0 | 5.0 | 1.0 | 3.0 | 3.0 | 3.0 | 3.0 | missed | 3.0 |
| eval-03 | S | ICMP_FLOOD 2026-10-31T16:29:04Z–16:29:24Z | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | missed | 2.0 |
| eval-03 | S | SSH_BRUTEFORCE 2026-10-31T16:29:40Z–16:30:40Z | 26.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 |
| eval-03 | M | HTTP_FLOOD 2026-10-31T16:31:50Z–16:32:10Z | missed | 4.0 | 2.0 | 2.0 | 4.0 | 4.0 | 4.0 | 4.0 | missed | missed |
| eval-03 | M | HTTP_FLOOD 2026-10-31T16:32:25Z–16:32:45Z | missed | 3.0 | 1.0 | 3.0 | 3.0 | 3.0 | 3.0 | 3.0 | missed | missed |
| eval-03 | M | HTTP_FLOOD 2026-10-31T16:33:00Z–16:33:20Z | 4.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | missed | 4.0 |
| eval-03 | M | HTTP_FLOOD 2026-10-31T16:33:35Z–16:33:55Z | 3.0 | 3.0 | 1.0 | 3.0 | 3.0 | 3.0 | 3.0 | 3.0 | missed | 3.0 |
| eval-03 | M | SSH_BRUTEFORCE 2026-10-31T16:35:05Z–16:36:05Z | missed | 19.0 | 1.0 | 19.0 | 19.0 | 19.0 | 19.0 | 19.0 | 55.0 | 55.0 |
| eval-03 | M | SSH_BRUTEFORCE 2026-10-31T16:37:15Z–16:38:15Z | missed | 3.0 | 1.0 | 3.0 | 3.0 | 3.0 | 3.0 | 3.0 | 25.0 | 25.0 |

## H8 — Hybrid against the rules with the lower threshold (pre-registered), after the filter

Spec H8: if the hybrid has a lower FPR at a similar recall than `rules-low (H8)`, the LLM adds discrimination; if not, the hybrid's value is only the early warning. Both outcomes are reported.

| detector | recall [95% CI] | FPR [95% CI] | FP | SSH_BRUTEFORCE recall | HTTP_FLOOD recall | SSH median ttd_s |
|---|---|---|---|---|---|---|
| rules | 0.527 (78/148) [0.447, 0.606] | 0.003 (3/977) [0.001, 0.009] | 3 | 0.207 (12/58) [0.123, 0.328] | 0.596 (34/57) [0.467, 0.714] | 26.0 |
| rules-low (H8) | 0.919 (136/148) [0.864, 0.953] | 0.403 (394/977) [0.373, 0.434] | 394 | 0.862 (50/58) [0.751, 0.928] | 0.947 (54/57) [0.856, 0.982] | 3.0 |
| hybrid gemma3:4b | 0.919 (136/148) [0.864, 0.953] | 0.195 (191/977) [0.172, 0.222] | 191 | 0.862 (50/58) [0.751, 0.928] | 0.947 (54/57) [0.856, 0.982] | 3.0 |
| hybrid gemma3:4b H1 (ablation) | 0.919 (136/148) [0.864, 0.953] | 0.249 (243/977) [0.223, 0.277] | 243 | 0.862 (50/58) [0.751, 0.928] | 0.947 (54/57) [0.856, 0.982] | 3.0 |
| hybrid gemini-3.8-flash | 0.919 (136/148) [0.864, 0.953] | 0.068 (66/977) [0.053, 0.085] | 66 | 0.862 (50/58) [0.751, 0.928] | 0.947 (54/57) [0.856, 0.982] | 3.0 |
| hybrid gemini-3.8-flash H1 (ablation) | 0.919 (136/148) [0.864, 0.953] | 0.069 (67/977) [0.054, 0.086] | 67 | 0.862 (50/58) [0.751, 0.928] | 0.947 (54/57) [0.856, 0.982] | 3.0 |

## Determinism (H7, H13)

The reports of run list steps 5 and 9, as written (their file hashes checked against the files now). Reported as numbers; nothing is corrected.

### gemma3:4b, all windows (H7, `scripts/hybrid/determinism.py`)

- Hybrid run: `experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl` `4d891e12b4d1`
- Synthesis from the LLM-only run: `experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl` `a4599795a95d`
- Input: `data/evaluation/eval-03.labelled.jsonl` `fdb261da0851`, 1125 records

| detector | route | windows | same label | same attack / BENIGN |
|---|---|---|---|---|
| hybrid gemma3:4b | CLEAR_BENIGN | 145 | 145/145 (100.0%) | 145/145 (100.0%) |
| hybrid gemma3:4b | ESCALATE | 449 | 449/449 (100.0%) | 449/449 (100.0%) |
| hybrid gemma3:4b | CONFIRM | 25 | 25/25 (100.0%) | 25/25 (100.0%) |
| hybrid gemma3:4b | CLEAR_ATTACK | 506 | 506/506 (100.0%) | 506/506 (100.0%) |
| hybrid gemma3:4b | CONFIRM + ESCALATE | 474 | 474/474 (100.0%) | 474/474 (100.0%) |
| hybrid gemma3:4b | all windows | 1125 | 1125/1125 (100.0%) | 1125/1125 (100.0%) |

Windows with another label (0; first 0):

| ts | window_end | src_ip | route | hybrid run | synthesis |
|---|---|---|---|---|---|

### gemini-3.8-flash, sample of 50 (H13 amendment of 2026-10-28, `scripts/hybrid/determinism_sample.py`)

- Hybrid run: `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` `2f03c4e8f75c`
- Sample: `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.determinism-sample.predictions.jsonl` `39724717e84d`, 50 CONFIRM / ESCALATE windows, seed 20261030

| windows | same label | same attack / BENIGN |
|---|---|---|
| 50 | 49/50 (98.0%) | 49/50 (98.0%) |

Windows with another label (1):

| ts | window_end | src_ip | hybrid run | sample |
|---|---|---|---|---|
| 2026-10-31T16:39:44Z | 2026-10-31T16:39:46Z | 192.168.56.40 | HTTP_FLOOD | BENIGN |

## Hypotheses: prediction / result / holds?

The predictions are quoted from the spec (section "Υποθέσεις" and "Αναθεωρημένες προβλέψεις μετά το dev"). The original Υ1-Υ4 were written for the hybrid before H1b existed, so they are shown for H1b and for H1. Since 30/10 the Υ1′-Υ3 of 28/10 hold for H1 and the H1b versions for H1b (spec). † = a criterion chosen after the results (Post-hoc P1).

| υπόθεση | πρόβλεψη (spec) | διάταξη | αποτέλεσμα (eval-03, μετά το φίλτρο) | ισχύει; |
|---|---|---|---|---|
| Υ1 | FPR κοντά στους κανόνες (≤ 0,02) και μεγαλύτερο recall από αυτούς στο Μέρος Μ | hybrid gemma3:4b | FPR 0.195 (191/977) [0.172, 0.222]: ≤ 0,02 όχι · recall Μ 0.866 (71/82) [0.776, 0.923] έναντι κανόνων 0.232 (19/82) [0.154, 0.334]: μεγαλύτερο ναι | όχι |
| Υ1 | FPR κοντά στους κανόνες (≤ 0,02) και μεγαλύτερο recall από αυτούς στο Μέρος Μ | hybrid gemma3:4b H1 (ablation) | FPR 0.249 (243/977) [0.223, 0.277]: ≤ 0,02 όχι · recall Μ 0.866 (71/82) [0.776, 0.923] έναντι κανόνων 0.232 (19/82) [0.154, 0.334]: μεγαλύτερο ναι | όχι |
| Υ1 | FPR κοντά στους κανόνες (≤ 0,02) και μεγαλύτερο recall από αυτούς στο Μέρος Μ | hybrid gemini-3.8-flash | FPR 0.068 (66/977) [0.053, 0.085]: ≤ 0,02 όχι · recall Μ 0.866 (71/82) [0.776, 0.923] έναντι κανόνων 0.232 (19/82) [0.154, 0.334]: μεγαλύτερο ναι | όχι |
| Υ1 | FPR κοντά στους κανόνες (≤ 0,02) και μεγαλύτερο recall από αυτούς στο Μέρος Μ | hybrid gemini-3.8-flash H1 (ablation) | FPR 0.069 (67/977) [0.054, 0.086]: ≤ 0,02 όχι · recall Μ 0.866 (71/82) [0.776, 0.923] έναντι κανόνων 0.232 (19/82) [0.154, 0.334]: μεγαλύτερο ναι | όχι |
| Υ2 | ESCALATE + CONFIRM ≤ ~10% των παραθύρων. Live χωρίς drops, με αναμονή p95 < 30 s | router (ίδιο για κάθε υβριδικό) | 474/1125 = 42.1% · live: A7, δεν έχει τρέξει | offline: όχι (≤ 10%) · live: εκκρεμεί (A7) |
| Υ3 | μικρότερο FPR από τους κανόνες με χαμηλό κατώφλι (H8), με παρόμοιο recall | hybrid gemma3:4b | FPR 0.195 (191/977) [0.172, 0.222] έναντι H8 0.403 (394/977) [0.373, 0.434]: μικρότερο ναι · recall 0.919 (136/148) [0.864, 0.953] έναντι H8 0.919 (136/148) [0.864, 0.953]: παρόμοιο† ναι | ναι |
| Υ3 | μικρότερο FPR από τους κανόνες με χαμηλό κατώφλι (H8), με παρόμοιο recall | hybrid gemma3:4b H1 (ablation) | FPR 0.249 (243/977) [0.223, 0.277] έναντι H8 0.403 (394/977) [0.373, 0.434]: μικρότερο ναι · recall 0.919 (136/148) [0.864, 0.953] έναντι H8 0.919 (136/148) [0.864, 0.953]: παρόμοιο† ναι | ναι |
| Υ3 | μικρότερο FPR από τους κανόνες με χαμηλό κατώφλι (H8), με παρόμοιο recall | hybrid gemini-3.8-flash | FPR 0.068 (66/977) [0.053, 0.085] έναντι H8 0.403 (394/977) [0.373, 0.434]: μικρότερο ναι · recall 0.919 (136/148) [0.864, 0.953] έναντι H8 0.919 (136/148) [0.864, 0.953]: παρόμοιο† ναι | ναι |
| Υ3 | μικρότερο FPR από τους κανόνες με χαμηλό κατώφλι (H8), με παρόμοιο recall | hybrid gemini-3.8-flash H1 (ablation) | FPR 0.069 (67/977) [0.054, 0.086] έναντι H8 0.403 (394/977) [0.373, 0.434]: μικρότερο ναι · recall 0.919 (136/148) [0.864, 0.953] έναντι H8 0.919 (136/148) [0.864, 0.953]: παρόμοιο† ναι | ναι |
| Υ4 και Υ4 (H1b) | το υβριδικό Gemini έχει μικρότερο FPR από το υβριδικό 4b μέσα στη ζώνη | H1b | μέσα στη ζώνη (BENIGN σε CONFIRM + ESCALATE): Gemini 0.161 (63/391) [0.128, 0.201] έναντι 4b 0.481 (188/391) [0.432, 0.530] · συνολικά: Gemini 0.068 (66/977) [0.053, 0.085] έναντι 4b 0.195 (191/977) [0.172, 0.222] | μέσα στη ζώνη: ναι · συνολικά: ναι |
| Υ4 | το υβριδικό Gemini έχει μικρότερο FPR από το υβριδικό 4b μέσα στη ζώνη | H1 | μέσα στη ζώνη (BENIGN σε CONFIRM + ESCALATE): Gemini 0.164 (64/391) [0.130, 0.204] έναντι 4b 0.614 (240/391) [0.565, 0.661] · συνολικά: Gemini 0.069 (67/977) [0.054, 0.086] έναντι 4b 0.249 (243/977) [0.223, 0.277] | μέσα στη ζώνη: ναι · συνολικά: ναι |
| Υ1′ (28/10, H1) | υβριδικό Gemini FPR της τάξης 0,05–0,10, υβριδικό 4b FPR ≥ 0,15 | H1 | Gemini 0.069 (67/977) [0.054, 0.086]: στο 0,05–0,10† ναι · 4b 0.249 (243/977) [0.223, 0.277]: ≥ 0,15 ναι | ναι |
| Υ2′ (28/10) | ESCALATE + CONFIRM ~20–30% των παραθύρων, πριν από τη συγχώνευση | router | 474/1125 = 42.1% | όχι (20–30%†) |
| Υ3 (28/10, H1) | ισχύει για το Gemini, όχι για το 4b | H1 | Υ3 Gemini H1: ναι · Υ3 4b H1: ναι (γραμμές Υ3 πάνω) | όχι |
| Υ1′ (H1b) | υβριδικό Gemini FPR της τάξης 0,03–0,08, υβριδικό 4b της τάξης 0,05–0,12· το H1b έχει μικρότερο FPR από το H1 του ίδιου μοντέλου με το ίδιο recall | H1b | Gemini 0.068 (66/977) [0.053, 0.085]: στο 0,03–0,08† ναι · 4b 0.195 (191/977) [0.172, 0.222]: στο 0,05–0,12† όχι · hybrid gemini-3.8-flash: H1b < H1 (0.069 (67/977) [0.054, 0.086]) ναι, ίδιο recall (0.919 (136/148) [0.864, 0.953] / 0.919 (136/148) [0.864, 0.953]) ναι · hybrid gemma3:4b: H1b < H1 (0.249 (243/977) [0.223, 0.277]) ναι, ίδιο recall (0.919 (136/148) [0.864, 0.953] / 0.919 (136/148) [0.864, 0.953]) ναι | όχι |
| Υ2′ (H1b) | όπως πάνω, ~20–30%. Το H1b δεν αλλάζει τη δρομολόγηση | router | 474/1125 = 42.1% · ίδια δρομολόγηση στα H1b / H1 (ίδιο αρχείο) | όχι (20–30%†) |
| Υ3 (H1b) | ισχύει και για τα δύο μοντέλα | H1b | Υ3 Gemini H1b: ναι · Υ3 4b H1b: ναι (γραμμές Υ3 πάνω) | ναι |

## Post-hoc

Not pre-registered. Nothing here changes a number of T1-T7.

**P1 — Criteria for words of the hypotheses that carry no number (marked † in the table).** Chosen when this summary was written, after the results: "similar recall" (Υ3) = the 95% Wilson intervals of the two recalls overlap; "of the order of a–b" (Υ1′) and "~20–30%" (Υ2′) = the closed range [a, b]; "≤ ~10%" (Υ2) = ≤ 10%; Υ1 "close to the rules (≤ 0.02)" = the point FPR ≤ 0.020; Υ4 "inside the zone" = FPR over the truly BENIGN windows the router sent to the LLM (CONFIRM + ESCALATE), after the filter. Every row also prints the numbers, so another criterion can be read from them. Approved by the user on 2026-11-01, after the results; they stay post-hoc.

**P2 — The Gemini LLM-only cost split by where the answer came from.** T5 counts every decided row of the LLM-only file, as in 3B; the reused rows carry the hybrid run's `usageMetadata`.

| rows of the LLM-only Gemini file | calls | cost from usageMetadata USD |
|---|---|---|
| new calls of step 10 | 593 | 1.54 |
| reused from the hybrid run (step 7) | 474 | 1.61 |
| all decided rows (the T5 row) | 1067 | 3.15 |

## Suricata signatures and their class (E5)

Every row lists all its signatures. In a row that excludes engine/decoder events (signature starting with "SURICATA ") they are counted here but never mapped to a window (spec E5 amendment of 2026-10-21). Windows = distinct windows the signature's alerts were mapped to, before the filter.

### suricata (engine events excluded)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-03 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1649 | 0 |
| eval-03 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 112 | 109 |
| eval-03 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-03 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 10 | 10 |
| eval-03 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 2 | 2 |
| eval-03 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

### suricata-tuned (engine events excluded)

| capture | signature | category | class | alerts | windows |
|---|---|---|---|---|---|
| eval-03 | SURICATA TCPv4 invalid checksum | Generic Protocol Command Decode | excluded (engine event; ATTACK_OTHER) | 1649 | 0 |
| eval-03 | LOCAL ICMP_FLOOD - ICMP flood, 200 ICMP packets within 2 s from one source |  | ICMP_FLOOD | 180 | 22 |
| eval-03 | LOCAL PORT_SCAN - port scan, 20 closed-port RST-ACK replies within 2 s to one destination |  | PORT_SCAN | 149 | 3 |
| eval-03 | GPL ICMP PING *NIX | Misc activity | ATTACK_OTHER | 112 | 109 |
| eval-03 | LOCAL SYN_FLOOD - SYN flood, 200 SYN within 2 s from one source |  | SYN_FLOOD | 77 | 13 |
| eval-03 | LOCAL UDP_FLOOD - UDP flood, 400 UDP packets within 2 s from one source |  | UDP_FLOOD | 64 | 10 |
| eval-03 | LOCAL HTTP_FLOOD - HTTP flood, 156 requests within 2 s from one source |  | HTTP_FLOOD | 49 | 35 |
| eval-03 | ET INFO POSSIBLE Web Crawl using Curl | Attempted Information Leak | ATTACK_OTHER | 15 | 15 |
| eval-03 | ET SCAN Potential SSH Scan | Attempted Information Leak | SSH_BRUTEFORCE | 10 | 10 |
| eval-03 | LOCAL SSH_BRUTEFORCE - SSH brute force, 9 connections to 22 within 60 s from one source |  | SSH_BRUTEFORCE | 5 | 2 |
| eval-03 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | Attempted Administrator Privilege Gain | SSH_BRUTEFORCE | 2 | 2 |
| eval-03 | (unmatched: no record of the alert's src_ip contains its timestamp) | | | 0 | |

## Detail per detector (after the filter)

### rules, eval-03

Windows: 1125 | accuracy (secondary): 0.935 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.933 | 0.997 | 0.964 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 1.000 | 0.596 | 0.747 |
| SSH_BRUTEFORCE | 58 | 1.000 | 0.207 | 0.343 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 974 | 1 | 1 | 0 | 1 | 0 | 0 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 23 | 0 | 0 | 0 | 0 | 34 | 0 |
| SSH_BRUTEFORCE | 46 | 0 | 0 | 0 | 0 | 0 | 12 |

### rules-low (H8), eval-03

Windows: 1125 | accuracy (secondary): 0.639 | windows with >1 alert: 118

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.980 | 0.597 | 0.742 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.205 | 0.947 | 0.336 |
| SSH_BRUTEFORCE | 58 | 0.216 | 0.862 | 0.346 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 583 | 1 | 1 | 0 | 1 | 210 | 181 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 3 | 0 | 0 | 0 | 0 | 54 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### gemma3:4b, eval-03

Windows: 1125 | accuracy (secondary): 0.429 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.986 | 0.356 | 0.523 |
| PORT_SCAN | 2 | 0.500 | 1.000 | 0.667 |
| SYN_FLOOD | 10 | 0.006 | 0.200 | 0.012 |
| UDP_FLOOD | 11 | 1.000 | 0.727 | 0.842 |
| ICMP_FLOOD | 10 | 0.889 | 0.800 | 0.842 |
| HTTP_FLOOD | 57 | 0.175 | 1.000 | 0.298 |
| SSH_BRUTEFORCE | 58 | 0.598 | 1.000 | 0.748 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 348 | 2 | 326 | 0 | 1 | 261 | 39 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 2 | 0 | 0 | 8 | 0 |
| UDP_FLOOD | 3 | 0 | 0 | 8 | 0 | 0 | 0 |
| ICMP_FLOOD | 2 | 0 | 0 | 0 | 8 | 0 | 0 |
| HTTP_FLOOD | 0 | 0 | 0 | 0 | 0 | 57 | 0 |
| SSH_BRUTEFORCE | 0 | 0 | 0 | 0 | 0 | 0 | 58 |

### gemini-3.8-flash, eval-03

Windows: 1125 | accuracy (secondary): 0.927 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.989 | 0.926 | 0.957 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.591 | 0.965 | 0.733 |
| SSH_BRUTEFORCE | 58 | 0.617 | 0.862 | 0.719 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 905 | 1 | 1 | 0 | 1 | 38 | 31 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 2 | 0 | 0 | 0 | 0 | 55 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### hybrid gemma3:4b, eval-03

Windows: 1125 | accuracy (secondary): 0.820 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.985 | 0.805 | 0.886 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.249 | 0.947 | 0.394 |
| SSH_BRUTEFORCE | 58 | 0.667 | 0.862 | 0.752 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 786 | 1 | 1 | 0 | 1 | 163 | 25 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 3 | 0 | 0 | 0 | 0 | 54 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### hybrid gemma3:4b H1 (ablation), eval-03

Windows: 1125 | accuracy (secondary): 0.773 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.984 | 0.751 | 0.852 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.208 | 0.947 | 0.341 |
| SSH_BRUTEFORCE | 58 | 0.595 | 0.862 | 0.704 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 734 | 1 | 1 | 0 | 1 | 206 | 34 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 3 | 0 | 0 | 0 | 0 | 54 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### hybrid gemini-3.8-flash, eval-03

Windows: 1125 | accuracy (secondary): 0.931 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.987 | 0.932 | 0.959 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.628 | 0.947 | 0.755 |
| SSH_BRUTEFORCE | 58 | 0.617 | 0.862 | 0.719 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 911 | 1 | 1 | 0 | 1 | 32 | 31 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 3 | 0 | 0 | 0 | 0 | 54 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### hybrid gemini-3.8-flash H1 (ablation), eval-03

Windows: 1125 | accuracy (secondary): 0.930 | windows with >1 alert: 0

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.987 | 0.931 | 0.958 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.621 | 0.947 | 0.750 |
| SSH_BRUTEFORCE | 58 | 0.617 | 0.862 | 0.719 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 910 | 1 | 1 | 0 | 1 | 33 | 31 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 1 | 0 | 0 | 10 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 |
| HTTP_FLOOD | 3 | 0 | 0 | 0 | 0 | 54 | 0 |
| SSH_BRUTEFORCE | 8 | 0 | 0 | 0 | 0 | 0 | 50 |

### suricata, eval-03

Windows: 1125 | accuracy (secondary): 0.780 | windows with >1 alert: 18

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.868 | 0.896 | 0.882 |
| PORT_SCAN | 2 | n/a | 0.000 | 0.000 |
| SYN_FLOOD | 10 | n/a | 0.000 | 0.000 |
| UDP_FLOOD | 11 | n/a | 0.000 | 0.000 |
| ICMP_FLOOD | 10 | n/a | 0.000 | 0.000 |
| HTTP_FLOOD | 57 | n/a | 0.000 | 0.000 |
| SSH_BRUTEFORCE | 58 | 0.300 | 0.052 | 0.088 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 875 | 0 | 0 | 0 | 0 | 0 | 7 | 95 |
| PORT_SCAN | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| SYN_FLOOD | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| UDP_FLOOD | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| HTTP_FLOOD | 52 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| SSH_BRUTEFORCE | 53 | 0 | 0 | 0 | 0 | 0 | 3 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### suricata-tuned, eval-03

Windows: 1125 | accuracy (secondary): 0.837 | windows with >1 alert: 68

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 977 | 0.926 | 0.892 | 0.908 |
| PORT_SCAN | 2 | 0.667 | 1.000 | 0.800 |
| SYN_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| UDP_FLOOD | 11 | 1.000 | 0.909 | 0.952 |
| ICMP_FLOOD | 10 | 0.909 | 1.000 | 0.952 |
| HTTP_FLOOD | 57 | 0.971 | 0.596 | 0.739 |
| SSH_BRUTEFORCE | 58 | 0.417 | 0.086 | 0.143 |
| ATTACK_OTHER | 0 | 0.000 | n/a | 0.000 |

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | ATTACK_OTHER |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 871 | 1 | 1 | 0 | 1 | 1 | 7 | 95 |
| PORT_SCAN | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 10 | 0 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 1 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 |
| HTTP_FLOOD | 19 | 0 | 0 | 0 | 0 | 34 | 0 | 4 |
| SSH_BRUTEFORCE | 51 | 0 | 0 | 0 | 0 | 0 | 5 | 2 |
| ATTACK_OTHER | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
