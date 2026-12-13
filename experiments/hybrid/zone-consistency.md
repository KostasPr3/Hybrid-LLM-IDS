# Zone consistency of the hybrid (report only)

Generated 2026-10-29T23:29:02Z by `scripts/hybrid/zone_consistency.py`, code `00dcd8faa8c975edacced529347a220a12be7786`.

**Report only, asked on 30/10/2026.** No change to the frozen `config/hybrid-zones.json` (`81cb65316363`), the live code or the spec. Whether it becomes a variant (H1b) is decided later. eval-01/02 are the development set (H9).

Rule: for CONFIRM / ESCALATE the LLM's attack answer stands only if its class belongs to a zone that sent the window (SSH zone: SSH_BRUTEFORCE; web zone: HTTP_FLOOD; both: either). Otherwise BENIGN. CLEAR routes unchanged.

## (a) eval-01/02, development set (H9)

Each original hybrid row is followed by its zone-consistent variant. Scored by `eval.compare` after the shared evaluation filter, as in `experiments/evaluation-4a-dev-summary.md`.

### Reading of the rule

| hybrid | windows sent to the LLM | LLM attack answers | turned BENIGN | windows where `route_reason` names fewer zones than the features | of those, decided otherwise by the literal reading |
|---|---|---|---|---|---|
| hybrid gemma3:4b | 434 | 377 | 214 | 52 | 2 |
| hybrid gemini-3.8-flash | 434 | 143 | 31 | 52 | 5 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 434 | 157 | 33 | 52 | 5 |

### T1 — Binary, after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| hybrid gemma3:4b | eval-01 | 66 | 194 | 4 | 757 | 0.254 | 0.943 (66/70) [0.862, 0.978] | 0.400 | 0.204 (194/951) [0.180, 0.231] | 0.756 (6) | – |
| hybrid gemma3:4b | eval-02 | 67 | 158 | 2 | 788 | 0.298 | 0.971 (67/69) [0.900, 0.992] | 0.456 | 0.167 (158/946) [0.145, 0.192] | 0.804 (6) | – |
| hybrid gemma3:4b | pooled | 133 | 352 | 6 | 1545 | 0.274 | 0.957 (133/139) [0.909, 0.980] | 0.426 | 0.186 (352/1897) [0.169, 0.204] | 0.778 (6) | – |
| hybrid gemma3:4b + zone consistency | eval-01 | 66 | 87 | 4 | 864 | 0.431 | 0.943 (66/70) [0.862, 0.978] | 0.592 | 0.091 (87/951) [0.075, 0.111] | 0.783 (6) | – |
| hybrid gemma3:4b + zone consistency | eval-02 | 67 | 51 | 2 | 895 | 0.568 | 0.971 (67/69) [0.900, 0.992] | 0.717 | 0.054 (51/946) [0.041, 0.070] | 0.853 (6) | – |
| hybrid gemma3:4b + zone consistency | pooled | 133 | 138 | 6 | 1759 | 0.491 | 0.957 (133/139) [0.909, 0.980] | 0.649 | 0.073 (138/1897) [0.062, 0.085] | 0.813 (6) | – |
| hybrid gemini-3.8-flash | eval-01 | 66 | 66 | 4 | 885 | 0.500 | 0.943 (66/70) [0.862, 0.978] | 0.653 | 0.069 (66/951) [0.055, 0.087] | 0.794 (6) | – |
| hybrid gemini-3.8-flash | eval-02 | 66 | 53 | 3 | 893 | 0.555 | 0.957 (66/69) [0.880, 0.985] | 0.702 | 0.056 (53/946) [0.043, 0.073] | 0.842 (6) | – |
| hybrid gemini-3.8-flash | pooled | 132 | 119 | 7 | 1778 | 0.526 | 0.950 (132/139) [0.900, 0.975] | 0.677 | 0.063 (119/1897) [0.053, 0.075] | 0.815 (6) | – |
| hybrid gemini-3.8-flash + zone consistency | eval-01 | 66 | 43 | 4 | 908 | 0.606 | 0.943 (66/70) [0.862, 0.978] | 0.737 | 0.045 (43/951) [0.034, 0.060] | 0.825 (6) | – |
| hybrid gemini-3.8-flash + zone consistency | eval-02 | 66 | 45 | 3 | 901 | 0.595 | 0.957 (66/69) [0.880, 0.985] | 0.733 | 0.048 (45/946) [0.036, 0.063] | 0.857 (6) | – |
| hybrid gemini-3.8-flash + zone consistency | pooled | 132 | 88 | 7 | 1809 | 0.600 | 0.950 (132/139) [0.900, 0.975] | 0.735 | 0.046 (88/1897) [0.038, 0.057] | 0.839 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 66 | 76 | 4 | 875 | 0.465 | 0.943 (66/70) [0.862, 0.978] | 0.623 | 0.080 (76/951) [0.064, 0.099] | 0.782 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 67 | 56 | 2 | 890 | 0.545 | 0.971 (67/69) [0.900, 0.992] | 0.698 | 0.059 (56/946) [0.046, 0.076] | 0.842 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 133 | 132 | 6 | 1765 | 0.502 | 0.957 (133/139) [0.909, 0.980] | 0.658 | 0.070 (132/1897) [0.059, 0.082] | 0.808 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | eval-01 | 66 | 52 | 4 | 899 | 0.559 | 0.943 (66/70) [0.862, 0.978] | 0.702 | 0.055 (52/951) [0.042, 0.071] | 0.811 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | eval-02 | 67 | 47 | 2 | 899 | 0.588 | 0.971 (67/69) [0.900, 0.992] | 0.732 | 0.050 (47/946) [0.038, 0.065] | 0.859 (6) | – |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | pooled | 133 | 99 | 6 | 1798 | 0.573 | 0.957 (133/139) [0.909, 0.980] | 0.717 | 0.052 (99/1897) [0.043, 0.063] | 0.833 (6) | – |

### T2 — Recall per class, after the filter

| class | capture | hybrid gemma3:4b | hybrid gemma3:4b + zone consistency | hybrid gemini-3.8-flash | hybrid gemini-3.8-flash + zone consistency | hybrid gemini-3.8-flash maxtok2048 (sensitivity) | hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency |
|---|---|---|---|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] | 1.000 (22/22) [0.851, 1.000] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] |
| HTTP_FLOOD | eval-02 | 1.000 (16/16) [0.806, 1.000] | 1.000 (16/16) [0.806, 1.000] | 0.938 (15/16) [0.717, 0.989] | 0.938 (15/16) [0.717, 0.989] | 1.000 (16/16) [0.806, 1.000] | 1.000 (16/16) [0.806, 1.000] |
| HTTP_FLOOD | pooled | 0.969 (31/32) [0.843, 0.994] | 0.969 (31/32) [0.843, 0.994] | 0.938 (30/32) [0.799, 0.983] | 0.938 (30/32) [0.799, 0.983] | 0.969 (31/32) [0.843, 0.994] | 0.969 (31/32) [0.843, 0.994] |
| SSH_BRUTEFORCE | eval-01 | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | eval-02 | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] | 0.889 (16/18) [0.672, 0.969] |
| SSH_BRUTEFORCE | pooled | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] | 0.889 (32/36) [0.747, 0.956] |

### T4 — SSH_BRUTEFORCE time to detect (`ttd_s`, s, one value per episode)

| detector | eval-01 | eval-02 |
|---|---|---|
| hybrid gemma3:4b | 13 | 14 |
| hybrid gemma3:4b + zone consistency | 13 | 14 |
| hybrid gemini-3.8-flash | 13 | 14 |
| hybrid gemini-3.8-flash + zone consistency | 13 | 14 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | 13 | 14 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | 13 | 14 |

### Attack windows lost against the original hybrid, per class (after the filter)

A window is lost when the original hybrid detected it and the variant calls it BENIGN. Also shown: the false positives the variant removes.

| hybrid | capture | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE | FP removed |
|---|---|---|---|---|---|---|---|---|
| hybrid gemma3:4b | eval-01 | 0 / 3 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 107 |
| hybrid gemma3:4b | eval-02 | 0 / 2 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 107 |
| hybrid gemma3:4b | pooled | 0 / 5 | 0 / 22 | 0 / 22 | 0 / 22 | 0 / 32 | 0 / 36 | 214 |
| hybrid gemini-3.8-flash | eval-01 | 0 / 3 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 23 |
| hybrid gemini-3.8-flash | eval-02 | 0 / 2 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 8 |
| hybrid gemini-3.8-flash | pooled | 0 / 5 | 0 / 22 | 0 / 22 | 0 / 22 | 0 / 32 | 0 / 36 | 31 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 0 / 3 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 24 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 0 / 2 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 16 | 0 / 18 | 9 |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 0 / 5 | 0 / 22 | 0 / 22 | 0 / 22 | 0 / 32 | 0 / 36 | 33 |

### T6b — FPR per source, and the client's ESCALATE windows by zone

FPR per source of the hybrid rows (the same numbers as in T3, side by side):

| detector | capture | client 192.168.56.40 | attacker 192.168.56.10 outside episodes | all BENIGN windows |
|---|---|---|---|---|
| hybrid gemma3:4b | eval-01 | 0.424 (192/453) [0.379, 0.470] | 1.000 (2/2) [0.342, 1.000] | 0.204 (194/951) [0.180, 0.231] |
| hybrid gemma3:4b | eval-02 | 0.347 (157/452) [0.305, 0.392] | 1.000 (1/1) [0.207, 1.000] | 0.167 (158/946) [0.145, 0.192] |
| hybrid gemma3:4b | pooled | 0.386 (349/905) [0.354, 0.418] | 1.000 (3/3) [0.439, 1.000] | 0.186 (352/1897) [0.169, 0.204] |
| hybrid gemma3:4b + zone consistency | eval-01 | 0.188 (85/453) [0.154, 0.226] | 1.000 (2/2) [0.342, 1.000] | 0.091 (87/951) [0.075, 0.111] |
| hybrid gemma3:4b + zone consistency | eval-02 | 0.111 (50/452) [0.085, 0.143] | 1.000 (1/1) [0.207, 1.000] | 0.054 (51/946) [0.041, 0.070] |
| hybrid gemma3:4b + zone consistency | pooled | 0.149 (135/905) [0.127, 0.174] | 1.000 (3/3) [0.439, 1.000] | 0.073 (138/1897) [0.062, 0.085] |
| hybrid gemini-3.8-flash | eval-01 | 0.141 (64/453) [0.112, 0.176] | 1.000 (2/2) [0.342, 1.000] | 0.069 (66/951) [0.055, 0.087] |
| hybrid gemini-3.8-flash | eval-02 | 0.115 (52/452) [0.089, 0.148] | 1.000 (1/1) [0.207, 1.000] | 0.056 (53/946) [0.043, 0.073] |
| hybrid gemini-3.8-flash | pooled | 0.128 (116/905) [0.108, 0.152] | 1.000 (3/3) [0.439, 1.000] | 0.063 (119/1897) [0.053, 0.075] |
| hybrid gemini-3.8-flash + zone consistency | eval-01 | 0.091 (41/453) [0.067, 0.120] | 1.000 (2/2) [0.342, 1.000] | 0.045 (43/951) [0.034, 0.060] |
| hybrid gemini-3.8-flash + zone consistency | eval-02 | 0.097 (44/452) [0.073, 0.128] | 1.000 (1/1) [0.207, 1.000] | 0.048 (45/946) [0.036, 0.063] |
| hybrid gemini-3.8-flash + zone consistency | pooled | 0.094 (85/905) [0.077, 0.115] | 1.000 (3/3) [0.439, 1.000] | 0.046 (88/1897) [0.038, 0.057] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-01 | 0.163 (74/453) [0.132, 0.200] | 1.000 (2/2) [0.342, 1.000] | 0.080 (76/951) [0.064, 0.099] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | eval-02 | 0.122 (55/452) [0.095, 0.155] | 1.000 (1/1) [0.207, 1.000] | 0.059 (56/946) [0.046, 0.076] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) | pooled | 0.143 (129/905) [0.121, 0.167] | 1.000 (3/3) [0.439, 1.000] | 0.070 (132/1897) [0.059, 0.082] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | eval-01 | 0.110 (50/453) [0.085, 0.143] | 1.000 (2/2) [0.342, 1.000] | 0.055 (52/951) [0.042, 0.071] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | eval-02 | 0.102 (46/452) [0.077, 0.133] | 1.000 (1/1) [0.207, 1.000] | 0.050 (47/946) [0.038, 0.065] |
| hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency | pooled | 0.106 (96/905) [0.088, 0.128] | 1.000 (3/3) [0.439, 1.000] | 0.052 (99/1897) [0.043, 0.063] |

The client's (192.168.56.40) ESCALATE windows by the zone whose ESCALATE band holds them (SSH: `ssh_bruteforce` [3, 9), web: `http_flood` [45, 78)), and how many each hybrid turned into a false positive (after the filter). All of them are true BENIGN (T6).

| capture | band | ESCALATE windows | FP hybrid gemma3:4b | FP hybrid gemma3:4b + zone consistency | FP hybrid gemini-3.8-flash | FP hybrid gemini-3.8-flash + zone consistency | FP hybrid gemini-3.8-flash maxtok2048 (sensitivity) | FP hybrid gemini-3.8-flash maxtok2048 (sensitivity) + zone consistency |
|---|---|---|---|---|---|---|---|---|
| eval-01 | SSH only | 142 (62.3%) | 124 | 17 | 39 | 16 | 47 | 23 |
| eval-01 | web only | 48 (21.1%) | 40 | 40 | 3 | 3 | 5 | 5 |
| eval-01 | both | 38 (16.7%) | 28 | 28 | 22 | 22 | 22 | 22 |
| eval-02 | SSH only | 136 (76.4%) | 121 | 14 | 35 | 27 | 38 | 29 |
| eval-02 | web only | 28 (15.7%) | 23 | 23 | 7 | 7 | 7 | 7 |
| eval-02 | both | 14 (7.9%) | 13 | 13 | 10 | 10 | 10 | 10 |
| pooled | SSH only | 278 (68.5%) | 245 | 31 | 74 | 43 | 85 | 52 |
| pooled | web only | 76 (18.7%) | 63 | 63 | 10 | 10 | 12 | 12 |
| pooled | both | 52 (12.8%) | 41 | 41 | 32 | 32 | 32 | 32 |

## (b) The A4 replay of the E7 capture (`experiments/hybrid/a4/alerts_e7.jsonl`)

Only the alerts are in the file (an LLM BENIGN answer leaves no line), so the zones come from `route_reason`. In the dry-run every alert is a block request (`--cooldown 0`): a source is blocked from its first alert. An ESCALATE alert whose `route_reason` names `http_flood` may also lie in the SSH band (the router names only the first zone it checks); the file cannot tell, so the literal reading may drop an SSH_BRUTEFORCE answer that the reading on features would keep.

| source | alerts (original hybrid) | kept with zone consistency | by route and class (kept / all) | first alert (window, output) original | first alert kept |
|---|---|---|---|---|---|
| 192.168.56.40 | 36 | 25 | ESCALATE http_flood → HTTP_FLOOD: 22/22; ESCALATE http_flood → SSH_BRUTEFORCE: 0/1; ESCALATE ssh_bruteforce → HTTP_FLOOD: 0/10; ESCALATE ssh_bruteforce → SSH_BRUTEFORCE: 3/3 | 21:31:16–21:31:18 (HTTP_FLOOD), 22:17:22.973 | 21:31:16–21:31:18 (HTTP_FLOOD), 22:17:22.973 |
| 192.168.56.10 | 24 | 24 | CLEAR_ATTACK http_flood → HTTP_FLOOD: 15/15; CLEAR_ATTACK ssh_bruteforce → SSH_BRUTEFORCE: 3/3; CONFIRM ssh_bruteforce → SSH_BRUTEFORCE: 4/4; ESCALATE ssh_bruteforce → SSH_BRUTEFORCE: 2/2 | 21:31:50–21:31:52 (SSH_BRUTEFORCE), 22:17:59.889 | 21:31:50–21:31:52 (SSH_BRUTEFORCE), 22:17:59.889 |
