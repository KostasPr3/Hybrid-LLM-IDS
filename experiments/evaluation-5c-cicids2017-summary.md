# Phase 5C A4: CIC-IDS2017 test part, conditions T and R

Generated 2026-11-24T07:42:48Z by `python -m ptyxiaki.eval.cicids2017_a4 summary`. Spec `docs/specs/phase-5c-cicids2017.md` (C7-C11, amendments of 2026-11-22 and 2026-11-22 (b)); tag `prereg-cicids2017`. Freeze list `experiments/cicids2017/freeze.json`, SHA-256 `395ae807a429802d16adb9946ac6c45889e4573972286342ff78d61e2974cf7f`, checked before every run and before this summary.

Scored windows of the test part (OUT_OF_SCOPE never scored): BENIGN 468,406, HTTP_FLOOD 583, PORT_SCAN 156, SSH_BRUTEFORCE 915. Per day: tuesday BENIGN 115,685, SSH_BRUTEFORCE 915; wednesday BENIGN 274,212, HTTP_FLOOD 288; friday BENIGN 78,509, HTTP_FLOOD 295, PORT_SCAN 156.

T = the lab exactly as frozen (rule defaults, `config/hybrid-zones.json`, the 5A models, the lab `local.rules`); R = recalibrated on the calibration part (A3). The prompt is v2 in both; the LLM gets no CIC-specific knowledge. Suricata ET Open without local rules is the same run in both conditions. Every detector is scored through the same evaluation filter with the `cicids2017` site profile (protected hosts 192.168.10.3, .50, .51; no whitelist). Intervals are Wilson 95%.

## Main tables (labels as they are)

Every scored test window, labels as labelled (C6 main).

### T1: binary (attack vs BENIGN)

| detector | cond. | precision | recall [95% CI] | F1 | FPR [95% CI] | TP | FN | FP |
|---|---|---|---|---|---|---|---|---|
| Random Forest | R | 0.432 | 0.849 [0.831, 0.866] | 0.573 | 0.004 [0.004, 0.004] | 1,405 | 249 | 1,845 |
| Random Forest | T | 0.013 | 0.800 [0.780, 0.818] | 0.026 | 0.212 [0.211, 0.213] | 1,323 | 331 | 99,335 |
| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – | – | – | – |
| Suricata (ET Open + local.rules) ‡ | T | – | – | – | – | – | – | – |
| Suricata (ET Open) | both | 0.115 | 0.030 [0.023, 0.040] | 0.048 | 0.001 [0.001, 0.001] | 50 | 1,604 | 385 |
| XGBoost | R | 0.454 | 0.938 [0.926, 0.949] | 0.612 | 0.004 [0.004, 0.004] | 1,552 | 102 | 1,863 |
| XGBoost | T | 0.005 | 0.857 [0.839, 0.873] | 0.009 | 0.662 [0.661, 0.663] | 1,417 | 237 | 310,103 |
| hybrid gemma3:4b (H1, ablation) | R | 0.981 | 0.784 [0.764, 0.803] | 0.872 | 0.000 [0.000, 0.000] | 1,297 | 357 | 25 |
| hybrid gemma3:4b (H1, ablation) | T | 0.427 | 0.785 [0.765, 0.804] | 0.553 | 0.004 [0.004, 0.004] | 1,299 | 355 | 1,743 |
| hybrid gemma3:4b (H1b) | R | 0.981 | 0.784 [0.764, 0.803] | 0.872 | 0.000 [0.000, 0.000] | 1,297 | 357 | 25 |
| hybrid gemma3:4b (H1b) | T | 0.425 | 0.780 [0.759, 0.799] | 0.550 | 0.004 [0.004, 0.004] | 1,290 | 364 | 1,743 |
| rules | R | 0.980 | 0.644 [0.621, 0.667] | 0.777 | 0.000 [0.000, 0.000] | 1,065 | 589 | 22 |
| rules | T | 0.393 | 0.681 [0.659, 0.703] | 0.499 | 0.004 [0.004, 0.004] | 1,127 | 527 | 1,738 |

### T2: per class (recall [95% CI] / precision)

| detector | cond. | SSH_BRUTEFORCE | HTTP_FLOOD | PORT_SCAN | windows called ATTACK_OTHER (Suricata) |
|---|---|---|---|---|---|
| Random Forest | R | 0.978 [0.966, 0.986] / 0.987 | 0.772 [0.736, 0.804] / 1.000 | 0.385 [0.312, 0.463] / 0.032 | 0 |
| Random Forest | T | 0.975 [0.963, 0.983] / 0.009 | 0.540 [0.500, 0.580] / 0.978 | 0.391 [0.318, 0.469] / 0.210 | 0 |
| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – |
| Suricata (ET Open + local.rules) ‡ | T | – | – | – | – |
| Suricata (ET Open) | both | 0.016 [0.010, 0.027] / 1.000 | 0.017 [0.009, 0.031] / 1.000 | 0.135 [0.090, 0.197] / 1.000 | 389 |
| XGBoost | R | 0.995 [0.987, 0.998] / 0.913 | 0.889 [0.860, 0.912] / 0.979 | 0.353 [0.282, 0.430] / 0.029 | 0 |
| XGBoost | T | 0.991 [0.983, 0.996] / 0.003 | 0.549 [0.508, 0.589] / 0.710 | 0.596 [0.518, 0.670] / 0.011 | 0 |
| hybrid gemma3:4b (H1, ablation) | R | 0.995 [0.987, 0.998] / 0.947 | 0.504 [0.464, 0.545] / 0.990 | 0.404 [0.330, 0.482] / 0.984 | 0 |
| hybrid gemma3:4b (H1, ablation) | T | 0.997 [0.990, 0.999] / 0.958 | 0.509 [0.469, 0.550] / 0.974 | 0.455 [0.379, 0.533] / 0.041 | 0 |
| hybrid gemma3:4b (H1b) | R | 0.995 [0.987, 0.998] / 0.947 | 0.504 [0.464, 0.545] / 0.990 | 0.404 [0.330, 0.482] / 0.984 | 0 |
| hybrid gemma3:4b (H1b) | T | 0.997 [0.990, 0.999] / 0.958 | 0.509 [0.469, 0.550] / 0.974 | 0.404 [0.330, 0.482] / 0.037 | 0 |
| rules | R | 0.995 [0.987, 0.998] / 0.946 | 0.103 [0.081, 0.130] / 0.984 | 0.404 [0.330, 0.482] / 0.984 | 0 |
| rules | T | 0.995 [0.987, 0.998] / 0.951 | 0.218 [0.186, 0.253] / 0.962 | 0.404 [0.330, 0.482] / 0.037 | 0 |

‡ Empty: the run of Suricata (ET Open + local.rules) R on wednesday; Suricata (ET Open + local.rules) T on friday was not completed for a technical reason (section "Runs not completed"); the days it covers are in "T1 per day".

## T1 per day (attack vs BENIGN)

Each test day on its own. A row marked ‡ is a day whose run was not completed for a technical reason (section "Runs not completed"): it is left empty.

| day | detector | cond. | precision | recall [95% CI] | F1 | FPR [95% CI] | TP | FN | FP | note |
|---|---|---|---|---|---|---|---|---|---|---|
| tuesday | Random Forest | R | 0.684 | 0.978 [0.966, 0.986] | 0.805 | 0.004 [0.003, 0.004] | 895 | 20 | 413 |  |
| tuesday | Random Forest | T | 0.038 | 0.975 [0.963, 0.983] | 0.073 | 0.197 [0.195, 0.199] | 892 | 23 | 22,784 |  |
| tuesday | Suricata (ET Open + local.rules) | R | 0.870 | 0.630 [0.598, 0.660] | 0.731 | 0.001 [0.001, 0.001] | 576 | 339 | 86 |  |
| tuesday | Suricata (ET Open + local.rules) | T | 0.825 | 0.619 [0.587, 0.649] | 0.707 | 0.001 [0.001, 0.001] | 566 | 349 | 120 |  |
| tuesday | Suricata (ET Open) | both | 0.152 | 0.016 [0.010, 0.027] | 0.030 | 0.001 [0.001, 0.001] | 15 | 900 | 84 |  |
| tuesday | XGBoost | R | 0.684 | 0.996 [0.989, 0.998] | 0.811 | 0.004 [0.003, 0.004] | 911 | 4 | 420 |  |
| tuesday | XGBoost | T | 0.012 | 0.991 [0.983, 0.996] | 0.024 | 0.648 [0.645, 0.650] | 907 | 8 | 74,910 |  |
| tuesday | hybrid gemma3:4b (H1, ablation) | R | 0.977 | 0.995 [0.987, 0.998] | 0.986 | 0.000 [0.000, 0.000] | 910 | 5 | 21 |  |
| tuesday | hybrid gemma3:4b (H1, ablation) | T | 0.678 | 0.997 [0.990, 0.999] | 0.807 | 0.004 [0.003, 0.004] | 912 | 3 | 434 |  |
| tuesday | hybrid gemma3:4b (H1b) | R | 0.977 | 0.995 [0.987, 0.998] | 0.986 | 0.000 [0.000, 0.000] | 910 | 5 | 21 |  |
| tuesday | hybrid gemma3:4b (H1b) | T | 0.678 | 0.997 [0.990, 0.999] | 0.807 | 0.004 [0.003, 0.004] | 912 | 3 | 434 |  |
| tuesday | rules | R | 0.978 | 0.995 [0.987, 0.998] | 0.986 | 0.000 [0.000, 0.000] | 910 | 5 | 20 |  |
| tuesday | rules | T | 0.679 | 0.995 [0.987, 0.998] | 0.807 | 0.004 [0.003, 0.004] | 910 | 5 | 431 |  |
| wednesday | Random Forest | R | 0.124 | 0.538 [0.480, 0.595] | 0.202 | 0.004 [0.004, 0.004] | 155 | 133 | 1,093 |  |
| wednesday | Random Forest | T | 0.001 | 0.181 [0.140, 0.229] | 0.002 | 0.215 [0.214, 0.217] | 52 | 236 | 59,059 |  |
| wednesday | Suricata (ET Open + local.rules) ‡ | R | – | – | – | – | – | – | – | not completed for a technical reason |
| wednesday | Suricata (ET Open + local.rules) | T | 0.021 | 0.035 [0.019, 0.063] | 0.026 | 0.002 [0.002, 0.002] | 10 | 278 | 457 |  |
| wednesday | Suricata (ET Open) | both | 0.000 | 0.000 [0.000, 0.013] | 0.000 | 0.001 [0.001, 0.001] | 0 | 288 | 258 |  |
| wednesday | XGBoost | R | 0.168 | 0.774 [0.723, 0.819] | 0.276 | 0.004 [0.004, 0.004] | 223 | 65 | 1,103 |  |
| wednesday | XGBoost | T | 0.000 | 0.212 [0.169, 0.263] | 0.001 | 0.663 [0.661, 0.664] | 61 | 227 | 181,666 |  |
| wednesday | hybrid gemma3:4b (H1, ablation) | R | 0.833 | 0.069 [0.045, 0.105] | 0.128 | 0.000 [0.000, 0.000] | 20 | 268 | 4 |  |
| wednesday | hybrid gemma3:4b (H1, ablation) | T | 0.024 | 0.083 [0.057, 0.121] | 0.038 | 0.003 [0.003, 0.004] | 24 | 264 | 957 |  |
| wednesday | hybrid gemma3:4b (H1b) | R | 0.833 | 0.069 [0.045, 0.105] | 0.128 | 0.000 [0.000, 0.000] | 20 | 268 | 4 |  |
| wednesday | hybrid gemma3:4b (H1b) | T | 0.023 | 0.080 [0.054, 0.117] | 0.036 | 0.003 [0.003, 0.004] | 23 | 265 | 957 |  |
| wednesday | rules | R | 0.714 | 0.017 [0.007, 0.040] | 0.034 | 0.000 [0.000, 0.000] | 5 | 283 | 2 |  |
| wednesday | rules | T | 0.014 | 0.049 [0.029, 0.080] | 0.022 | 0.003 [0.003, 0.004] | 14 | 274 | 958 |  |
| friday | Random Forest | R | 0.512 | 0.787 [0.747, 0.822] | 0.620 | 0.004 [0.004, 0.005] | 355 | 96 | 339 |  |
| friday | Random Forest | T | 0.021 | 0.840 [0.804, 0.871] | 0.041 | 0.223 [0.220, 0.226] | 379 | 72 | 17,492 |  |
| friday | Suricata (ET Open + local.rules) | R | 0.801 | 0.401 [0.357, 0.447] | 0.535 | 0.001 [0.000, 0.001] | 181 | 270 | 45 |  |
| friday | Suricata (ET Open + local.rules) ‡ | T | – | – | – | – | – | – | – | not completed for a technical reason |
| friday | Suricata (ET Open) | both | 0.449 | 0.078 [0.056, 0.106] | 0.132 | 0.001 [0.000, 0.001] | 35 | 416 | 43 |  |
| friday | XGBoost | R | 0.551 | 0.927 [0.899, 0.947] | 0.691 | 0.004 [0.004, 0.005] | 418 | 33 | 340 |  |
| friday | XGBoost | T | 0.008 | 0.996 [0.984, 0.999] | 0.016 | 0.682 [0.679, 0.685] | 449 | 2 | 53,527 |  |
| friday | hybrid gemma3:4b (H1, ablation) | R | 1.000 | 0.814 [0.775, 0.847] | 0.897 | 0.000 [0.000, 0.000] | 367 | 84 | 0 |  |
| friday | hybrid gemma3:4b (H1, ablation) | T | 0.508 | 0.805 [0.766, 0.839] | 0.623 | 0.004 [0.004, 0.005] | 363 | 88 | 352 |  |
| friday | hybrid gemma3:4b (H1b) | R | 1.000 | 0.814 [0.775, 0.847] | 0.897 | 0.000 [0.000, 0.000] | 367 | 84 | 0 |  |
| friday | hybrid gemma3:4b (H1b) | T | 0.502 | 0.787 [0.747, 0.822] | 0.613 | 0.004 [0.004, 0.005] | 355 | 96 | 352 |  |
| friday | rules | R | 1.000 | 0.333 [0.291, 0.377] | 0.499 | 0.000 [0.000, 0.000] | 150 | 301 | 0 |  |
| friday | rules | T | 0.368 | 0.450 [0.405, 0.496] | 0.405 | 0.004 [0.004, 0.005] | 203 | 248 | 349 |  |

## T3: FPR per source group

| detector | cond. | NAT address | other external | other internal | victim servers |
|---|---|---|---|---|---|
| Random Forest | R | 0.005 (12/2,211) | 0.000 (0/369,179) | 0.026 (1,833/71,446) | 0.000 (0/25,570) |
| Random Forest | T | 0.348 (769/2,211) | 0.233 (86,090/369,179) | 0.137 (9,819/71,446) | 0.104 (2,657/25,570) |
| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – |
| Suricata (ET Open + local.rules) ‡ | T | – | – | – | – |
| Suricata (ET Open) | both | 0.000 (0/2,211) | 0.000 (87/369,179) | 0.002 (146/71,446) | 0.006 (152/25,570) |
| XGBoost | R | 0.009 (19/2,211) | 0.000 (0/369,179) | 0.026 (1,844/71,446) | 0.000 (0/25,570) |
| XGBoost | T | 0.417 (923/2,211) | 0.739 (272,659/369,179) | 0.442 (31,601/71,446) | 0.192 (4,920/25,570) |
| hybrid gemma3:4b (H1, ablation) | R | 0.009 (21/2,211) | 0.000 (0/369,179) | 0.000 (4/71,446) | 0.000 (0/25,570) |
| hybrid gemma3:4b (H1, ablation) | T | 0.010 (22/2,211) | 0.001 (392/369,179) | 0.018 (1,279/71,446) | 0.002 (50/25,570) |
| hybrid gemma3:4b (H1b) | R | 0.009 (21/2,211) | 0.000 (0/369,179) | 0.000 (4/71,446) | 0.000 (0/25,570) |
| hybrid gemma3:4b (H1b) | T | 0.010 (22/2,211) | 0.001 (392/369,179) | 0.018 (1,279/71,446) | 0.002 (50/25,570) |
| rules | R | 0.009 (20/2,211) | 0.000 (0/369,179) | 0.000 (2/71,446) | 0.000 (0/25,570) |
| rules | T | 0.009 (20/2,211) | 0.001 (392/369,179) | 0.018 (1,276/71,446) | 0.002 (50/25,570) |

## T4: episodes (test part), time to first detection

Each in-scope episode of the amended manifests, clipped to the test part lines it overlaps (SSH-Patator and DDoS LOIT: their second half; the port-scan runs 2, 4, 6, 9; GoldenEye). Windows: test windows of the episode's source and class that overlap it. TTD = the first window_end predicted as the class, minus the clipped start (traffic time); cells are `TTD s (detected/windows)`, `missed` if none.

| day | episode | class | start (local) | length s | windows | rules T | Random Forest T | XGBoost T | rules R | Random Forest R | XGBoost R | Suricata (ET Open) both | Suricata (ET Open + local.rules) T | Suricata (ET Open + local.rules) R | hybrid gemma3:4b (H1b) T | hybrid gemma3:4b (H1b) R |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tuesday | SSH-Patator | SSH_BRUTEFORCE | 14:40:13 | 1873 | 915 | 2 (910/915) | 2 (892/915) | 2 (907/915) | 2 (910/915) | 2 (895/915) | 2 (910/915) | 110 (15/915) | 4 (566/915) | 2 (576/915) | 2 (912/915) | 2 (910/915) |
| wednesday | DoS GoldenEye | HTTP_FLOOD | 11:10:03 | 606 | 288 | 169 (14/288) | 169 (20/288) | 169 (25/288) | 169 (5/288) | 5 (155/288) | 3 (223/288) | missed (0/288) | 259 (6/288) | – (‡) | 15 (23/288) | 169 (20/288) |
| friday | PortScan | PORT_SCAN | 13:58:52 | 104 | 44 | missed (0/44) | missed (0/44) | 2 (23/44) | missed (0/44) | 2 (14/44) | 2 (13/44) | missed (0/44) | – (‡) | missed (0/44) | missed (0/44) | missed (0/44) |
| friday | PortScan | PORT_SCAN | 14:17:09 | 119 | 29 | missed (0/29) | missed (0/29) | missed (0/29) | missed (0/29) | 6 (7/29) | 6 (7/29) | missed (0/29) | – (‡) | missed (0/29) | missed (0/29) | missed (0/29) |
| friday | PortScan | PORT_SCAN | 14:54:15 | 105 | 52 | 3 (52/52) | 3 (52/52) | 3 (52/52) | 3 (52/52) | 3 (12/52) | 3 (8/52) | 3 (11/52) | – (‡) | 3 (52/52) | 3 (52/52) | 3 (52/52) |
| friday | PortScan | PORT_SCAN | 15:21:25 | 156 | 31 | 38 (11/31) | 38 (9/31) | 38 (18/31) | 38 (11/31) | 38 (27/31) | 38 (27/31) | 38 (10/31) | – (‡) | 38 (12/31) | 38 (11/31) | 38 (11/31) |
| friday | DDoS LOIT | HTTP_FLOOD | 16:06:22 | 590 | 295 | 4 (113/295) | 2 (295/295) | 2 (295/295) | 4 (55/295) | 2 (295/295) | 2 (295/295) | 14 (10/295) | – (‡) | 20 (55/295) | 2 (274/295) | 2 (274/295) |

## C6 sensitivity (pre-registered, amendment decision 6): without the attack windows that `window_is_empty` marks

Left out: HTTP_FLOOD 88, PORT_SCAN 39, SSH_BRUTEFORCE 309 test windows (an attack label with none of that attack's traffic in the window). BENIGN windows unchanged, so FPR is the same as in the main table.

### T1: binary (attack vs BENIGN)

| detector | cond. | precision | recall [95% CI] | F1 | FPR [95% CI] | TP | FN | FP |
|---|---|---|---|---|---|---|---|---|
| Random Forest | R | 0.377 | 0.916 [0.899, 0.931] | 0.534 | 0.004 [0.004, 0.004] | 1,116 | 102 | 1,845 |
| Random Forest | T | 0.010 | 0.816 [0.793, 0.837] | 0.020 | 0.212 [0.211, 0.213] | 994 | 224 | 99,335 |
| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – | – | – | – |
| Suricata (ET Open + local.rules) ‡ | T | – | – | – | – | – | – | – |
| Suricata (ET Open) | both | 0.115 | 0.041 [0.031, 0.054] | 0.060 | 0.001 [0.001, 0.001] | 50 | 1,168 | 385 |
| XGBoost | R | 0.395 | 0.999 [0.995, 1.000] | 0.566 | 0.004 [0.004, 0.004] | 1,217 | 1 | 1,863 |
| XGBoost | T | 0.003 | 0.855 [0.834, 0.873] | 0.007 | 0.662 [0.661, 0.663] | 1,041 | 177 | 310,103 |
| hybrid gemma3:4b (H1, ablation) | R | 0.975 | 0.809 [0.786, 0.830] | 0.884 | 0.000 [0.000, 0.000] | 985 | 233 | 25 |
| hybrid gemma3:4b (H1, ablation) | T | 0.362 | 0.810 [0.787, 0.831] | 0.500 | 0.004 [0.004, 0.004] | 987 | 231 | 1,743 |
| hybrid gemma3:4b (H1b) | R | 0.975 | 0.809 [0.786, 0.830] | 0.884 | 0.000 [0.000, 0.000] | 985 | 233 | 25 |
| hybrid gemma3:4b (H1b) | T | 0.360 | 0.804 [0.781, 0.825] | 0.497 | 0.004 [0.004, 0.004] | 979 | 239 | 1,743 |
| rules | R | 0.972 | 0.618 [0.591, 0.645] | 0.756 | 0.000 [0.000, 0.000] | 753 | 465 | 22 |
| rules | T | 0.319 | 0.669 [0.642, 0.695] | 0.432 | 0.004 [0.004, 0.004] | 815 | 403 | 1,738 |

### T2: per class (recall [95% CI] / precision)

| detector | cond. | SSH_BRUTEFORCE | HTTP_FLOOD | PORT_SCAN | windows called ATTACK_OTHER (Suricata) |
|---|---|---|---|---|---|
| Random Forest | R | 1.000 [0.994, 1.000] / 0.981 | 0.909 [0.881, 0.931] / 1.000 | 0.513 [0.423, 0.602] / 0.032 | 0 |
| Random Forest | T | 0.985 [0.972, 0.992] / 0.006 | 0.636 [0.593, 0.678] / 0.978 | 0.521 [0.432, 0.610] / 0.210 | 0 |
| Suricata (ET Open + local.rules) ‡ | R | – | – | – | – |
| Suricata (ET Open + local.rules) ‡ | T | – | – | – | – |
| Suricata (ET Open) | both | 0.025 [0.015, 0.040] / 1.000 | 0.020 [0.011, 0.037] / 1.000 | 0.179 [0.120, 0.259] / 1.000 | 389 |
| XGBoost | R | 1.000 [0.994, 1.000] / 0.883 | 1.000 [0.992, 1.000] / 0.978 | 0.470 [0.382, 0.560] / 0.029 | 0 |
| XGBoost | T | 1.000 [0.994, 1.000] / 0.002 | 0.646 [0.603, 0.687] / 0.710 | 0.675 [0.586, 0.753] / 0.009 | 0 |
| hybrid gemma3:4b (H1, ablation) | R | 1.000 [0.994, 1.000] / 0.934 | 0.594 [0.550, 0.636] / 0.990 | 0.538 [0.448, 0.626] / 0.984 | 0 |
| hybrid gemma3:4b (H1, ablation) | T | 1.000 [0.994, 1.000] / 0.945 | 0.600 [0.556, 0.642] / 0.974 | 0.598 [0.508, 0.683] / 0.041 | 0 |
| hybrid gemma3:4b (H1b) | R | 1.000 [0.994, 1.000] / 0.934 | 0.594 [0.550, 0.636] / 0.990 | 0.538 [0.448, 0.626] / 0.984 | 0 |
| hybrid gemma3:4b (H1b) | T | 1.000 [0.994, 1.000] / 0.945 | 0.600 [0.556, 0.642] / 0.974 | 0.538 [0.448, 0.626] / 0.037 | 0 |
| rules | R | 1.000 [0.994, 1.000] / 0.932 | 0.121 [0.095, 0.153] / 0.984 | 0.538 [0.448, 0.626] / 0.984 | 0 |
| rules | T | 1.000 [0.994, 1.000] / 0.940 | 0.257 [0.220, 0.297] / 0.962 | 0.538 [0.448, 0.626] / 0.037 | 0 |

‡ Empty: the run of Suricata (ET Open + local.rules) R on wednesday; Suricata (ET Open + local.rules) T on friday was not completed for a technical reason (section "Runs not completed"); the days it covers are in "T1 per day".

## Cost per window

| detector | cond. | cost |
|---|---|---|
| rules | T | 0.045 ms mean, p95 0.051 ms (engine + filter, 470,060 windows) |
| Random Forest | T | 30.09 ms mean, p95 32.31 ms (one window at a time, first 2,000 windows); batch run 101.6 s for 470,060 |
| XGBoost | T | 1.09 ms mean, p95 1.46 ms (one window at a time, first 2,000 windows); batch run 53.3 s for 470,060 |
| rules | R | 0.044 ms mean, p95 0.050 ms (engine + filter, 470,060 windows) |
| Random Forest | R | 29.92 ms mean, p95 32.07 ms (one window at a time, first 2,000 windows); batch run 91.8 s for 470,060 |
| XGBoost | R | 1.05 ms mean, p95 1.83 ms (one window at a time, first 2,000 windows); batch run 35.8 s for 470,060 |
| Suricata (ET Open) | both | offline on the three whole PCAPs (every window, not only the test part): 35,338,706 packets in 93 min of wall time on the Defender (4 vCPU / 3072 MB, rules loaded once per day, chunks streamed from the host), 11.84 ms per scored test window as an upper bound |
| Suricata (ET Open + local.rules) | T | ‡ friday not completed for a technical reason; offline on the whole PCAPs (every window, not only the test part): 25,340,832 packets in 59 min of wall time on the Defender (4 vCPU / 3072 MB, rules loaded once per day, chunks streamed from the host),  |
| Suricata (ET Open + local.rules) | R | ‡ wednesday not completed for a technical reason; offline on the whole PCAPs (every window, not only the test part): 21,549,828 packets in 75 min of wall time on the Defender (2 vCPU / 3072 MB, rules loaded once per day, chunks streamed from the host),  |
| hybrid gemma3:4b (H1b) | T | 362 LLM calls for 470,060 windows (0.08%); latency mean 4.8 s, p95 5.2 s; routes written {'CLEAR_ATTACK': 5890, 'CONFIRM': 113, 'ESCALATE': 249}; uncovered 0; parse failures 0 |
| hybrid gemma3:4b (H1b) | R | 318 LLM calls for 470,060 windows (0.07%); latency mean 4.8 s, p95 5.2 s; routes written {'CLEAR_ATTACK': 1445, 'CONFIRM': 50, 'ESCALATE': 268}; uncovered 0; parse failures 0 |

## Runs not completed

The rows of these runs are left empty above (‡) or are missing; nothing was put in their place. A Suricata day is quarantined after three attempts (STATUS.md, partial-...-DO-NOT-USE folders).

| detector | cond. | day | status | details |
|---|---|---|---|---|
| Suricata (ET Open + local.rules) | T | friday | not completed for a technical reason | 3 attempt(s); attempt 2: suricata_defender.py exit 1; attempt 3: the Defender stopped answering SSH for over 15 min |
| Suricata (ET Open + local.rules) | R | wednesday | not completed for a technical reason | 3 attempt(s); attempt 1: the Defender stopped answering SSH for over 15 min; attempt 2: suricata_defender.py exit 1; attempt 3: the Defender stopped answering SSH for over 15 min |

## Runs and files

| detector | cond. | file (data drive, `a4/`) | SHA-256 | notes |
|---|---|---|---|---|
| rules | T | `T.rules.alerts.jsonl` | `58992cb89e23ab342fe102ad6765a3726b12042971cb95769dacb28a503f32d9` |  |
| Random Forest | T | `T.rf.alerts.jsonl` | `e2b6576d1944b2aceda7adc040d4f6d82bd11d19ef9683266577eb863ebb66a6` |  |
| XGBoost | T | `T.xgb.alerts.jsonl` | `3b9ed31b71a26c8fa71ae19264e407a200b546cd8c6bfe7c149cabe520980167` |  |
| rules | R | `R.rules.alerts.jsonl` | `a867012d3b8e7b9e74a8ef0fb4697b7fc5c5fac63add51e2457d4febb5d406a6` |  |
| Random Forest | R | `R.rf.alerts.jsonl` | `cbcac578329caf66ea421a9383970f2078b8e241e2fb0c2bb4938933bda4a202` |  |
| XGBoost | R | `R.xgb.alerts.jsonl` | `987e384376d6a791d7631b69191258e0b391647cac8975ad411343d6c8cfe4ac` |  |
| Suricata (ET Open) | both | `suricata-default.alerts.jsonl` | `2dc0993d3f5e8579aa317dfdb7b54a9977ad55a1881908d9498578a6bdd5ff56` | {"eve_alerts": 5563609, "engine_events": 5556465, "not_on_a_scored_test_window": 5760, "mapped": 1384, "kept": 1384} |
| Suricata (ET Open + local.rules) | T | `suricata-T.alerts.jsonl` | `c9c01f9d7c32254cf75b19c378e69b3478ee10cd117bf55a65c301876f95950f` | ‡ friday not completed for a technical reason; {"eve_alerts": 4155922, "engine_events": 4145805, "not_on_a_scored_test_window": 7361, "mapped": 2756, "kept": 2756} |
| Suricata (ET Open + local.rules) | R | `suricata-R.alerts.jsonl` | `af630fe8107c7fb07bd19b554939432825bf76f5e844fe73c19ea48f0cc5ad21` | ‡ wednesday not completed for a technical reason; {"eve_alerts": 3258316, "engine_events": 3248045, "not_on_a_scored_test_window": 7501, "mapped": 2770, "kept": 2770} |
| hybrid gemma3:4b (H1b) | T | `T.hybrid.ollama.gemma3-4b.predictions.jsonl` | `e0d16cda09497394cf62c63dca394388b1b7ba6c473c7ba52bbf85e5b211063a` | 1 run line(s), continuations 0; finished yes; re-routing check passes {"routes": {"CLEAR_ATTACK": 5890, "CLEAR_BENIGN": 463808, "CONFIRM": 113, "ESCALATE": 249}, "missing": 0, "wrong_route_or_transient": 0, "extra_rows": 0, "ok": true} |
| hybrid gemma3:4b (H1b) | R | `R.hybrid.ollama.gemma3-4b.predictions.jsonl` | `784ffa723fee8936a2b8e33fffa853a6f1b8fd5af098b23cea3e940c254d8951` | 1 run line(s), continuations 0; finished yes; re-routing check passes {"routes": {"CLEAR_ATTACK": 1445, "CLEAR_BENIGN": 468297, "CONFIRM": 50, "ESCALATE": 268}, "missing": 0, "wrong_route_or_transient": 0, "extra_rows": 0, "ok": true} |

Frozen inputs (`freeze.json`):

| name | path | SHA-256 |
|---|---|---|
| site | `config/sites/cicids2017.json` | `52a3ca6e80854c9164e165bccae474748c6f5e1d796e2ddb4f241e8bb442892b` |
| r_thresholds | `config/sites/cicids2017-r-thresholds.json` | `d06e12209bcf9aa9612eccf7910125063b38671afc4d3104d23e2b38118221c8` |
| r_zones | `config/sites/cicids2017-hybrid-zones.json` | `4b9a7026c6d8e5748653c3d331f3f1b5c1a38280898b132d3fe2a0f6249e379b` |
| t_zones | `config/hybrid-zones.json` | `81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc` |
| r_local_rules | `experiments/cicids2017/local.rules` | `0183fa332a66a51e0acb246c1920728d412eb74285340f092c712ed0c4e6fdf8` |
| t_local_rules | `experiments/suricata/local.rules` | `9abfb12adc870596c5782361359f3acd2878c02f7c769c9c69b0fa2bb13df899` |
| r_rf | `data:models-r/rf.pkl` | `487e396d0f9bee544f772103374126981a3ea5d35a7842699adba3b5151efeb5` |
| r_xgb | `data:models-r/xgb.pkl` | `f8bb25c1d75b236a128344a167259f577c18dc906fc3ec7394f1db7920539b0b` |
| r_models_json | `data:models-r/models.json` | `8070e56fe97f45cce326d8a7a86f3b128a82cff49ba027bb7f7552ea57a10f13` |
| t_rf | `experiments/ml/rf.pkl` | `007ff7f8734f48b572f0c60d8c84c6350ed0c2b15eb7d5fafe38cf7e00aa3866` |
| t_xgb | `experiments/ml/xgb.pkl` | `245ed919cd2f95c8f1495a88ea29fec354d1c7d6fc925559a0b39c58076c117a` |
| t_models_json | `experiments/ml/models.json` | `63075315d226b59540b0f37e7bb1a371ae0f98acbdf3c3a83404bb934dc60762` |
| calibration_data | `experiments/cicids2017/calibration-data.json` | `b62e578ad9a3d76a371f905d6bfec3abe58aaa2fb2236ed6636cbc4bf6d634cc` |
| manifest_monday | `experiments/cicids2017/manifests-amended/monday.manifest.jsonl` | `17893335e4fc9c9361f9d87a509ff0237e83156a0fa4986d9e02c26ad2a16a59` |
| manifest_tuesday | `experiments/cicids2017/manifests-amended/tuesday.manifest.jsonl` | `0a8a008884717312f6a6bff2777f6163b30b3d9e1bb59e0c2a68531ecd1fc142` |
| manifest_wednesday | `experiments/cicids2017/manifests-amended/wednesday.manifest.jsonl` | `e94d0e31dc8daac7e5ae7b3d8e7e68594c364e481cbb6a9798546fe76521a92f` |
| manifest_friday | `experiments/cicids2017/manifests-amended/friday.manifest.jsonl` | `d814618bad1e2e443ec56802a39579c4ff65959795b97893a1f31a6b420d0c01` |
| labelled_tuesday | `data:labelled-amended/tuesday.labelled.jsonl` | `4f2165a29198240443b9ba0921b0f814cdc1c516a16d5143c5739531cedf69f1` |
| labelled_wednesday | `data:labelled-amended/wednesday.labelled.jsonl` | `7abdb1739c897219a7401f729b62ecbccc34d214f28b1576e21707b248811759` |
| labelled_friday | `data:labelled-amended/friday.labelled.jsonl` | `6e1179e6323d54d1e71b8d913f20125a783622abff3b6567d2bb0a39723d66f6` |
| value | frozen |
|---|---|
| prompt_hash_v2 | `ecb3d765b24626c5f18737cb13fd3b2560b03f6608b513e521c9eb5761de1be1` |
| ollama_gemma3_4b_digest | `68ceab7e468a31c988b44d5a4984a0e21f58c4f7158c6ce29c1804babac38df7` |
| suricata | `8.0.3 on the Defender, as in 3B/4A` |
| et_open_rules_sha256 | `abf634328488c2e107020c237012aecd7e80f696250a06011376a1a2736d692a` |
| pcap_sha256_tuesday | `080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57` |
| pcap_sha256_wednesday | `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186` |
| pcap_sha256_friday | `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` |
| llm_cap_per_condition | `3000` |

