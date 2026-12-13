# Phase 5A development check: ML baseline, leave-one-capture-out on eval-01/02 (spec M6, A2)

Generated 2026-11-19T20:00:57Z by `python -m ptyxiaki.eval ml-dev`, code `53dda2f26e89725f52b90bec1bd7e75deee9214c`.

**Development only (spec M6).** Each ML model is trained on one of eval-01/02 and tested on the other. These numbers inform the discussion; they change neither the features (M3) nor the hyperparameters (M5). The result for the thesis is the one eval-03 run after the freeze (M8). eval-03 is not read here.

Conventions: as in the 3B summary (`ptyxiaki.eval.compare`): headline after the shared evaluation filter (cooldown 0, confidence floor 0.5, protected host .20 drops only PORT_SCAN / ICMP_FLOOD, whitelist .1 / .30), `rate (hits/total) [95% Wilson interval]`, pooled = summed counts of the two held-out captures, any attack class on an attack window is a binary TP. The rules row is the calibrated rules on the same windows, for reference (identical to the 3B summary).

## Inputs

- `data/evaluation/eval-01.labelled.jsonl`: 1021 windows, 6 episodes, SHA-256 `25aa8bda6c959be58cae70ec115ab3ecc5866853b315f123e3c6d264eb7fc5ca`
- `data/evaluation/eval-02.labelled.jsonl`: 1015 windows, 6 episodes, SHA-256 `54d23cbe805b1e845d8f895dcc5bb06a692a94c50dcec3765721c32ffed311f2`
- Versions: python 3.14.4, numpy 2.5.4, scikit-learn 1.9.1, xgboost 3.4.1.
- Random Forest: `n_estimators=300`, `class_weight="balanced_subsample"`, `random_state=20261119`, other parameters default.
- XGBoost: `n_estimators=300`, `max_depth=4`, `learning_rate=0.1`, `objective="multi:softprob"`, `random_state=20261119`, `n_jobs=1`, sample weights balanced by class.
- Features (M3, 24 columns): `packet_count`, `packet_rate`, `syn_count`, `ack_count`, `syn_ack_ratio`, `unique_ports`, `conns_per_ip`, `new_conns`, `http_requests`, `protocol_counts.tcp`, `protocol_counts.udp`, `protocol_counts.icmp`, `new_conns_per_port.22`, `new_conns_per_port.80`, `new_conns_per_port.other_max`, `completed_conns_per_port.22`, `completed_conns_per_port.80`, `completed_conns_per_port.other_max`, `recent_new_conns_per_port.22`, `recent_new_conns_per_port.80`, `recent_new_conns_per_port.other_max`, `recent_completed_conns_per_port.22`, `recent_completed_conns_per_port.80`, `recent_completed_conns_per_port.other_max`.
- Prediction (M7): the most probable of the seven classes; a non-BENIGN class becomes an alert with its probability as the confidence, then the shared filter.

## T1: binary detection, after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 2 | 11 | 949 | 0.967 | 0.843 (59/70) [0.740, 0.910] | 0.901 | 0.002 (2/951) [0.001, 0.008] | 0.898 (6) | – |
| rules | eval-02 | 60 | 1 | 9 | 945 | 0.984 | 0.870 (60/69) [0.770, 0.930] | 0.923 | 0.001 (1/946) [0.000, 0.006] | 0.943 (6) | – |
| rules | pooled | 119 | 3 | 20 | 1894 | 0.975 | 0.856 (119/139) [0.788, 0.905] | 0.912 | 0.002 (3/1897) [0.001, 0.005] | 0.919 (6) | – |
| Random Forest (LOCO) | eval-01 | 39 | 0 | 31 | 951 | 1.000 | 0.557 (39/70) [0.441, 0.668] | 0.716 | 0.000 (0/951) [0.000, 0.004] | 0.613 (6) | – |
| Random Forest (LOCO) | eval-02 | 39 | 1 | 30 | 945 | 0.975 | 0.565 (39/69) [0.448, 0.676] | 0.716 | 0.001 (1/946) [0.000, 0.006] | 0.597 (6) | – |
| Random Forest (LOCO) | pooled | 78 | 1 | 61 | 1896 | 0.987 | 0.561 (78/139) [0.478, 0.641] | 0.716 | 0.001 (1/1897) [0.000, 0.003] | 0.608 (6) | – |
| XGBoost (LOCO) | eval-01 | 42 | 6 | 28 | 945 | 0.875 | 0.600 (42/70) [0.483, 0.707] | 0.712 | 0.006 (6/951) [0.003, 0.014] | 0.587 (6) | – |
| XGBoost (LOCO) | eval-02 | 51 | 3 | 18 | 943 | 0.944 | 0.739 (51/69) [0.625, 0.828] | 0.829 | 0.003 (3/946) [0.001, 0.009] | 0.530 (6) | – |
| XGBoost (LOCO) | pooled | 93 | 9 | 46 | 1888 | 0.912 | 0.669 (93/139) [0.587, 0.742] | 0.772 | 0.005 (9/1897) [0.002, 0.009] | 0.538 (6) | – |

## T1u: binary detection, no filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-01 | 59 | 452 | 11 | 499 | 0.115 | 0.843 (59/70) [0.740, 0.910] | 0.203 | 0.475 (452/951) [0.444, 0.507] | 0.766 (6) | – |
| rules | eval-02 | 60 | 451 | 9 | 495 | 0.117 | 0.870 (60/69) [0.770, 0.930] | 0.207 | 0.477 (451/946) [0.445, 0.509] | 0.778 (6) | – |
| rules | pooled | 119 | 903 | 20 | 994 | 0.116 | 0.856 (119/139) [0.788, 0.905] | 0.205 | 0.476 (903/1897) [0.454, 0.499] | 0.772 (6) | – |
| Random Forest (LOCO) | eval-01 | 50 | 0 | 20 | 951 | 1.000 | 0.714 (50/70) [0.599, 0.807] | 0.833 | 0.000 (0/951) [0.000, 0.004] | 0.779 (6) | – |
| Random Forest (LOCO) | eval-02 | 57 | 1 | 12 | 945 | 0.983 | 0.826 (57/69) [0.720, 0.898] | 0.898 | 0.001 (1/946) [0.000, 0.006] | 0.771 (6) | – |
| Random Forest (LOCO) | pooled | 107 | 1 | 32 | 1896 | 0.991 | 0.770 (107/139) [0.693, 0.832] | 0.866 | 0.001 (1/1897) [0.000, 0.003] | 0.771 (6) | – |
| XGBoost (LOCO) | eval-01 | 52 | 6 | 18 | 945 | 0.897 | 0.743 (52/70) [0.630, 0.831] | 0.812 | 0.006 (6/951) [0.003, 0.014] | 0.587 (6) | – |
| XGBoost (LOCO) | eval-02 | 53 | 4 | 16 | 942 | 0.930 | 0.768 (53/69) [0.656, 0.852] | 0.841 | 0.004 (4/946) [0.002, 0.011] | 0.528 (6) | – |
| XGBoost (LOCO) | pooled | 105 | 10 | 34 | 1887 | 0.913 | 0.755 (105/139) [0.678, 0.819] | 0.827 | 0.005 (10/1897) [0.003, 0.010] | 0.535 (6) | – |

## T2: recall per attack class, after the filter

| class | capture | rules | Random Forest (LOCO) | XGBoost (LOCO) |
|---|---|---|---|---|
| PORT_SCAN | eval-01 | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] | 0.667 (2/3) [0.208, 0.939] |
| PORT_SCAN | eval-02 | 1.000 (2/2) [0.342, 1.000] | 0.500 (1/2) [0.095, 0.905] | 1.000 (2/2) [0.342, 1.000] |
| PORT_SCAN | pooled | 0.800 (4/5) [0.376, 0.964] | 0.600 (3/5) [0.231, 0.882] | 0.800 (4/5) [0.376, 0.964] |
| SYN_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] |
| SYN_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 0.000 (0/11) [0.000, 0.259] | 0.000 (0/11) [0.000, 0.259] |
| SYN_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.000 (0/22) [0.000, 0.149] | 0.000 (0/22) [0.000, 0.149] |
| UDP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] |
| UDP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| UDP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.955 (21/22) [0.782, 0.992] | 0.955 (21/22) [0.782, 0.992] |
| ICMP_FLOOD | eval-01 | 1.000 (11/11) [0.741, 1.000] | 0.909 (10/11) [0.623, 0.984] | 0.909 (10/11) [0.623, 0.984] |
| ICMP_FLOOD | eval-02 | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] | 1.000 (11/11) [0.741, 1.000] |
| ICMP_FLOOD | pooled | 1.000 (22/22) [0.851, 1.000] | 0.955 (21/22) [0.782, 0.992] | 0.955 (21/22) [0.782, 0.992] |
| HTTP_FLOOD | eval-01 | 0.938 (15/16) [0.717, 0.989] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] |
| HTTP_FLOOD | eval-02 | 0.938 (15/16) [0.717, 0.989] | 0.000 (0/16) [0.000, 0.194] | 0.000 (0/16) [0.000, 0.194] |
| HTTP_FLOOD | pooled | 0.938 (30/32) [0.799, 0.983] | 0.000 (0/32) [0.000, 0.107] | 0.000 (0/32) [0.000, 0.107] |
| SSH_BRUTEFORCE | eval-01 | 0.500 (9/18) [0.290, 0.710] | 0.944 (17/18) [0.742, 0.990] | 1.000 (18/18) [0.824, 1.000] |
| SSH_BRUTEFORCE | eval-02 | 0.556 (10/18) [0.337, 0.754] | 0.889 (16/18) [0.672, 0.969] | 0.944 (17/18) [0.742, 0.990] |
| SSH_BRUTEFORCE | pooled | 0.528 (19/36) [0.370, 0.680] | 0.917 (33/36) [0.782, 0.971] | 0.972 (35/36) [0.858, 0.995] |

## T3: FPR per source, after the filter

| source | capture | rules | Random Forest (LOCO) | XGBoost (LOCO) |
|---|---|---|---|---|
| client 192.168.56.40 | eval-01 | 0.000 (0/453) [0.000, 0.008] | 0.000 (0/453) [0.000, 0.008] | 0.007 (3/453) [0.002, 0.019] |
| client 192.168.56.40 | eval-02 | 0.000 (0/452) [0.000, 0.008] | 0.000 (0/452) [0.000, 0.008] | 0.002 (1/452) [0.000, 0.012] |
| client 192.168.56.40 | pooled | 0.000 (0/905) [0.000, 0.004] | 0.000 (0/905) [0.000, 0.004] | 0.004 (4/905) [0.002, 0.011] |
| Victim 192.168.56.20 (replies) | eval-01 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.002 (1/451) [0.000, 0.012] |
| Victim 192.168.56.20 (replies) | eval-02 | 0.000 (0/451) [0.000, 0.008] | 0.000 (0/451) [0.000, 0.008] | 0.002 (1/451) [0.000, 0.012] |
| Victim 192.168.56.20 (replies) | pooled | 0.000 (0/902) [0.000, 0.004] | 0.000 (0/902) [0.000, 0.004] | 0.002 (2/902) [0.001, 0.008] |
| attacker 192.168.56.10 outside episodes | eval-01 | 1.000 (2/2) [0.342, 1.000] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] |
| attacker 192.168.56.10 outside episodes | eval-02 | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] | 1.000 (1/1) [0.207, 1.000] |
| attacker 192.168.56.10 outside episodes | pooled | 1.000 (3/3) [0.439, 1.000] | 0.333 (1/3) [0.061, 0.792] | 1.000 (3/3) [0.439, 1.000] |
| all BENIGN windows | eval-01 | 0.002 (2/951) [0.001, 0.008] | 0.000 (0/951) [0.000, 0.004] | 0.006 (6/951) [0.003, 0.014] |
| all BENIGN windows | eval-02 | 0.001 (1/946) [0.000, 0.006] | 0.001 (1/946) [0.000, 0.006] | 0.003 (3/946) [0.001, 0.009] |
| all BENIGN windows | pooled | 0.002 (3/1897) [0.001, 0.005] | 0.001 (1/1897) [0.000, 0.003] | 0.005 (9/1897) [0.002, 0.009] |

## T4: episodes, after the filter

| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first | tail FP |
|---|---|---|---|---|---|---|---|---|
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | rules | 18 | 9 | 0.500 (9/18) [0.290, 0.710] | 35.0 | 9 | 2 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | Random Forest (LOCO) | 18 | 17 | 0.944 (17/18) [0.742, 0.990] | 3.0 | 1 | 0 |
| eval-01 | SSH_BRUTEFORCE 192.168.56.10 2026-10-17T11:49:31Z–11:50:31Z | XGBoost (LOCO) | 18 | 18 | 1.000 (18/18) [0.824, 1.000] | 1.0 | 0 | 2 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | Random Forest (LOCO) | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-01 | HTTP_FLOOD 192.168.56.10 2026-10-17T11:47:31Z–11:48:01Z | XGBoost (LOCO) | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | rules | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | Random Forest (LOCO) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | PORT_SCAN 192.168.56.10 2026-10-17T11:39:31Z–11:39:35Z | XGBoost (LOCO) | 3 | 2 | 0.667 (2/3) [0.208, 0.939] | 3.0 | 1 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | Random Forest (LOCO) | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | SYN_FLOOD 192.168.56.10 2026-10-17T11:41:31Z–11:41:51Z | XGBoost (LOCO) | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | Random Forest (LOCO) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-01 | UDP_FLOOD 192.168.56.10 2026-10-17T11:43:31Z–11:43:51Z | XGBoost (LOCO) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 1.0 | 0 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | Random Forest (LOCO) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-01 | ICMP_FLOOD 192.168.56.10 2026-10-17T11:45:31Z–11:45:51Z | XGBoost (LOCO) | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | rules | 18 | 10 | 0.556 (10/18) [0.337, 0.754] | 34.0 | 8 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | Random Forest (LOCO) | 18 | 16 | 0.889 (16/18) [0.672, 0.969] | 14.0 | 2 | 1 |
| eval-02 | SSH_BRUTEFORCE 192.168.56.10 2026-10-18T00:12:16Z–00:13:17Z | XGBoost (LOCO) | 18 | 17 | 0.944 (17/18) [0.742, 0.990] | 4.0 | 1 | 1 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 4.0 | 1 | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | Random Forest (LOCO) | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | HTTP_FLOOD 192.168.56.10 2026-10-18T00:14:16Z–00:14:47Z | XGBoost (LOCO) | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | Random Forest (LOCO) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | ICMP_FLOOD 192.168.56.10 2026-10-18T00:16:16Z–00:16:37Z | XGBoost (LOCO) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | Random Forest (LOCO) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | UDP_FLOOD 192.168.56.10 2026-10-18T00:18:16Z–00:18:37Z | XGBoost (LOCO) | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | rules | 11 | 11 | 1.000 (11/11) [0.741, 1.000] | 2.0 | 0 | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | Random Forest (LOCO) | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | SYN_FLOOD 192.168.56.10 2026-10-18T00:20:16Z–00:20:37Z | XGBoost (LOCO) | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | rules | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | Random Forest (LOCO) | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 4.0 | 1 | 0 |
| eval-02 | PORT_SCAN 192.168.56.10 2026-10-18T00:22:16Z–00:22:19Z | XGBoost (LOCO) | 2 | 2 | 1.000 (2/2) [0.342, 1.000] | 2.0 | 0 | 0 |

Per attack type (pooled = the episodes of both captures):

| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |
|---|---|---|---|---|---|---|
| SSH_BRUTEFORCE | eval-01 | rules | 1 | 35.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-01 | Random Forest (LOCO) | 1 | 3.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-01 | XGBoost (LOCO) | 1 | 1.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-02 | rules | 1 | 34.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | Random Forest (LOCO) | 1 | 14.0 | 0 | 1 |
| SSH_BRUTEFORCE | eval-02 | XGBoost (LOCO) | 1 | 4.0 | 0 | 1 |
| SSH_BRUTEFORCE | pooled | rules | 2 | 34.5 | 0 | 3 |
| SSH_BRUTEFORCE | pooled | Random Forest (LOCO) | 2 | 8.5 | 0 | 1 |
| SSH_BRUTEFORCE | pooled | XGBoost (LOCO) | 2 | 2.5 | 0 | 3 |
| HTTP_FLOOD | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-01 | Random Forest (LOCO) | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-01 | XGBoost (LOCO) | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-02 | rules | 1 | 4.0 | 0 | 0 |
| HTTP_FLOOD | eval-02 | Random Forest (LOCO) | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | eval-02 | XGBoost (LOCO) | 1 | n/a | 1 | 0 |
| HTTP_FLOOD | pooled | rules | 2 | 3.5 | 0 | 0 |
| HTTP_FLOOD | pooled | Random Forest (LOCO) | 2 | n/a | 2 | 0 |
| HTTP_FLOOD | pooled | XGBoost (LOCO) | 2 | n/a | 2 | 0 |
| PORT_SCAN | eval-01 | rules | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | Random Forest (LOCO) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-01 | XGBoost (LOCO) | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | eval-02 | Random Forest (LOCO) | 1 | 4.0 | 0 | 0 |
| PORT_SCAN | eval-02 | XGBoost (LOCO) | 1 | 2.0 | 0 | 0 |
| PORT_SCAN | pooled | rules | 2 | 2.5 | 0 | 0 |
| PORT_SCAN | pooled | Random Forest (LOCO) | 2 | 3.5 | 0 | 0 |
| PORT_SCAN | pooled | XGBoost (LOCO) | 2 | 2.5 | 0 | 0 |
| SYN_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| SYN_FLOOD | eval-01 | Random Forest (LOCO) | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-01 | XGBoost (LOCO) | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| SYN_FLOOD | eval-02 | Random Forest (LOCO) | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-02 | XGBoost (LOCO) | 1 | n/a | 1 | 0 |
| SYN_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| SYN_FLOOD | pooled | Random Forest (LOCO) | 2 | n/a | 2 | 0 |
| SYN_FLOOD | pooled | XGBoost (LOCO) | 2 | n/a | 2 | 0 |
| UDP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | Random Forest (LOCO) | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-01 | XGBoost (LOCO) | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | Random Forest (LOCO) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | eval-02 | XGBoost (LOCO) | 1 | 2.0 | 0 | 0 |
| UDP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| UDP_FLOOD | pooled | Random Forest (LOCO) | 2 | 2.5 | 0 | 0 |
| UDP_FLOOD | pooled | XGBoost (LOCO) | 2 | 2.5 | 0 | 0 |
| ICMP_FLOOD | eval-01 | rules | 1 | 1.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | Random Forest (LOCO) | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-01 | XGBoost (LOCO) | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | rules | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | Random Forest (LOCO) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | eval-02 | XGBoost (LOCO) | 1 | 2.0 | 0 | 0 |
| ICMP_FLOOD | pooled | rules | 2 | 1.5 | 0 | 0 |
| ICMP_FLOOD | pooled | Random Forest (LOCO) | 2 | 2.5 | 0 | 0 |
| ICMP_FLOOD | pooled | XGBoost (LOCO) | 2 | 2.5 | 0 | 0 |

T7 (per part S/M/K) has no development rows: eval-01/02 have no parts (only eval-03 does).

## Cost (M10, development)

Per-window time is one window on its own: features, probabilities and argmax, as a live path would do it (the rules: engine and filter). The eval-03 numbers of M10 come from the eval-03 run.

| detector | test capture (trained on) | windows | train s | model size KiB | p50 ms/window | p95 ms/window |
|---|---|---|---|---|---|---|
| rules | eval-01 | 1021 | – | – | 0.078 | 0.138 |
| rules | eval-02 | 1015 | – | – | 0.073 | 0.102 |
| Random Forest | eval-01 (eval-02) | 1021 | 0.87 | 1365 | 29.554 | 31.190 |
| Random Forest | eval-02 (eval-01) | 1015 | 0.89 | 1696 | 29.654 | 32.107 |
| XGBoost | eval-01 (eval-02) | 1021 | 0.58 | 1535 | 0.781 | 1.075 |
| XGBoost | eval-02 (eval-01) | 1015 | 0.60 | 1577 | 0.775 | 0.978 |

## What the models looked at (M11, development folds)

**Random Forest: mean decrease in impurity** (from the model of each fold; the column names the held-out capture)

| rank | trained on eval-02 | trained on eval-01 |
|---|---|---|
| 1 | `syn_ack_ratio` 0.091 | `syn_ack_ratio` 0.085 |
| 2 | `protocol_counts.udp` 0.080 | `packet_count` 0.083 |
| 3 | `packet_rate` 0.074 | `protocol_counts.icmp` 0.079 |
| 4 | `packet_count` 0.071 | `ack_count` 0.079 |
| 5 | `protocol_counts.icmp` 0.068 | `packet_rate` 0.076 |
| 6 | `new_conns` 0.065 | `protocol_counts.udp` 0.072 |
| 7 | `recent_new_conns_per_port.22` 0.062 | `protocol_counts.tcp` 0.071 |
| 8 | `protocol_counts.tcp` 0.054 | `syn_count` 0.067 |
| 9 | `syn_count` 0.054 | `http_requests` 0.055 |
| 10 | `ack_count` 0.051 | `new_conns_per_port.80` 0.053 |

**Random Forest: permutation importance** (drop in seven-class macro-F1 on the held-out capture, no filter, 10 repeats; mean over the two folds, then each fold)

| rank | feature | mean | held out eval-01 | held out eval-02 |
|---|---|---|---|---|
| 1 | `syn_ack_ratio` | 0.101 | 0.145 ± 0.003 | 0.057 ± 0.004 |
| 2 | `new_conns` | 0.079 | 0.137 ± 0.000 | 0.022 ± 0.000 |
| 3 | `protocol_counts.icmp` | 0.056 | 0.000 ± 0.000 | 0.111 ± 0.022 |
| 4 | `recent_completed_conns_per_port.22` | 0.038 | 0.047 ± 0.011 | 0.029 ± 0.019 |
| 5 | `ack_count` | 0.037 | 0.022 ± 0.003 | 0.053 ± 0.021 |
| 6 | `unique_ports` | 0.033 | 0.005 ± 0.003 | 0.061 ± 0.013 |
| 7 | `conns_per_ip` | 0.025 | 0.000 ± 0.000 | 0.049 ± 0.003 |
| 8 | `new_conns_per_port.22` | 0.024 | 0.000 ± 0.000 | 0.048 ± 0.000 |
| 9 | `recent_completed_conns_per_port.80` | 0.018 | 0.003 ± 0.002 | 0.032 ± 0.027 |
| 10 | `syn_count` | 0.016 | 0.005 ± 0.003 | 0.026 ± 0.006 |

**XGBoost: total gain, normalised** (from the model of each fold; the column names the held-out capture)

| rank | trained on eval-02 | trained on eval-01 |
|---|---|---|
| 1 | `packet_count` 0.224 | `protocol_counts.icmp` 0.146 |
| 2 | `http_requests` 0.144 | `new_conns_per_port.80` 0.145 |
| 3 | `protocol_counts.udp` 0.143 | `protocol_counts.udp` 0.144 |
| 4 | `new_conns_per_port.22` 0.143 | `http_requests` 0.143 |
| 5 | `new_conns_per_port.other_max` 0.143 | `ack_count` 0.104 |
| 6 | `protocol_counts.icmp` 0.141 | `packet_count` 0.094 |
| 7 | `ack_count` 0.030 | `new_conns_per_port.other_max` 0.081 |
| 8 | `new_conns` 0.018 | `recent_new_conns_per_port.22` 0.072 |
| 9 | `recent_new_conns_per_port.22` 0.011 | `syn_count` 0.045 |
| 10 | `syn_ack_ratio` 0.000 | `syn_ack_ratio` 0.011 |

**XGBoost: permutation importance** (drop in seven-class macro-F1 on the held-out capture, no filter, 10 repeats; mean over the two folds, then each fold)

| rank | feature | mean | held out eval-01 | held out eval-02 |
|---|---|---|---|---|
| 1 | `protocol_counts.udp` | 0.161 | 0.180 ± 0.001 | 0.143 ± 0.000 |
| 2 | `packet_count` | 0.102 | 0.100 ± 0.017 | 0.103 ± 0.014 |
| 3 | `recent_new_conns_per_port.22` | 0.072 | 0.057 ± 0.007 | 0.086 ± 0.009 |
| 4 | `protocol_counts.icmp` | 0.071 | 0.001 ± 0.003 | 0.140 ± 0.014 |
| 5 | `new_conns_per_port.other_max` | 0.057 | 0.114 ± 0.000 | 0.000 ± 0.000 |
| 6 | `ack_count` | 0.012 | -0.020 ± 0.008 | 0.044 ± 0.011 |
| 7 | `recent_completed_conns_per_port.22` | 0.007 | 0.003 ± 0.002 | 0.010 ± 0.006 |
| 8 | `syn_ack_ratio` | 0.003 | 0.008 ± 0.003 | -0.002 ± 0.001 |
| 9 | `syn_count` | 0.003 | 0.000 ± 0.000 | 0.006 ± 0.004 |
| 10 | `recent_completed_conns_per_port.80` | 0.001 | 0.000 ± 0.000 | 0.001 ± 0.002 |

## Caveats (spec)

- eval-01 and eval-02 come from the same lab and the same scenario structure, so this check is optimistic about eval-03, whose part M holds attacks below the rule thresholds that no training capture has.
- PORT_SCAN has 3 windows in eval-01 and 2 in eval-02; each fold trains on 2 or 3 of them. Its per-class numbers are read only with their interval.
