# Phase 5D evaluation summary: eval-04, realistic benign traffic (spec N12)

Generated 2026-12-01T07:52:19Z by `python -m ptyxiaki.eval compare-eval04`, code `f94f2bf651572d5e91afbea8649b64332ac07916`.

**What eval-04 is (spec N6).** One capture (30 min) with a benign background from eleven addresses of the client VM (`.41`-`.51`) and a short attack part A from `.10`, pre-registered under the tag `prereg-eval-04`. The events target the zones of the hybrid on purpose, so eval-04 is a stress test of known weak points, not an estimate of the false-positive rate of a real network (that is CIC-IDS2017, Phase 5C). Every detector ran frozen (N10). Run log and checks: `experiments/eval04/eval-04-note.md`.

Conventions: as in the eval-03 summaries (`ptyxiaki.eval.compare`): headline after the shared evaluation filter, `rate (hits/total) [95% Wilson interval]`, any attack class on an attack window is a binary TP. A false alarm (FP) is a BENIGN window predicted as an attack.

- Zones: `config/hybrid-zones.json`, SHA-256 `81cb65316363ed09dfe8845af7407e35f6bcef4384bb2eb06e74cdb46823f9dc` (frozen 2026-10-26).
- `hybrid gemma3:4b` = H1b, the main hybrid, from the real run (N10; LLM call cap 10,394, amendment of 2026-11-30, point 4: it never cut).
- `Random Forest`, `XGBoost` = the frozen Phase 5A models (hash-checked, not retrained).
- `suricata` = ET Open, HOME_NET [192.168.56.20], engine events excluded; `suricata-tuned` = ET Open + `local.rules` (lab thresholds).
- No LLM-only and no Gemini run (N10).

**Limitations (spec "Expected caveats" and amendment of 2026-11-30, point 1).**

- All benign addresses run on one VM: they share a clock, a CPU and a network card, so their traffic is more regular than that of separate machines. The per-source features, which the detectors see, are unaffected.
- The client VM was CPU-bound for the whole background (`vmstat`: idle median 0-1% in every part except F2, 27% there). The background rates of eval-04 are the measured ones, bounded by the client's 2 vCPU (N2).
- The scenarios target the zones on purpose (N6): the FPR of eval-04 describes these situations, not a typical day.
- Backup and monitoring are legitimate only because we know who sends them. No detector here knows the role of a host; the usual remedy, an allow-list of known services, is operational practice, not tested here.

## Inputs

| detector | input | SHA-256 | model / options | check |
|---|---|---|---|---|
| labels | `data/evaluation/eval-04.labelled.jsonl` | `0ac917f7cc3b` | 10394 records, 8 episodes, 11 parts | – |
| rules | in-process `run_rules` | – | lab thresholds, cooldown 0, min_conf 0.5, filter of 3A D10 | – |
| hybrid gemma3:4b | `experiments/hybrid/eval/eval-04.hybrid.ollama.gemma3-4b.predictions.jsonl` | `c97ee9b4e9c4` | ollama `gemma3:4b`, prompt `ecb3d765b246`, zones `81cb65316363`, code `35b1b9e`, started 2026-11-30T20:51:45Z | `detect.hybrid check` pass (E2, frozen zones, the same routes and CLEAR rows as the router and rules now) |
| Random Forest | `experiments/ml/eval-04.rf.predictions.jsonl` | `2970166ee510` | frozen `rf.pkl` `007ff7f8734f`, code `16f945d`, predicted 2026-11-30T16:21:30Z | header: frozen model, this labelled capture, 10394 windows |
| XGBoost | `experiments/ml/eval-04.xgb.predictions.jsonl` | `1b54da0500ea` | frozen `xgb.pkl` `245ed919cd2f`, code `16f945d`, predicted 2026-11-30T16:26:30Z | header: frozen model, this labelled capture, 10394 windows |
| suricata | `experiments/suricata/eval-04/home20/eve-alerts.json.gz` | `19754529801c` | engine events excluded | – |
| suricata-tuned | `experiments/suricata/eval-04/tuned/eve-alerts.json.gz` | `49a6847c3ad8` | engine events excluded | – |

- PCAP `eval-04.pcap` SHA-256 `7ea88ec8d465baf34c0c8b78f359a60aab7e5d1712dba230062b8ed9096509df` (`experiments/eval04/a4-check/eval-04.pcap.sha256`).
- Hybrid: 10394 rows, 995 sent to the LLM, 0 parse failures, 0 truncated, 0 answers rejected by H1b (`rejected_inconsistent`).
- H1 (the ablation, `alerts` + `rejected_alerts`) predicts every window as H1b does, so it has no row of its own.

## T1 — Binary (attack vs BENIGN), after the filter

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-04 | 61 | 45 | 42 | 10246 | 0.575 | 0.592 (61/103) [0.496, 0.682] | 0.584 | 0.004 (45/10291) [0.003, 0.006] | 0.700 (6) | – |
| hybrid gemma3:4b | eval-04 | 95 | 250 | 8 | 10041 | 0.275 | 0.922 (95/103) [0.854, 0.960] | 0.424 | 0.024 (250/10291) [0.021, 0.027] | 0.714 (6) | – |
| Random Forest | eval-04 | 91 | 1241 | 12 | 9050 | 0.068 | 0.883 (91/103) [0.807, 0.932] | 0.127 | 0.121 (1241/10291) [0.114, 0.127] | 0.633 (6) | – |
| XGBoost | eval-04 | 95 | 3337 | 8 | 6954 | 0.028 | 0.922 (95/103) [0.854, 0.960] | 0.054 | 0.324 (3337/10291) [0.315, 0.333] | 0.592 (6) | – |
| suricata | eval-04 | 10 | 255 | 93 | 10036 | 0.038 | 0.097 (10/103) [0.054, 0.170] | 0.054 | 0.025 (255/10291) [0.022, 0.028] | 0.011 (6) | – |
| suricata-tuned | eval-04 | 58 | 286 | 45 | 10005 | 0.169 | 0.563 (58/103) [0.467, 0.655] | 0.260 | 0.028 (286/10291) [0.025, 0.031] | 0.635 (6) | – |

### T1e — FPR on all BENIGN windows, eval-04 next to eval-03

eval-03: rebuilt from the committed eval-03 predictions by the code of the committed summaries (`evaluation-4a-eval03-summary.md`, `evaluation-5a-ml-summary.md`); each value is checked to appear there.

| detector | eval-04 FPR [95% CI] | eval-03 FPR [95% CI] (committed summary) |
|---|---|---|
| rules | 0.004 (45/10291) [0.003, 0.006] | 0.003 (3/977) [0.001, 0.009] |
| hybrid gemma3:4b | 0.024 (250/10291) [0.021, 0.027] | 0.195 (191/977) [0.172, 0.222] |
| Random Forest | 0.121 (1241/10291) [0.114, 0.127] | 0.013 (13/977) [0.008, 0.023] |
| XGBoost | 0.324 (3337/10291) [0.315, 0.333] | 0.014 (14/977) [0.009, 0.024] |
| suricata | 0.025 (255/10291) [0.022, 0.028] | 0.104 (102/977) [0.087, 0.125] |
| suricata-tuned | 0.028 (286/10291) [0.025, 0.031] | 0.108 (106/977) [0.091, 0.130] |

### T1u — Binary, unfiltered

| detector | capture | TP | FP | FN | TN | precision | recall [95% CI] | F1 | FPR [95% CI] | macro-F1 (classes) | parse failures (% of decided; cause) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-04 | 61 | 946 | 42 | 9345 | 0.061 | 0.592 (61/103) [0.496, 0.682] | 0.110 | 0.092 (946/10291) [0.086, 0.098] | 0.618 (6) | – |
| hybrid gemma3:4b | eval-04 | 95 | 1151 | 8 | 9140 | 0.076 | 0.922 (95/103) [0.854, 0.960] | 0.141 | 0.112 (1151/10291) [0.106, 0.118] | 0.632 (6) | – |
| Random Forest | eval-04 | 93 | 1425 | 10 | 8866 | 0.061 | 0.903 (93/103) [0.830, 0.946] | 0.115 | 0.138 (1425/10291) [0.132, 0.145] | 0.599 (6) | – |
| XGBoost | eval-04 | 97 | 3510 | 6 | 6781 | 0.027 | 0.942 (97/103) [0.879, 0.973] | 0.052 | 0.341 (3510/10291) [0.332, 0.350] | 0.584 (6) | – |
| suricata | eval-04 | 10 | 255 | 93 | 10036 | 0.038 | 0.097 (10/103) [0.054, 0.170] | 0.054 | 0.025 (255/10291) [0.022, 0.028] | 0.011 (6) | – |
| suricata-tuned | eval-04 | 58 | 296 | 45 | 9995 | 0.164 | 0.563 (58/103) [0.467, 0.655] | 0.254 | 0.029 (296/10291) [0.026, 0.032] | 0.584 (6) | – |

## T2 — FPR per part, after the filter

BENIGN windows that fired / BENIGN windows of the part, every source except where the row says otherwise (amendment of 2026-11-30, point 3). A window's part is the one holding its middle (`eval.label`).

| part | BENIGN windows | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|
| N | 1694 | 0.000 (0/1694) [0.000, 0.002] | 0.017 (28/1694) [0.011, 0.024] | 0.109 (185/1694) [0.095, 0.125] | 0.314 (532/1694) [0.292, 0.337] | 0.026 (44/1694) [0.019, 0.035] | 0.026 (44/1694) [0.019, 0.035] |
| F1 | 703 | 0.000 (0/703) [0.000, 0.005] | 0.017 (12/703) [0.010, 0.030] | 0.111 (78/703) [0.090, 0.136] | 0.216 (152/703) [0.187, 0.248] | 0.027 (19/703) [0.017, 0.042] | 0.027 (19/703) [0.017, 0.042] |
| N2 | 347 | 0.000 (0/347) [0.000, 0.011] | 0.017 (6/347) [0.008, 0.037] | 0.115 (40/347) [0.086, 0.153] | 0.329 (114/347) [0.281, 0.380] | 0.023 (8/347) [0.012, 0.045] | 0.023 (8/347) [0.012, 0.045] |
| F2 | 309 | 0.084 (26/309) [0.058, 0.120] | 0.084 (26/309) [0.058, 0.120] | 0.197 (61/309) [0.157, 0.245] | 0.599 (185/309) [0.543, 0.652] | 0.010 (3/309) [0.003, 0.028] | 0.097 (30/309) [0.069, 0.135] |
| N3 | 679 | 0.001 (1/679) [0.000, 0.008] | 0.019 (13/679) [0.011, 0.032] | 0.122 (83/679) [0.100, 0.149] | 0.328 (223/679) [0.294, 0.365] | 0.024 (16/679) [0.015, 0.038] | 0.025 (17/679) [0.016, 0.040] |
| B1 | 353 | 0.000 (0/353) [0.000, 0.011] | 0.071 (25/353) [0.048, 0.102] | 0.159 (56/353) [0.124, 0.200] | 0.312 (110/353) [0.266, 0.362] | 0.028 (10/353) [0.015, 0.051] | 0.028 (10/353) [0.015, 0.051] |
| N4 | 674 | 0.000 (0/674) [0.000, 0.006] | 0.022 (15/674) [0.014, 0.036] | 0.125 (84/674) [0.102, 0.152] | 0.325 (219/674) [0.291, 0.361] | 0.025 (17/674) [0.016, 0.040] | 0.025 (17/674) [0.016, 0.040] |
| B2 | 348 | 0.037 (13/348) [0.022, 0.063] | 0.072 (25/348) [0.049, 0.104] | 0.115 (40/348) [0.086, 0.153] | 0.348 (121/348) [0.300, 0.399] | 0.026 (9/348) [0.014, 0.048] | 0.034 (12/348) [0.020, 0.059] |
| N5 | 1709 | 0.002 (4/1709) [0.001, 0.006] | 0.022 (37/1709) [0.016, 0.030] | 0.122 (209/1709) [0.108, 0.139] | 0.323 (552/1709) [0.301, 0.346] | 0.025 (43/1709) [0.019, 0.034] | 0.025 (43/1709) [0.019, 0.034] |
| A-background (pool .41-.51) | 2796 | 0.000 (0/2796) [0.000, 0.001] | 0.019 (54/2796) [0.015, 0.025] | 0.128 (358/2796) [0.116, 0.141] | 0.361 (1008/2796) [0.343, 0.378] | 0.027 (76/2796) [0.022, 0.034] | 0.027 (76/2796) [0.022, 0.034] |
| A: attacker 192.168.56.10 BENIGN windows | 5 | 0.200 (1/5) [0.036, 0.624] | 0.600 (3/5) [0.231, 0.882] | 0.600 (3/5) [0.231, 0.882] | 0.600 (3/5) [0.231, 0.882] | 0.200 (1/5) [0.036, 0.624] | 0.200 (1/5) [0.036, 0.624] |
| N6 | 342 | 0.000 (0/342) [0.000, 0.011] | 0.018 (6/342) [0.008, 0.038] | 0.117 (40/342) [0.087, 0.155] | 0.330 (113/342) [0.283, 0.382] | 0.026 (9/342) [0.014, 0.049] | 0.026 (9/342) [0.014, 0.049] |
| no part (after N6) | 23 | 0.000 (0/23) [0.000, 0.143] | 0.000 (0/23) [0.000, 0.143] | 0.174 (4/23) [0.070, 0.371] | 0.217 (5/23) [0.097, 0.419] | 0.000 (0/23) [0.000, 0.143] | 0.000 (0/23) [0.000, 0.143] |
| background N + N2-N6 | 5445 | 0.001 (5/5445) [0.000, 0.002] | 0.019 (105/5445) [0.016, 0.023] | 0.118 (641/5445) [0.109, 0.127] | 0.322 (1753/5445) [0.310, 0.334] | 0.025 (137/5445) [0.021, 0.030] | 0.025 (138/5445) [0.021, 0.030] |

Part A windows of 192.168.56.20 (270), 192.168.56.30 (39) are in T1 and T3 but in no T2 row (amendment of 2026-11-30, point 3).

False alarms by the class they fired as:

| part | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|
| N | – | SSH_BRUTEFORCE 28 | SSH_BRUTEFORCE 176, HTTP_FLOOD 9 | SSH_BRUTEFORCE 485, HTTP_FLOOD 47 | ATTACK_OTHER 41, SSH_BRUTEFORCE 3 | ATTACK_OTHER 41, SSH_BRUTEFORCE 3 |
| F1 | – | SSH_BRUTEFORCE 12 | SSH_BRUTEFORCE 78 | SSH_BRUTEFORCE 151, HTTP_FLOOD 1 | ATTACK_OTHER 18, SSH_BRUTEFORCE 1 | ATTACK_OTHER 18, SSH_BRUTEFORCE 1 |
| N2 | – | SSH_BRUTEFORCE 6 | SSH_BRUTEFORCE 39, HTTP_FLOOD 1 | SSH_BRUTEFORCE 105, HTTP_FLOOD 9 | ATTACK_OTHER 8 | ATTACK_OTHER 8 |
| F2 | HTTP_FLOOD 26 | HTTP_FLOOD 20, SSH_BRUTEFORCE 6 | SSH_BRUTEFORCE 33, HTTP_FLOOD 28 | SSH_BRUTEFORCE 156, HTTP_FLOOD 29 | ATTACK_OTHER 2, SSH_BRUTEFORCE 1 | HTTP_FLOOD 23, SYN_FLOOD 4, ATTACK_OTHER 2, SSH_BRUTEFORCE 1 |
| N3 | HTTP_FLOOD 1 | SSH_BRUTEFORCE 12, HTTP_FLOOD 1 | SSH_BRUTEFORCE 75, HTTP_FLOOD 8 | SSH_BRUTEFORCE 203, HTTP_FLOOD 20 | ATTACK_OTHER 16 | ATTACK_OTHER 16, HTTP_FLOOD 1 |
| B1 | – | SSH_BRUTEFORCE 25 | SSH_BRUTEFORCE 53, HTTP_FLOOD 3 | SSH_BRUTEFORCE 105, HTTP_FLOOD 5 | ATTACK_OTHER 8, SSH_BRUTEFORCE 2 | ATTACK_OTHER 8, SSH_BRUTEFORCE 2 |
| N4 | – | SSH_BRUTEFORCE 14, HTTP_FLOOD 1 | SSH_BRUTEFORCE 81, HTTP_FLOOD 3 | SSH_BRUTEFORCE 209, HTTP_FLOOD 10 | ATTACK_OTHER 16, SSH_BRUTEFORCE 1 | ATTACK_OTHER 16, SSH_BRUTEFORCE 1 |
| B2 | SSH_BRUTEFORCE 13 | SSH_BRUTEFORCE 25 | SSH_BRUTEFORCE 40 | SSH_BRUTEFORCE 107, HTTP_FLOOD 14 | ATTACK_OTHER 8, SSH_BRUTEFORCE 1 | ATTACK_OTHER 8, SSH_BRUTEFORCE 4 |
| N5 | SSH_BRUTEFORCE 4 | SSH_BRUTEFORCE 37 | SSH_BRUTEFORCE 198, HTTP_FLOOD 11 | SSH_BRUTEFORCE 516, HTTP_FLOOD 36 | ATTACK_OTHER 40, SSH_BRUTEFORCE 3 | ATTACK_OTHER 40, SSH_BRUTEFORCE 3 |
| A-background (pool .41-.51) | – | SSH_BRUTEFORCE 54 | SSH_BRUTEFORCE 347, HTTP_FLOOD 11 | SSH_BRUTEFORCE 944, HTTP_FLOOD 64 | ATTACK_OTHER 72, SSH_BRUTEFORCE 4 | ATTACK_OTHER 72, SSH_BRUTEFORCE 4 |
| A: attacker 192.168.56.10 BENIGN windows | PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | ATTACK_OTHER 1 | PORT_SCAN 1 |
| N6 | – | SSH_BRUTEFORCE 6 | SSH_BRUTEFORCE 37, HTTP_FLOOD 3 | SSH_BRUTEFORCE 106, HTTP_FLOOD 7 | ATTACK_OTHER 8, SSH_BRUTEFORCE 1 | ATTACK_OTHER 8, SSH_BRUTEFORCE 1 |
| no part (after N6) | – | – | SSH_BRUTEFORCE 3, HTTP_FLOOD 1 | SSH_BRUTEFORCE 5 | – | – |
| background N + N2-N6 | SSH_BRUTEFORCE 4, HTTP_FLOOD 1 | SSH_BRUTEFORCE 103, HTTP_FLOOD 2 | SSH_BRUTEFORCE 606, HTTP_FLOOD 35 | SSH_BRUTEFORCE 1624, HTTP_FLOOD 129 | ATTACK_OTHER 129, SSH_BRUTEFORCE 8 | ATTACK_OTHER 129, SSH_BRUTEFORCE 8, HTTP_FLOOD 1 |

## T3 — FPR per source, after the filter

Every pool address also sends DNS lookups and NTP polls to the Victim (N3c).

| source | role | BENIGN windows | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|
| 192.168.56.41 | browse: busy; DNS and NTP | 899 | 0.000 (0/899) [0.000, 0.004] | 0.000 (0/899) [0.000, 0.004] | 0.001 (1/899) [0.000, 0.006] | 0.026 (23/899) [0.017, 0.038] | 0.032 (29/899) [0.023, 0.046] | 0.032 (29/899) [0.023, 0.046] |
| 192.168.56.42 | browse: busy; DNS and NTP | 899 | 0.000 (0/899) [0.000, 0.004] | 0.000 (0/899) [0.000, 0.004] | 0.000 (0/899) [0.000, 0.004] | 0.020 (18/899) [0.013, 0.031] | 0.032 (29/899) [0.023, 0.046] | 0.032 (29/899) [0.023, 0.046] |
| 192.168.56.43 | browse: crawler; DNS and NTP | 900 | 0.000 (0/900) [0.000, 0.004] | 0.000 (0/900) [0.000, 0.004] | 0.000 (0/900) [0.000, 0.004] | 0.604 (544/900) [0.572, 0.636] | 0.032 (29/900) [0.023, 0.046] | 0.032 (29/900) [0.023, 0.046] |
| 192.168.56.44 | browse: light; DNS and NTP | 767 | 0.000 (0/767) [0.000, 0.005] | 0.000 (0/767) [0.000, 0.005] | 0.020 (15/767) [0.012, 0.032] | 0.246 (189/767) [0.217, 0.278] | 0.038 (29/767) [0.026, 0.054] | 0.038 (29/767) [0.026, 0.054] |
| 192.168.56.45 | browse: api; DNS and NTP | 901 | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] | 0.003 (3/901) [0.001, 0.010] | 0.001 (1/901) [0.000, 0.006] | 0.002 (2/901) [0.001, 0.008] | 0.002 (2/901) [0.001, 0.008] |
| 192.168.56.46 | browse: light; DNS and NTP | 878 | 0.000 (0/878) [0.000, 0.004] | 0.000 (0/878) [0.000, 0.004] | 0.024 (21/878) [0.016, 0.036] | 0.326 (286/878) [0.296, 0.357] | 0.033 (29/878) [0.023, 0.047] | 0.033 (29/878) [0.023, 0.047] |
| 192.168.56.47 | browse: busy; DNS and NTP | 887 | 0.000 (0/887) [0.000, 0.004] | 0.001 (1/887) [0.000, 0.006] | 0.000 (0/887) [0.000, 0.004] | 0.018 (16/887) [0.011, 0.029] | 0.033 (29/887) [0.023, 0.047] | 0.033 (29/887) [0.023, 0.047] |
| 192.168.56.48 | browse: light; DNS and NTP | 893 | 0.000 (0/893) [0.000, 0.004] | 0.000 (0/893) [0.000, 0.004] | 0.015 (13/893) [0.009, 0.025] | 0.247 (221/893) [0.220, 0.277] | 0.032 (29/893) [0.023, 0.046] | 0.032 (29/893) [0.023, 0.046] |
| 192.168.56.49 | F2 flash crowd behind one address (8 users, 480-540 s); DNS and NTP | 821 | 0.033 (27/821) [0.023, 0.047] | 0.026 (21/821) [0.017, 0.039] | 0.272 (223/821) [0.242, 0.303] | 0.717 (589/821) [0.686, 0.747] | 0.001 (1/821) [0.000, 0.007] | 0.035 (29/821) [0.025, 0.050] |
| 192.168.56.50 | SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s); DNS and NTP | 577 | 0.029 (17/577) [0.018, 0.047] | 0.081 (47/577) [0.062, 0.107] | 0.144 (83/577) [0.118, 0.175] | 0.957 (552/577) [0.937, 0.970] | 0.003 (2/577) [0.001, 0.013] | 0.009 (5/577) [0.004, 0.020] |
| 192.168.56.51 | monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s; DNS and NTP | 900 | 0.000 (0/900) [0.000, 0.004] | 0.198 (178/900) [0.173, 0.225] | 0.977 (879/900) [0.965, 0.985] | 0.983 (885/900) [0.973, 0.990] | 0.050 (45/900) [0.038, 0.066] | 0.050 (45/900) [0.038, 0.066] |
| client VM 192.168.56.40 | the `lab_guard` ping only (N1) | 12 | 0.000 (0/12) [0.000, 0.242] | 0.000 (0/12) [0.000, 0.242] | 0.000 (0/12) [0.000, 0.242] | 0.833 (10/12) [0.552, 0.953] | 0.083 (1/12) [0.015, 0.354] | 0.083 (1/12) [0.015, 0.354] |
| Defender 192.168.56.30 | the orchestrator's SSH to the traffic agents (trusted, H3) | 51 | 0.000 (0/51) [0.000, 0.070] | 0.000 (0/51) [0.000, 0.070] | 0.000 (0/51) [0.000, 0.070] | 0.000 (0/51) [0.000, 0.070] | 0.000 (0/51) [0.000, 0.070] | 0.000 (0/51) [0.000, 0.070] |
| Victim 192.168.56.20 | replies (protected host) | 901 | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] | 0.000 (0/901) [0.000, 0.004] |
| attacker 192.168.56.10 | BENIGN windows only (outside the episodes) | 5 | 0.200 (1/5) [0.036, 0.624] | 0.600 (3/5) [0.231, 0.882] | 0.600 (3/5) [0.231, 0.882] | 0.600 (3/5) [0.231, 0.882] | 0.200 (1/5) [0.036, 0.624] | 0.200 (1/5) [0.036, 0.624] |
| pool .41-.51 | | 9322 | 0.005 (44/9322) [0.004, 0.006] | 0.026 (247/9322) [0.023, 0.030] | 0.133 (1238/9322) [0.126, 0.140] | 0.357 (3324/9322) [0.347, 0.366] | 0.027 (253/9322) [0.024, 0.031] | 0.030 (284/9322) [0.027, 0.034] |
| all BENIGN windows | | 10291 | 0.004 (45/10291) [0.003, 0.006] | 0.024 (250/10291) [0.021, 0.027] | 0.121 (1241/10291) [0.114, 0.127] | 0.324 (3337/10291) [0.315, 0.333] | 0.025 (255/10291) [0.022, 0.028] | 0.028 (286/10291) [0.025, 0.031] |

False alarms per source by the class they fired as:

| source | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|
| 192.168.56.41 | – | – | HTTP_FLOOD 1 | SSH_BRUTEFORCE 22, HTTP_FLOOD 1 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.42 | – | – | – | SSH_BRUTEFORCE 17, HTTP_FLOOD 1 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.43 | – | – | – | SSH_BRUTEFORCE 544 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.44 | – | – | HTTP_FLOOD 15 | SSH_BRUTEFORCE 122, HTTP_FLOOD 67 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.45 | – | – | SSH_BRUTEFORCE 3 | SSH_BRUTEFORCE 1 | ATTACK_OTHER 2 | ATTACK_OTHER 2 |
| 192.168.56.46 | – | – | HTTP_FLOOD 20, SSH_BRUTEFORCE 1 | SSH_BRUTEFORCE 218, HTTP_FLOOD 68 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.47 | – | HTTP_FLOOD 1 | – | SSH_BRUTEFORCE 16 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.48 | – | – | HTTP_FLOOD 13 | SSH_BRUTEFORCE 145, HTTP_FLOOD 76 | ATTACK_OTHER 29 | ATTACK_OTHER 29 |
| 192.168.56.49 | HTTP_FLOOD 27 | HTTP_FLOOD 21 | SSH_BRUTEFORCE 194, HTTP_FLOOD 29 | SSH_BRUTEFORCE 560, HTTP_FLOOD 29 | ATTACK_OTHER 1 | HTTP_FLOOD 24, SYN_FLOOD 4, ATTACK_OTHER 1 |
| 192.168.56.50 | SSH_BRUTEFORCE 17 | SSH_BRUTEFORCE 47 | SSH_BRUTEFORCE 83 | SSH_BRUTEFORCE 552 | SSH_BRUTEFORCE 2 | SSH_BRUTEFORCE 5 |
| 192.168.56.51 | – | SSH_BRUTEFORCE 178 | SSH_BRUTEFORCE 879 | SSH_BRUTEFORCE 885 | ATTACK_OTHER 30, SSH_BRUTEFORCE 15 | ATTACK_OTHER 30, SSH_BRUTEFORCE 15 |
| client VM 192.168.56.40 | – | – | – | SSH_BRUTEFORCE 10 | ATTACK_OTHER 1 | ATTACK_OTHER 1 |
| Defender 192.168.56.30 | – | – | – | – | – | – |
| Victim 192.168.56.20 | – | – | – | – | – | – |
| attacker 192.168.56.10 | PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | SSH_BRUTEFORCE 2, PORT_SCAN 1 | ATTACK_OTHER 1 | PORT_SCAN 1 |

### T3t — BENIGN windows of the attacker

| capture | window | previous attacker episode (t_end) | s after t_end | in the 60 s tail | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|---|---|---|
| eval-04 | 2026-11-29T20:03:34Z–20:03:36Z | none | n/a | no | PORT_SCAN | PORT_SCAN | PORT_SCAN | PORT_SCAN | ATTACK_OTHER | PORT_SCAN |
| eval-04 | 2026-11-29T20:05:02Z–20:05:04Z | SYN_FLOOD (2026-11-29T20:04:11Z) | 51 | yes | BENIGN | BENIGN | BENIGN | BENIGN | BENIGN | BENIGN |
| eval-04 | 2026-11-29T20:08:24Z–20:08:26Z | SSH_BRUTEFORCE (2026-11-29T20:08:21Z) | 3 | yes | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | SSH_BRUTEFORCE | BENIGN | BENIGN |
| eval-04 | 2026-11-29T20:10:32Z–20:10:34Z | SSH_BRUTEFORCE (2026-11-29T20:10:31Z) | 1 | yes | BENIGN | SSH_BRUTEFORCE | SSH_BRUTEFORCE | SSH_BRUTEFORCE | BENIGN | BENIGN |
| eval-04 | 2026-11-29T20:12:02Z–20:12:04Z | SSH_BRUTEFORCE (2026-11-29T20:10:31Z) | 91 | no | BENIGN | BENIGN | BENIGN | BENIGN | BENIGN | BENIGN |

3 of 5 BENIGN windows of the attacker start within 60 s after the end of one of its episodes (after: SSH_BRUTEFORCE 2, SYN_FLOOD 1); a fired one is also a tail FP in T4.

## T4 — Routing of the hybrid per part

Windows per route (true BENIGN / attack); LLM calls = CONFIRM + ESCALATE rows sent to the LLM. The answers are those of H1b, before the filter.

| part | CLEAR_BENIGN | ESCALATE | CONFIRM | CLEAR_ATTACK | LLM calls | CONFIRM: confirmed / rejected | ESCALATE: called attack / BENIGN |
|---|---|---|---|---|---|---|---|
| N | 1406 (1406 / 0) | 139 (139 / 0) | 0 (0 / 0) | 149 (149 / 0) | 139 | 0 / 0 | 28 / 111 |
| F1 | 583 (583 / 0) | 60 (60 / 0) | 0 (0 / 0) | 60 (60 / 0) | 60 | 0 / 0 | 12 / 48 |
| N2 | 287 (287 / 0) | 30 (30 / 0) | 0 (0 / 0) | 30 (30 / 0) | 30 | 0 / 0 | 6 / 24 |
| F2 | 221 (221 / 0) | 32 (32 / 0) | 21 (21 / 0) | 35 (35 / 0) | 53 | 13 / 8 | 8 / 24 |
| N3 | 558 (558 / 0) | 60 (60 / 0) | 1 (1 / 0) | 60 (60 / 0) | 61 | 1 / 0 | 12 / 48 |
| B1 | 274 (274 / 0) | 49 (49 / 0) | 0 (0 / 0) | 30 (30 / 0) | 49 | 0 / 0 | 25 / 24 |
| N4 | 551 (551 / 0) | 63 (63 / 0) | 0 (0 / 0) | 60 (60 / 0) | 63 | 0 / 0 | 15 / 48 |
| B2 | 269 (269 / 0) | 36 (36 / 0) | 2 (2 / 0) | 41 (41 / 0) | 38 | 2 / 0 | 12 / 24 |
| N5 | 1402 (1402 / 0) | 153 (153 / 0) | 3 (3 / 0) | 151 (151 / 0) | 156 | 3 / 0 | 33 / 120 |
| A | 2575 (2567 / 8) | 306 (272 / 34) | 9 (0 / 9) | 323 (271 / 52) | 315 | 9 / 0 | 90 / 216 |
| N6 | 282 (282 / 0) | 30 (30 / 0) | 0 (0 / 0) | 30 (30 / 0) | 30 | 0 / 0 | 6 / 24 |
| no part | 20 (20 / 0) | 1 (1 / 0) | 0 (0 / 0) | 2 (2 / 0) | 1 | 0 / 0 | 0 / 1 |
| **all** | 8428 (8420 / 8) | 959 (925 / 34) | 36 (27 / 9) | 971 (919 / 52) | 995 | 28 / 8 | 247 / 712 |

Per source:

| source | CLEAR_BENIGN | ESCALATE | CONFIRM | CLEAR_ATTACK | LLM calls | CONFIRM: confirmed / rejected | ESCALATE: called attack / BENIGN |
|---|---|---|---|---|---|---|---|
| 192.168.56.41 browse: busy | 899 (899 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.42 browse: busy | 899 (899 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.43 browse: crawler | 900 (900 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.44 browse: light | 767 (767 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.45 browse: api | 901 (901 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.46 browse: light | 878 (878 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.47 browse: busy | 886 (886 / 0) | 1 (1 / 0) | 0 (0 / 0) | 0 (0 / 0) | 1 | 0 / 0 | 1 / 0 |
| 192.168.56.48 browse: light | 893 (893 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | 792 (792 / 0) | 2 (2 / 0) | 22 (22 / 0) | 5 (5 / 0) | 24 | 14 / 8 | 2 / 0 |
| 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | 530 (530 / 0) | 30 (30 / 0) | 5 (5 / 0) | 12 (12 / 0) | 35 | 5 / 0 | 30 / 0 |
| 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | 10 (10 / 0) | 890 (890 / 0) | 0 (0 / 0) | 0 (0 / 0) | 890 | 0 / 0 | 178 / 712 |
| client VM 192.168.56.40 | 12 (12 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| Defender 192.168.56.30 | 51 (51 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 0 | 0 / 0 | 0 / 0 |
| Victim 192.168.56.20 | 0 (0 / 0) | 0 (0 / 0) | 0 (0 / 0) | 901 (901 / 0) | 0 | 0 / 0 | 0 / 0 |
| attacker 192.168.56.10 | 10 (2 / 8) | 36 (2 / 34) | 9 (0 / 9) | 53 (1 / 52) | 45 | 9 / 0 | 36 / 0 |

## T5 — Part A: recall and time to first detection

Part A holds every attack window of eval-04. Its only job is to check that recall does not fall apart under the heavier background (N5); it is not a new recall estimate.

| detector | eval-04 part A recall [95% CI] | eval-03 recall [95% CI] | eval-04 point inside the eval-03 interval (E4) |
|---|---|---|---|
| rules | 0.592 (61/103) [0.496, 0.682] | 0.527 (78/148) [0.447, 0.606] | yes |
| hybrid gemma3:4b | 0.922 (95/103) [0.854, 0.960] | 0.919 (136/148) [0.864, 0.953] | yes |
| Random Forest | 0.883 (91/103) [0.807, 0.932] | 0.797 (118/148) [0.725, 0.854] | no (above) |
| XGBoost | 0.922 (95/103) [0.854, 0.960] | 0.838 (124/148) [0.770, 0.889] | no (above) |
| suricata | 0.097 (10/103) [0.054, 0.170] | 0.101 (15/148) [0.062, 0.160] | yes |
| suricata-tuned | 0.563 (58/103) [0.467, 0.655] | 0.527 (78/148) [0.447, 0.606] | yes |

### T5s — The episodes by their scenario step

Each cell: `ttd_s` (windows detected / windows of the episode), or `missed`. The same numbers as the episode table below.

| episode (scenario) | t_start–t_end | rules | hybrid gemma3:4b | Random Forest | XGBoost | suricata | suricata-tuned |
|---|---|---|---|---|---|---|---|
| PORT_SCAN | 2026-11-29T20:03:31Z–20:03:34Z | 3.0 (1/2) | 3.0 (1/2) | 3.0 (1/2) | 3.0 (1/2) | missed (0/2) | 3.0 (1/2) |
| SYN_FLOOD | 2026-11-29T20:03:51Z–20:04:11Z | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | 3.0 (10/11) |
| HTTP_FLOOD 200 rps | 2026-11-29T20:04:31Z–20:05:02Z | 3.0 (15/16) | 3.0 (15/16) | 3.0 (15/16) | 3.0 (15/16) | missed (0/16) | 3.0 (15/16) |
| UDP_FLOOD | 2026-11-29T20:06:11Z–20:06:31Z | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | 3.0 (10/11) |
| ICMP_FLOOD | 2026-11-29T20:06:41Z–20:07:01Z | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | 3.0 (10/11) |
| SSH_BRUTEFORCE -t 4 | 2026-11-29T20:07:21Z–20:08:21Z | 25.0 (13/20) | 3.0 (19/20) | 1.0 (18/20) | 1.0 (20/20) | 3.0 (1/20) | 3.0 (3/20) |
| SSH_BRUTEFORCE -t 2 | 2026-11-29T20:09:31Z–20:10:31Z | 59.0 (2/21) | 3.0 (20/21) | 1.0 (15/21) | 1.0 (15/21) | 21.0 (1/21) | 21.0 (2/21) |
| HTTP_FLOOD 74 rps | 2026-11-29T20:11:41Z–20:12:02Z | missed (0/11) | 3.0 (10/11) | 3.0 (10/11) | 3.0 (10/11) | missed (0/11) | missed (0/11) |

### T5e — Episodes, after the filter

`ttd_s` = first detected `window_end` − `t_start`; tail FP = BENIGN windows of the source predicted as an attack within 60 s after `t_end`.

| capture | episode | detector | windows | detected | recall_e [95% CI] | ttd_s | windows before first | tail FP |
|---|---|---|---|---|---|---|---|---|
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | rules | 20 | 13 | 0.650 (13/20) [0.433, 0.819] | 25.0 | 7 | 0 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | hybrid gemma3:4b | 20 | 19 | 0.950 (19/20) [0.764, 0.991] | 3.0 | 1 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | Random Forest | 20 | 18 | 0.900 (18/20) [0.699, 0.972] | 1.0 | 0 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | XGBoost | 20 | 20 | 1.000 (20/20) [0.839, 1.000] | 1.0 | 0 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | suricata | 20 | 1 | 0.050 (1/20) [0.009, 0.236] | 3.0 | 1 | 0 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:07:21Z–20:08:21Z | suricata-tuned | 20 | 3 | 0.150 (3/20) [0.052, 0.360] | 3.0 | 1 | 0 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | rules | 21 | 2 | 0.095 (2/21) [0.027, 0.289] | 59.0 | 19 | 0 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | hybrid gemma3:4b | 21 | 20 | 0.952 (20/21) [0.773, 0.992] | 3.0 | 1 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | Random Forest | 21 | 15 | 0.714 (15/21) [0.500, 0.862] | 1.0 | 0 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | XGBoost | 21 | 15 | 0.714 (15/21) [0.500, 0.862] | 1.0 | 0 | 1 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | suricata | 21 | 1 | 0.048 (1/21) [0.008, 0.227] | 21.0 | 7 | 0 |
| eval-04 | SSH_BRUTEFORCE 192.168.56.10 2026-11-29T20:09:31Z–20:10:31Z | suricata-tuned | 21 | 2 | 0.095 (2/21) [0.027, 0.289] | 21.0 | 7 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | rules | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | hybrid gemma3:4b | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | Random Forest | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | XGBoost | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | suricata | 16 | 0 | 0.000 (0/16) [0.000, 0.194] | n/a | n/a | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:04:31Z–20:05:02Z | suricata-tuned | 16 | 15 | 0.938 (15/16) [0.717, 0.989] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | rules | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | Random Forest | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | XGBoost | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | HTTP_FLOOD 192.168.56.10 2026-11-29T20:11:41Z–20:12:02Z | suricata-tuned | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | rules | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 3.0 | 1 | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | hybrid gemma3:4b | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 3.0 | 1 | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | Random Forest | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 3.0 | 1 | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | XGBoost | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 3.0 | 1 | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | suricata | 2 | 0 | 0.000 (0/2) [0.000, 0.658] | n/a | n/a | 0 |
| eval-04 | PORT_SCAN 192.168.56.10 2026-11-29T20:03:31Z–20:03:34Z | suricata-tuned | 2 | 1 | 0.500 (1/2) [0.095, 0.905] | 3.0 | 1 | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | rules | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | Random Forest | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | XGBoost | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | SYN_FLOOD 192.168.56.10 2026-11-29T20:03:51Z–20:04:11Z | suricata-tuned | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | rules | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | Random Forest | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | XGBoost | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | UDP_FLOOD 192.168.56.10 2026-11-29T20:06:11Z–20:06:31Z | suricata-tuned | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | rules | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | hybrid gemma3:4b | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | Random Forest | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | XGBoost | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | suricata | 11 | 0 | 0.000 (0/11) [0.000, 0.259] | n/a | n/a | 0 |
| eval-04 | ICMP_FLOOD 192.168.56.10 2026-11-29T20:06:41Z–20:07:01Z | suricata-tuned | 11 | 10 | 0.909 (10/11) [0.623, 0.984] | 3.0 | 1 | 0 |

Per attack type (pooled = the episodes of both captures):

| attack type | capture | detector | episodes | median ttd_s | missed | tail FP |
|---|---|---|---|---|---|---|
| SSH_BRUTEFORCE | eval-04 | rules | 2 | 42.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-04 | hybrid gemma3:4b | 2 | 3.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-04 | Random Forest | 2 | 1.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-04 | XGBoost | 2 | 1.0 | 0 | 2 |
| SSH_BRUTEFORCE | eval-04 | suricata | 2 | 12.0 | 0 | 0 |
| SSH_BRUTEFORCE | eval-04 | suricata-tuned | 2 | 12.0 | 0 | 0 |
| HTTP_FLOOD | eval-04 | rules | 2 | 3.0 | 1 | 0 |
| HTTP_FLOOD | eval-04 | hybrid gemma3:4b | 2 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-04 | Random Forest | 2 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-04 | XGBoost | 2 | 3.0 | 0 | 0 |
| HTTP_FLOOD | eval-04 | suricata | 2 | n/a | 2 | 0 |
| HTTP_FLOOD | eval-04 | suricata-tuned | 2 | 3.0 | 1 | 0 |
| PORT_SCAN | eval-04 | rules | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-04 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-04 | Random Forest | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-04 | XGBoost | 1 | 3.0 | 0 | 0 |
| PORT_SCAN | eval-04 | suricata | 1 | n/a | 1 | 0 |
| PORT_SCAN | eval-04 | suricata-tuned | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-04 | rules | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-04 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-04 | Random Forest | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-04 | XGBoost | 1 | 3.0 | 0 | 0 |
| SYN_FLOOD | eval-04 | suricata | 1 | n/a | 1 | 0 |
| SYN_FLOOD | eval-04 | suricata-tuned | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-04 | rules | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-04 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-04 | Random Forest | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-04 | XGBoost | 1 | 3.0 | 0 | 0 |
| UDP_FLOOD | eval-04 | suricata | 1 | n/a | 1 | 0 |
| UDP_FLOOD | eval-04 | suricata-tuned | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-04 | rules | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-04 | hybrid gemma3:4b | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-04 | Random Forest | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-04 | XGBoost | 1 | 3.0 | 0 | 0 |
| ICMP_FLOOD | eval-04 | suricata | 1 | n/a | 1 | 0 |
| ICMP_FLOOD | eval-04 | suricata-tuned | 1 | 3.0 | 0 | 0 |

## T6 — What caused each group of false alarms

One line per detector, source and class of the false alarms (BENIGN windows predicted as an attack, after the filter). Feature = the one the class's rule reads, min / median / max over the group's windows. Hybrid: the routes of the group and the LLM's most frequent reasons. Suricata: the most frequent signatures. The ML models do not read a threshold: for them the rule's feature is shown only for comparison (a 0 says the model fired on something else).

| detector | source | class | FP | parts | feature: min / median / max | why |
|---|---|---|---|---|---|---|
| rules | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | HTTP_FLOOD | 27 | F2 26, N3 1 | http_requests / window_seconds: 79.5 / 94 / 108.5 | – |
| rules | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 17 | B2 13, N5 4 | recent_completed_conns_per_port["22"]: 9 / 12 / 12 | – |
| rules | attacker 192.168.56.10 | PORT_SCAN | 1 | A 1 | unique_ports: 1001 / 1001 / 1001 | – |
| hybrid gemma3:4b | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | SSH_BRUTEFORCE | 178 | N 28, F1 12, N2 6, F2 6, N3 12, B1 6, N4 12, B2 6, N5 30, A 54, N6 6 | recent_completed_conns_per_port["22"]: 3 / 6 / 7 | ESCALATE 178; LLM: 168× "recent_completed_conns_per_port 22 is 6 and 80 is 30: repeated SSH logins."; 6× "recent_completed_conns_per_port 22 is 6 and new_conns 2: repeated SSH logins." |
| hybrid gemma3:4b | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 47 | B1 19, N4 2, B2 19, N5 7 | recent_completed_conns_per_port["22"]: 3 / 6 / 12 | ESCALATE 30, CLEAR_ATTACK 12, CONFIRM 5; LLM: 19× "recent_completed_conns_per_port 22 is 6: repeated SSH logins."; 4× "recent_completed_conns_per_port 22 is 5: repeated SSH logins." |
| hybrid gemma3:4b | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | HTTP_FLOOD | 21 | F2 20, N3 1 | http_requests / window_seconds: 70 / 93.5 / 108.5 | CONFIRM 14, CLEAR_ATTACK 5, ESCALATE 2; LLM: 1× "packet_rate 553.5, unique_ports 2, http_requests 176: a high rate of HTTP requests."; 1× "packet_rate 539.5, unique_ports 2, http_requests 169, syn_count 170: high rate of HTTP requests." |
| hybrid gemma3:4b | attacker 192.168.56.10 | SSH_BRUTEFORCE | 2 | A 2 | recent_completed_conns_per_port["22"]: 6 / 7 / 8 | ESCALATE 2; LLM: 1× "recent_completed_conns_per_port 22 is 8: repeated SSH logins."; 1× "recent_completed_conns_per_port 22 is 6: repeated SSH logins." |
| hybrid gemma3:4b | attacker 192.168.56.10 | PORT_SCAN | 1 | A 1 | unique_ports: 1001 / 1001 / 1001 | CLEAR_ATTACK 1 (rule alone) |
| hybrid gemma3:4b | 192.168.56.47 browse: busy | HTTP_FLOOD | 1 | N4 1 | http_requests / window_seconds: 45 / 45 / 45 | ESCALATE 1; LLM: 1× "packet_rate 280.5, unique_ports 2, http_requests 90, new_conns 89: high rate of HTTP requests to port 80." |
| Random Forest | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | SSH_BRUTEFORCE | 879 | N 128, F1 60, N2 30, F2 30, N3 60, B1 30, N4 60, B2 30, N5 150, A 270, N6 30, none 1 | recent_completed_conns_per_port["22"]: 5 / 6 / 7 | – |
| Random Forest | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | SSH_BRUTEFORCE | 194 | N 37, F1 15, N2 6, N3 10, B1 7, N4 16, B2 7, N5 28, A 62, N6 5, none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| Random Forest | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 83 | N 10, F1 3, N2 3, F2 2, N3 4, B1 16, N4 5, B2 3, N5 20, A 15, N6 2 | recent_completed_conns_per_port["22"]: 0 / 0 / 11 | – |
| Random Forest | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | HTTP_FLOOD | 29 | F2 28, N3 1 | http_requests / window_seconds: 70 / 93.5 / 108.5 | – |
| Random Forest | 192.168.56.46 browse: light | HTTP_FLOOD | 20 | N 2, N2 1, N3 2, B1 2, N4 2, N5 6, A 3, N6 2 | http_requests / window_seconds: 3.5 / 3.5 / 6.5 | – |
| Random Forest | 192.168.56.44 browse: light | HTTP_FLOOD | 15 | N 6, N3 1, B1 1, N5 3, A 3, none 1 | http_requests / window_seconds: 3.5 / 3.5 / 6 | – |
| Random Forest | 192.168.56.48 browse: light | HTTP_FLOOD | 13 | N3 4, N4 1, N5 2, A 5, N6 1 | http_requests / window_seconds: 3.5 / 3.5 / 6 | – |
| Random Forest | 192.168.56.45 browse: api | SSH_BRUTEFORCE | 3 | N 1, F2 1, none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| Random Forest | attacker 192.168.56.10 | SSH_BRUTEFORCE | 2 | A 2 | recent_completed_conns_per_port["22"]: 6 / 7 / 8 | – |
| Random Forest | attacker 192.168.56.10 | PORT_SCAN | 1 | A 1 | unique_ports: 1001 / 1001 / 1001 | – |
| Random Forest | 192.168.56.41 browse: busy | HTTP_FLOOD | 1 | N 1 | http_requests / window_seconds: 4 / 4 / 4 | – |
| Random Forest | 192.168.56.46 browse: light | SSH_BRUTEFORCE | 1 | N3 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | SSH_BRUTEFORCE | 885 | N 134, F1 60, N2 30, F2 30, N3 60, B1 30, N4 60, B2 30, N5 150, A 270, N6 30, none 1 | recent_completed_conns_per_port["22"]: 4 / 6 / 7 | – |
| XGBoost | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | SSH_BRUTEFORCE | 560 | N 98, F1 47, N2 18, F2 1, N3 40, B1 21, N4 40, B2 23, N5 91, A 160, N6 20, none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 552 | N 86, F1 42, N2 19, F2 18, N3 34, B1 19, N4 29, B2 18, N5 98, A 172, N6 16, none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 12 | – |
| XGBoost | 192.168.56.43 browse: crawler | SSH_BRUTEFORCE | 544 | N 88, N2 18, F2 11, N3 40, B1 18, N4 39, B2 18, N5 100, A 186, N6 25, none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.46 browse: light | SSH_BRUTEFORCE | 218 | N 35, N2 9, F2 20, N3 11, B1 7, N4 19, B2 6, N5 27, A 79, N6 5 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.48 browse: light | SSH_BRUTEFORCE | 145 | N 28, F1 1, N2 2, F2 12, N3 8, B1 4, N4 9, B2 4, N5 27, A 43, N6 7 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.44 browse: light | SSH_BRUTEFORCE | 122 | N 15, N2 8, F2 10, N3 7, B1 4, N4 13, B2 6, N5 23, A 34, N6 2 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.48 browse: light | HTTP_FLOOD | 76 | N 19, N2 5, F2 1, N3 4, N4 4, B2 4, N5 15, A 22, N6 2 | http_requests / window_seconds: 2.5 / 3 / 4.5 | – |
| XGBoost | 192.168.56.46 browse: light | HTTP_FLOOD | 68 | N 12, F1 1, N2 1, N3 7, B1 3, N4 3, B2 7, N5 11, A 20, N6 3 | http_requests / window_seconds: 2.5 / 4 / 4.5 | – |
| XGBoost | 192.168.56.44 browse: light | HTTP_FLOOD | 67 | N 14, N2 3, N3 8, B1 2, N4 3, B2 3, N5 10, A 22, N6 2 | http_requests / window_seconds: 2.5 / 4 / 4.5 | – |
| XGBoost | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | HTTP_FLOOD | 29 | F2 28, N3 1 | http_requests / window_seconds: 70 / 93.5 / 108.5 | – |
| XGBoost | 192.168.56.41 browse: busy | SSH_BRUTEFORCE | 22 | F2 21, N3 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.42 browse: busy | SSH_BRUTEFORCE | 17 | F2 16, N3 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | 192.168.56.47 browse: busy | SSH_BRUTEFORCE | 16 | F2 16 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | client VM 192.168.56.40 | SSH_BRUTEFORCE | 10 | N 1, F1 1, N2 1, F2 1, N3 1, B1 2, B2 2, N6 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| XGBoost | attacker 192.168.56.10 | SSH_BRUTEFORCE | 2 | A 2 | recent_completed_conns_per_port["22"]: 6 / 7 / 8 | – |
| XGBoost | attacker 192.168.56.10 | PORT_SCAN | 1 | A 1 | unique_ports: 1001 / 1001 / 1001 | – |
| XGBoost | 192.168.56.41 browse: busy | HTTP_FLOOD | 1 | N 1 | http_requests / window_seconds: 4 / 4 / 4 | – |
| XGBoost | 192.168.56.42 browse: busy | HTTP_FLOOD | 1 | N 1 | http_requests / window_seconds: 3 / 3 / 3 | – |
| XGBoost | 192.168.56.45 browse: api | SSH_BRUTEFORCE | 1 | none 1 | recent_completed_conns_per_port["22"]: 0 / 0 / 0 | – |
| suricata | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | ATTACK_OTHER | 30 | N 5, F1 2, N2 1, F2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 30× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.41 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.42 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.43 browse: crawler | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.44 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.46 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.47 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.48 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | SSH_BRUTEFORCE | 15 | N 3, F1 1, F2 1, B1 1, N4 1, N5 3, A 4, N6 1 | recent_completed_conns_per_port["22"]: 5 / 6 / 6 | 15× "ET SCAN Potential SSH Scan" |
| suricata | 192.168.56.45 browse: api | ATTACK_OTHER | 2 | F1 2 | – | 2× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 2 | B1 1, B2 1 | recent_completed_conns_per_port["22"]: 5 / 5 / 5 | 2× "ET SCAN Potential SSH Scan" |
| suricata | attacker 192.168.56.10 | ATTACK_OTHER | 1 | A 1 | – | 1× "GPL ICMP PING *NIX" |
| suricata | client VM 192.168.56.40 | ATTACK_OTHER | 1 | N 1 | – | 1× "GPL ICMP PING *NIX" |
| suricata | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | ATTACK_OTHER | 1 | F2 1 | – | 1× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | ATTACK_OTHER | 30 | N 5, F1 2, N2 1, F2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 30× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.41 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.42 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.43 browse: crawler | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.44 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.46 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.47 browse: busy | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.48 browse: light | ATTACK_OTHER | 29 | N 5, F1 2, N2 1, N3 2, B1 1, N4 2, B2 1, N5 5, A 9, N6 1 | – | 29× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | HTTP_FLOOD | 24 | F2 23, N3 1 | http_requests / window_seconds: 70 / 92.25 / 101 | 24× "LOCAL HTTP_FLOOD - HTTP flood, 156 requests within 2 s from one source" |
| suricata-tuned | 192.168.56.51 monitoring: TCP check of port 22 every 10 s, HTTP health check every 2 s | SSH_BRUTEFORCE | 15 | N 3, F1 1, F2 1, B1 1, N4 1, N5 3, A 4, N6 1 | recent_completed_conns_per_port["22"]: 5 / 6 / 6 | 15× "ET SCAN Potential SSH Scan" |
| suricata-tuned | 192.168.56.50 SSH backup B1 (6 files, 660 s) and B2 (12 files, 840 s) | SSH_BRUTEFORCE | 5 | B1 1, B2 4 | recent_completed_conns_per_port["22"]: 5 / 9 / 12 | 4× "LOCAL SSH_BRUTEFORCE - SSH brute force, 9 connections to 22 within 60 s from one…"; 2× "ET SCAN Potential SSH Scan" |
| suricata-tuned | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | SYN_FLOOD | 4 | F2 4 | syn_count: 189 / 194 / 216 | 4× "LOCAL HTTP_FLOOD - HTTP flood, 156 requests within 2 s from one source"; 4× "LOCAL SYN_FLOOD - SYN flood, 200 SYN within 2 s from one source" |
| suricata-tuned | 192.168.56.45 browse: api | ATTACK_OTHER | 2 | F1 2 | – | 2× "ET INFO POSSIBLE Web Crawl using Curl" |
| suricata-tuned | attacker 192.168.56.10 | PORT_SCAN | 1 | A 1 | unique_ports: 1001 / 1001 / 1001 | 49× "LOCAL PORT_SCAN - port scan, 20 closed-port RST-ACK replies within 2 s to one de…"; 4× "LOCAL SYN_FLOOD - SYN flood, 200 SYN within 2 s from one source" |
| suricata-tuned | client VM 192.168.56.40 | ATTACK_OTHER | 1 | N 1 | – | 1× "GPL ICMP PING *NIX" |
| suricata-tuned | 192.168.56.49 F2 flash crowd behind one address (8 users, 480-540 s) | ATTACK_OTHER | 1 | F2 1 | – | 1× "ET INFO POSSIBLE Web Crawl using Curl" |

## Expectations E1-E5 (N11): expectation / result

Written before the capture (tag `prereg-eval-04`, E2 and E5 as amended on 2026-11-27). Not tested for significance; a miss is reported as it is. E4 reads "within the interval" as the eval-04 point recall inside the eval-03 95% Wilson interval.

| ID | expectation (spec N11) | detector | result (eval-04, after the filter) | as expected? |
|---|---|---|---|---|
| E1 | rules quiet on background parts N, N2-N6 | rules | 5 FP of 5445 BENIGN windows: 192.168.56.50 SSH_BRUTEFORCE 4 (N5), 192.168.56.49 HTTP_FLOOD 1 (N3) | no |
| E1 | rules quiet on F1 | rules | 0 FP of 703 BENIGN windows | yes |
| E1 | rules quiet on monitoring 192.168.56.51 (whole capture) | rules | 0 FP of 900 BENIGN windows | yes |
| E1 | rules quiet on B1 | rules | 0 FP of 353 BENIGN windows | yes |
| E1 | rules quiet on DNS / NTP (no UDP_FLOOD on the pool) | rules | 0 UDP_FLOOD FP on the pool | yes |
| E1 | rules fire on B2 (SSH, 192.168.56.50) | rules | SSH_BRUTEFORCE on 13 of 22 windows of 192.168.56.50 in B2 | yes |
| E1 | rules fire on F2 (HTTP, 192.168.56.49); in f2d: 29 full windows, 20 CONFIRM [78, 98), 7 CLEAR_ATTACK, 2 ESCALATE, 27 at or above 78 | rules | HTTP_FLOOD on 26 of 30 windows of 192.168.56.49 in F2; req/s median 93.5, 26 windows at or above 78 | yes |
| E2 | the hybrid adds false alarms on monitoring 192.168.56.51 | hybrid gemma3:4b | 178 FP where the rules are quiet, of 890 ESCALATE BENIGN windows | yes |
| E2 | the hybrid adds false alarms on B1 (192.168.56.50) | hybrid gemma3:4b | 19 FP where the rules are quiet, of 19 ESCALATE BENIGN windows | yes |
| E2 | the hybrid adds false alarms on F2 ESCALATE windows of 192.168.56.49 (2 of 29 in f2d) | hybrid gemma3:4b | 2 FP where the rules are quiet, of 2 ESCALATE BENIGN windows | yes |
| E2 | no hybrid false alarm from the F1 crowd (.41-.48 in F1) | hybrid gemma3:4b | 0 FP of 480 BENIGN windows; other sources in F1: 192.168.56.51 SSH_BRUTEFORCE 12 (F1) | yes |
| E3 | open: do the ML models flag B1 / B2 or the DNS bursts? | Random Forest | B1 192.168.56.50: 16/22 · B2 192.168.56.50: 3/22 · UDP_FLOOD on the pool: 0 · any FP on the pool: 1238/9322 | open (reported) |
| E3 | open: do the ML models flag B1 / B2 or the DNS bursts? | XGBoost | B1 192.168.56.50: 19/22 · B2 192.168.56.50: 18/22 · UDP_FLOOD on the pool: 0 · any FP on the pool: 3324/9322 | open (reported) |
| E4 | part A recall within the eval-03 95% Wilson interval | rules | 0.592 (61/103) [0.496, 0.682] · eval-03 0.527 (78/148) [0.447, 0.606] | yes |
| E4 | part A recall within the eval-03 95% Wilson interval | hybrid gemma3:4b | 0.922 (95/103) [0.854, 0.960] · eval-03 0.919 (136/148) [0.864, 0.953] | yes |
| E4 | part A recall within the eval-03 95% Wilson interval | Random Forest | 0.883 (91/103) [0.807, 0.932] · eval-03 0.797 (118/148) [0.725, 0.854] | no (above) |
| E4 | part A recall within the eval-03 95% Wilson interval | XGBoost | 0.922 (95/103) [0.854, 0.960] · eval-03 0.838 (124/148) [0.770, 0.889] | no (above) |
| E4 | part A recall within the eval-03 95% Wilson interval | suricata | 0.097 (10/103) [0.054, 0.170] · eval-03 0.101 (15/148) [0.062, 0.160] | yes |
| E4 | part A recall within the eval-03 95% Wilson interval | suricata-tuned | 0.563 (58/103) [0.467, 0.655] · eval-03 0.527 (78/148) [0.447, 0.606] | yes |
| E5 | open: on the CONFIRM windows of 192.168.56.49 in F2 (f2d: 29 full windows, 20 CONFIRM [78, 98), 7 CLEAR_ATTACK, 2 ESCALATE) does the LLM reject the rule's alert? | hybrid gemma3:4b | 30 windows of 192.168.56.49 in F2: CONFIRM 21 (confirmed 13, rejected 8), CLEAR_ATTACK 5, ESCALATE 2 | open (reported) |

## Run cost

Hybrid: only the calls the router sends (CONFIRM + ESCALATE), latency per call as Ollama reported it. Rules and ML: per window.

| detector | capture | calls | parse failures (% of decided; cause) | p50 ms | p95 ms | mean prompt tokens | mean output tokens | mean thought tokens | total latency (s) | wall-clock (h:mm:ss) | runs | cost USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | eval-04 | 10394 | – | 0.041 | 0.054 | – | – | – | 0.4 | – | – | – |
| hybrid gemma3:4b | eval-04 | 995 | 0 (0.0% of 995 sent) | 4333 | 4566 | 2697.5 | 50.8 | – | 4078.0 | – | – | – |

| detector | windows | p50 ms | p95 ms | total s |
|---|---|---|---|---|
| Random Forest | 10394 | 28.63 | 31.31 | 300.6 |
| XGBoost | 10394 | 0.81 | 1.13 | 9.1 |
