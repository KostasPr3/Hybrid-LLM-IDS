# Phase 5C A3: calibration of condition R (CIC-IDS2017, calibration part only)

Generated 2026-11-22T16:43:11Z by `python -m ptyxiaki.eval.cicids2017_calibrate report`. Spec `docs/specs/phase-5c-cicids2017.md`, C7, C8 and the amendments of 2026-11-22 and 2026-11-22 (b). Input: the `calibration` part of `labelled-amended/` (amended manifests); OUT_OF_SCOPE and the test part are not read. Not frozen yet: the tag `prereg-cicids2017` comes after the user's review.

Scored calibration windows: BENIGN 944,658, HTTP_FLOOD 659, PORT_SCAN 253, SSH_BRUTEFORCE 932.

## Rule thresholds (method of 2A.2 / 2C.1)

Benign = BENIGN windows that the evaluation filter lets alert (source not a protected host and not whitelisted; the victim servers' windows are left out, as the filter drops their alerts). Attack = the windows of the rule's class. A gap exists when the lowest attack value is above the highest benign value; the R threshold is then its midpoint (decision 7). Without a gap, or without an attack window of the rule's class, R = the larger of the lab value and just over the benign maximum (amendment (b)).

| rule | metric | lab (T) | benign max | benign >= lab | attack windows | attack min | attack min, C6 non-empty | R threshold |
|---|---|---|---|---|---|---|---|---|
| `ssh_bruteforce` | recent_completed_conns_per_port["22"] (completed connections to 22 in the 60 s horizon) | 9 | 2 | 0 | 932 | 10 | 10 | gap; **R = 6** |
| `http_flood` | http_requests / window_seconds | 78 | 92.5 | 7 | 659 | 0 | 0.5 | no gap; **R = 92.6** (just over the benign maximum) |
| `port_scan` | unique_ports | 20 | 169 | 2,905 | 253 | 0 | 2 | no gap; **R = 170** (just over the benign maximum) |
| `syn_flood` | syn_count (and SYN/ACK >= 5, SYN per port >= 5, unchanged) | 200 | 181 | 0 | 0 | - | - | no attack window of this class; **R = 200** (lab value (condition T)) |
| `udp_flood` | protocol_counts.udp / window_seconds | 200 | 1,193.5 | 54 | 0 | - | - | no attack window of this class; **R = 1,193.6** (just over the benign maximum) |
| `icmp_flood` | protocol_counts.icmp / window_seconds | 100 | 3 | 0 | 0 | - | - | no attack window of this class; **R = 100** (lab value (condition T)) |

### `ssh_bruteforce`

Attack values: min 10, 5% 40, 10% 42, 25% 45, median 49; 0 of 932 under the lab threshold.
Highest benign windows (value, day, window start, source): 2 wednesday 2017-07-05T14:01:34Z 192.168.10.14; 2 wednesday 2017-07-05T14:01:32Z 192.168.10.14; 2 wednesday 2017-07-05T14:01:30Z 192.168.10.14; 2 wednesday 2017-07-05T14:01:28Z 192.168.10.14; 2 wednesday 2017-07-05T14:01:26Z 192.168.10.14.
Gap (2, 10]; R threshold 6: margin 4 over the benign maximum and 4 under the attack minimum. On the calibration part it raises no benign alert and catches every attack window.

### `http_flood`

Attack values: min 0, 5% 0, 10% 0, 25% 1.5, median 75; 409 of 659 under the lab threshold.
Highest benign windows (value, day, window start, source): 92.5 friday 2017-07-07T16:36:42Z 192.168.10.19; 92.5 friday 2017-07-07T16:36:04Z 192.168.10.19; 92 tuesday 2017-07-04T13:10:12Z 192.168.10.16; 88 tuesday 2017-07-04T12:58:04Z 192.168.10.12; 87 monday 2017-07-03T14:21:14Z 192.168.10.16.

No gap: the highest benign value is at or above the lowest attack value. The options and their cost on the calibration part:

| option | threshold | benign alerts (calibration) | attack windows caught | C6 non-empty caught |
|---|---|---|---|---|
| just over the benign maximum (**R**) | 92.6 | 0 | 188 / 659 | 188 |
| lab value (condition T) | 78 | 7 | 250 / 659 | 250 |
| lowest C6-non-empty attack window | 0.5 | 13,551 | 533 / 659 | 533 |
| lowest attack window | 0 | 895,905 | 659 / 659 | 533 |

**R = 92.6** (just over the benign maximum; amendment (b)): 0 benign alerts and 188 of 659 attack windows caught on the calibration part. As in 2C.1, a missed attack window is preferred to a false alert; the slower attack windows under R go to the limitations, and the hybrid's ESCALATE zone is the part meant to catch them.

### `port_scan`

Attack values: min 0, 5% 0, 10% 1, 25% 1, median 3; 200 of 253 under the lab threshold.
Highest benign windows (value, day, window start, source): 169 wednesday 2017-07-05T13:25:00Z 192.168.10.1; 169 tuesday 2017-07-04T14:07:04Z 173.223.152.83; 157 monday 2017-07-03T19:33:06Z 192.168.10.1; 149 monday 2017-07-03T19:10:28Z 192.168.10.1; 146 tuesday 2017-07-04T13:06:08Z 192.168.10.1.

No gap: the highest benign value is at or above the lowest attack value. The options and their cost on the calibration part:

| option | threshold | benign alerts (calibration) | attack windows caught | C6 non-empty caught |
|---|---|---|---|---|
| just over the benign maximum (**R**) | 170 | 0 | 51 / 253 | 51 |
| lab value (condition T) | 20 | 2,905 | 53 / 253 | 53 |
| lowest C6-non-empty attack window | 2 | 286,602 | 161 / 253 | 161 |
| lowest attack window | 0 | 895,905 | 253 / 253 | 161 |

**R = 170** (just over the benign maximum; amendment (b)): 0 benign alerts and 51 of 253 attack windows caught on the calibration part. As in 2C.1, a missed attack window is preferred to a false alert; the slower attack windows under R go to the limitations, and the hybrid's ESCALATE zone is the part meant to catch them.

### `syn_flood`

Highest benign windows (value, day, window start, source): 181 tuesday 2017-07-04T14:07:04Z 192.168.10.25; 167 tuesday 2017-07-04T14:07:04Z 173.223.152.83; 164 friday 2017-07-07T16:36:42Z 192.168.10.19; 144 monday 2017-07-03T19:33:06Z 192.168.10.17; 135 tuesday 2017-07-04T14:07:06Z 173.223.152.83.

No SYN flood in the calibration part, so there is no lowest attack value. Benign maximum 181 against the lab 200: 0 benign windows at or over the lab value. **R = 200** (lab value (condition T); amendment (b)): 0 benign alerts on the calibration part. This R threshold comes from benign traffic only and was never tested on an attack; the test part has no such attack either, so it changes only false positives.

### `udp_flood`

Highest benign windows (value, day, window start, source): 1,193.5 monday 2017-07-03T13:42:40Z 172.217.10.110; 1,129 monday 2017-07-03T13:13:06Z 172.217.12.174; 991 monday 2017-07-03T12:15:48Z 172.217.3.110; 819 monday 2017-07-03T12:44:16Z 172.217.12.174; 742 monday 2017-07-03T14:41:54Z 216.58.219.238.

No UDP flood in the calibration part, so there is no lowest attack value. Benign maximum 1,193.5 against the lab 200: 54 benign windows at or over the lab value. **R = 1,193.6** (just over the benign maximum; amendment (b)): 0 benign alerts on the calibration part. This R threshold comes from benign traffic only and was never tested on an attack; the test part has no such attack either, so it changes only false positives.

### `icmp_flood`

Highest benign windows (value, day, window start, source): 3 tuesday 2017-07-04T14:45:32Z 109.201.130.58; 3 monday 2017-07-03T14:56:22Z 172.217.12.147; 3 monday 2017-07-03T14:56:18Z 172.217.12.147; 3 monday 2017-07-03T14:56:14Z 172.217.12.147; 3 monday 2017-07-03T14:56:10Z 172.217.12.147.

No ICMP flood in the calibration part, so there is no lowest attack value. Benign maximum 3 against the lab 100: 0 benign windows at or over the lab value. **R = 100** (lab value (condition T); amendment (b)): 0 benign alerts on the calibration part. This R threshold comes from benign traffic only and was never tested on an attack; the test part has no such attack either, so it changes only false positives.

## Hybrid zones (4A method)

4A: threshold = the rule's R threshold, confirm_max = 1.25 x threshold rounded up, escalate_min from 0.7 x threshold, moved only where the data show a reason (4A moved HTTP to 45 so the missed flood entered the zone). Benign / attack windows of the calibration part in each zone:

### `ssh_bruteforce`

| threshold from | threshold | escalate_min (factor) | confirm_max | ESCALATE benign / attack | CONFIRM benign / attack | CLEAR_ATTACK attack |
|---|---|---|---|---|---|---|
| gap | 6 | 3 (0.5) | 8 | 0 / 0 | 0 / 0 | 932 |
| gap | 6 | 4 (0.6) | 8 | 0 / 0 | 0 / 0 | 932 |
| gap | 6 | 5 (0.7) | 8 | 0 / 0 | 0 / 0 | 932 |
| gap | 6 | 5 (0.8) | 8 | 0 / 0 | 0 / 0 | 932 |

**Zones (amendment (b), 4A default 0.7):** ESCALATE [5, 6), CONFIRM [6, 8), CLEAR_ATTACK >= 8. ESCALATE holds 0 benign and 0 attack windows, CONFIRM 0 benign and 0 attack, CLEAR_ATTACK 932 attack. 0 of 932 attack windows are under ESCALATE (0 of them C6 non-empty).

### `http_flood`

| threshold from | threshold | escalate_min (factor) | confirm_max | ESCALATE benign / attack | CONFIRM benign / attack | CLEAR_ATTACK attack |
|---|---|---|---|---|---|---|
| just over the benign maximum | 92.6 | 46.3 (0.5) | 116 | 96 / 248 | 0 / 48 | 140 |
| just over the benign maximum | 92.6 | 55.6 (0.6) | 116 | 55 / 243 | 0 / 48 | 140 |
| just over the benign maximum | 92.6 | 64.8 (0.7) | 116 | 29 / 242 | 0 / 48 | 140 |
| just over the benign maximum | 92.6 | 74.1 (0.8) | 116 | 14 / 236 | 0 / 48 | 140 |

**Zones (amendment (b), 4A default 0.7):** ESCALATE [64.8, 92.6), CONFIRM [92.6, 116), CLEAR_ATTACK >= 116. ESCALATE holds 29 benign and 242 attack windows, CONFIRM 0 benign and 48 attack, CLEAR_ATTACK 140 attack. 229 of 659 attack windows are under ESCALATE (103 of them C6 non-empty).

`port_scan`, `syn_flood`, `udp_flood`, `icmp_flood` have no zone (4A): any hit is CLEAR_ATTACK.

## Suricata `local.rules` (condition R)

Written to `experiments/cicids2017/local.rules`, every rule active. Counts (3B E5b translation):

| rule | lab (T) | R |
|---|---|---|
| `port_scan` | RST-ACK replies by_dst, count 20, seconds 2 | RST-ACK replies by_dst, count 170, seconds 2 |
| `syn_flood` | SYN by_src, count 200, seconds 2 | SYN by_src, count 200, seconds 2 |
| `udp_flood` | UDP by_src, count 400, seconds 2 | UDP by_src, count 2388, seconds 2 |
| `icmp_flood` | ICMP by_src, count 200, seconds 2 | ICMP by_src, count 200, seconds 2 |
| `http_flood` | HTTP request lines by_src, count 156, seconds 2 | HTTP request lines by_src, count 186, seconds 2 |
| `ssh_bruteforce` | detection_filter by_src, count 8, seconds 60 | detection_filter by_src, count 5, seconds 60 |

## Random Forest and XGBoost of condition R

Fitted on 945,997 calibration windows ({'BENIGN': 944658, 'SSH_BRUTEFORCE': 645, 'HTTP_FLOOD': 533, 'PORT_SCAN': 161}), no sample (decision 8): every scored calibration window except the attack windows that C6 marks empty (`window_is_empty`; amendment (b), wrong labels): {'HTTP_FLOOD': 126, 'PORT_SCAN': 92, 'SSH_BRUTEFORCE': 287} left out. Every BENIGN window stays. 5A hyperparameters (`ml_baseline.make_model`, seed 20261119). Wrapped in `PaddedModel` (seven `CLASSES` columns, absent classes at 0). Versions: {'python': '3.14.4', 'numpy': '2.5.4', 'scikit-learn': '1.9.1', 'xgboost': '3.4.1'}. Files on the data drive (C2):

| model | file | bytes | SHA-256 | fit (s) | classes | training accuracy |
|---|---|---|---|---|---|---|
| Random Forest | `rf.pkl` in `models-r/` | 4,774,205 | `487e396d0f9bee544f772103374126981a3ea5d35a7842699adba3b5151efeb5` | 289.6 | BENIGN, PORT_SCAN, HTTP_FLOOD, SSH_BRUTEFORCE | 0.9933 |
| XGBoost | `xgb.pkl` in `models-r/` | 1,199,387 | `f8bb25c1d75b236a128344a167259f577c18dc906fc3ec7394f1db7920539b0b` | 151.9 | BENIGN, PORT_SCAN, HTTP_FLOOD, SSH_BRUTEFORCE | 0.9933 |

Errors on the calibration part (true label as labelled -> predicted, windows). Not a result: it shows where the classes overlap in the features.

- Random Forest, on the training windows: BENIGN -> PORT_SCAN: 6,339
- XGBoost, on the training windows: BENIGN -> PORT_SCAN: 6,340
- Random Forest, on the left-out C6-empty attack windows: PORT_SCAN -> BENIGN: 92; SSH_BRUTEFORCE -> BENIGN: 10; HTTP_FLOOD -> BENIGN: 2
- XGBoost, on the left-out C6-empty attack windows: PORT_SCAN -> BENIGN: 90; HTTP_FLOOD -> BENIGN: 2

Before amendment (b), the full-set training (C6-empty attack windows included; RF `e1056da7`, XGBoost `dc3d13c6`, now in `models-r-superseded-2026-11-22/`) had on its training windows: Random Forest BENIGN -> PORT_SCAN: 7,713, PORT_SCAN -> BENIGN: 1; XGBoost BENIGN -> PORT_SCAN: 8,848.

## Open before the tag

- Nothing from A3. Every rule threshold, the zones, `local.rules` and the models are set (amendment (b)); the tag `prereg-cicids2017` waits for the user.

