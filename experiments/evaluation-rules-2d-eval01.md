# Rule-baseline evaluation (Phase 2D, R7)

Records: 1021 | alerts raised: 61 | windows with >1 alert: 0 | accuracy: 0.987

## Per-class precision / recall / F1

| class | support | precision | recall | F1 |
|---|---|---|---|---|
| BENIGN | 951 | 0.989 | 0.998 | 0.993 |
| PORT_SCAN | 3 | 1.000 | 0.667 | 0.800 |
| SYN_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| UDP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| ICMP_FLOOD | 11 | 1.000 | 1.000 | 1.000 |
| HTTP_FLOOD | 16 | 1.000 | 0.938 | 0.968 |
| SSH_BRUTEFORCE | 18 | 0.818 | 0.500 | 0.621 |

## Confusion matrix (rows = true, cols = predicted)

| true \ pred | BENIGN | PORT_SCAN | SYN_FLOOD | UDP_FLOOD | ICMP_FLOOD | HTTP_FLOOD | SSH_BRUTEFORCE |
|---|---|---|---|---|---|---|---|
| BENIGN | 949 | 0 | 0 | 0 | 0 | 0 | 2 |
| PORT_SCAN | 1 | 2 | 0 | 0 | 0 | 0 | 0 |
| SYN_FLOOD | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| UDP_FLOOD | 0 | 0 | 0 | 11 | 0 | 0 | 0 |
| ICMP_FLOOD | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| HTTP_FLOOD | 1 | 0 | 0 | 0 | 0 | 15 | 0 |
| SSH_BRUTEFORCE | 9 | 0 | 0 | 0 | 0 | 0 | 9 |

## False-positive rate

Overall FPR (benign windows that fired / all benign windows): 0.002 (2/951).

By source:

| source | benign windows | fired | FPR |
|---|---|---|---|
| client 192.168.56.40 | 453 | 0 | 0.000 |
| other (192.168.56.10) | 2 | 2 | 1.000 |
| other (192.168.56.30) | 45 | 0 | 0.000 |
| victim 192.168.56.20 (replies) | 451 | 0 | 0.000 |

## Benign windows that fired (threshold evidence, D7)

| ts | src_ip | rule | attack_type | confidence |
|---|---|---|---|---|
| 2026-10-17T11:50:32Z | 192.168.56.10 | ssh_bruteforce | SSH_BRUTEFORCE | 0.722 |
| 2026-10-17T11:50:34Z | 192.168.56.10 | ssh_bruteforce | SSH_BRUTEFORCE | 0.722 |

