# Phase 5C A2: the open decisions (a), (b), (c) and the proposed split (C8)

Generated 2026-11-22T04:17:31Z by `python -m ptyxiaki.eval.cicids2017_a2_options`. Read-only: the committed manifests and labelled files are not changed; the alternative versions are relabelled in memory with the unchanged `label.label_for_record`, and the parts are assigned with `label.part_for_record` (middle of the window). Local = UTC -3 h. Nothing here is a decision; the choice goes into the spec's amendment.

## (a) SSH-Patator: documented 14:00-15:00 or measured 14:09-15:11

Source 172.16.0.1 to 192.168.10.50:22. a0 = the manifest as committed (C5: last packet inside the documented hour, 15:00:59); a1 = the measured activity (`extent`, gap <= 60 s), last packet 15:11:26. Packets inside the hour 55,700, in the 30 min after it 9,995.

| version | t_end (local) | SSH_BRUTEFORCE windows | C6: no completed conn. to 22 | C6: no packet to :22 | BENIGN windows of the source with packets to :22 | SSH windows calibration / test (C8 cut) |
|---|---|---|---|---|---|---|
| a0 | 15:00:59 | 1,553 | 411 | 0 | 284 (10,066 packets) | 775 / 778 |
| a1 | 15:11:26 | 1,847 | 596 | 14 | 4 (93 packets) | 932 / 915 |

Tuesday, a0: labels by part (cut at the SSH-Patator midpoint):

- calibration: 2017-07-04T11:53:31.364Z - 2017-07-04T17:35:00.425Z (local 08:53:31 - 14:35:00)
- test: 2017-07-04T17:35:00.425Z - 2017-07-04T20:00:41.076Z (local 14:35:00 - 17:00:41)

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 273,954 | 121,090 | 0 |
| SSH_BRUTEFORCE | 775 | 778 | 0 |
| OUT_OF_SCOPE | 1,701 | 0 | 0 |

Tuesday, a1: labels by part (cut at the SSH-Patator midpoint):

- calibration: 2017-07-04T11:53:31.364Z - 2017-07-04T17:40:13.576Z (local 08:53:31 - 14:40:13)
- test: 2017-07-04T17:40:13.576Z - 2017-07-04T20:00:41.076Z (local 14:40:13 - 17:00:41)

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 279,062 | 115,688 | 0 |
| SSH_BRUTEFORCE | 932 | 915 | 0 |
| OUT_OF_SCOPE | 1,701 | 0 | 0 |

## (b) Botnet ARES C&C on Friday: BENIGN or OUT_OF_SCOPE

Hosts that exchange packets with the C&C server 205.174.165.73 (from the Friday scan), and the server. The C&C traffic is a periodic beacon that runs all day, not only in the documented morning hour, so it reaches into the afternoon that is scored. b0 = as committed (no manifest line, BENIGN); b1 = one OUT_OF_SCOPE line per host from its first to its last C&C packet (every window of that host in the span, also those without C&C packets, since the labeller works by source and time).

| host | first-last C&C packet (local) | C&C packets | seconds with C&C packets |
|---|---|---|---|
| 192.168.10.14 | 10:24:28-17:00:52 | 3,095 | 583 |
| 192.168.10.15 | 10:06:54-17:01:21 | 5,095 | 1,113 |
| 192.168.10.5 | 10:29:00-17:00:52 | 2,797 | 553 |
| 192.168.10.8 | 10:36:10-17:01:21 | 3,729 | 1,003 |
| 192.168.10.9 | 10:04:13-17:01:06 | 3,452 | 598 |
| 205.174.165.73 | 10:04:13-17:01:21 | 18,168 | 2,720 |

| Friday | windows of these hosts | with C&C packets | b0 BENIGN (with C&C) | b1 BENIGN (with C&C) | b1 OUT_OF_SCOPE (with C&C) |
|---|---|---|---|---|---|
| morning | 14,742 | 1,821 | 14,742 (1,821) | 6,810 (2) | 7,932 (1,819) |
| afternoon | 19,485 | 3,046 | 19,485 (3,046) | 84 (3) | 19,401 (3,043) |

Afternoon = from 12:00 local (C1 leaves Friday morning out). A window 'with C&C packets' has at least one packet between the host and the C&C server in its seconds.

## (c) Port-scan runs: first half or pairs

Runs as in the ground truth (gap > 60 s splits a run). Windows = PORT_SCAN windows overlapping the run most; C6 = fewer than two destination ports in the window.

| run | local | s | packets | ports | protocols | windows | C6 empty | c0 | c0' | c1 |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 13:55:32-13:57:34 | 122 | 161 | 5 | tcp 161 | 45 | 17 | calibration | calibration | calibration |
| 2 | 13:58:52-14:00:36 | 104 | 262 | 5 | tcp 262 | 44 | 13 | calibration | calibration | test |
| 3 | 14:14:00-14:16:04 | 123 | 434 | 5 | tcp 434 | 40 | 13 | calibration | calibration | calibration |
| 4 | 14:17:09-14:19:08 | 119 | 39 | 2 | udp 39 | 29 | 22 | calibration | calibration | test |
| 5 | 14:51:02-14:53:05 | 123 | 59,148 | 997 | icmp 4, tcp 59144 | 49 | 8 | test | calibration | calibration |
| 6 | 14:54:15-14:56:00 | 105 | 81,568 | 998 | tcp 81568 | 52 | 0 | test | test | test |
| 7 | 15:03:13-15:03:18 | 5 | 8 | 1 | tcp 8 | 0 | 0 | test | test | test |
| 8 | 15:08:01-15:15:01 | 420 | 11,958 | 1082 | tcp 11579, udp 228, icmp 31, 2 60, 132 60 | 119 | 54 | test | test | calibration |
| 9 | 15:21:25-15:24:01 | 156 | 9,481 | 1000 | icmp 2, 2 2, udp 1, 132 2, tcp 9474 | 31 | 4 | test | test | test |

| version | part | runs | small / large (< 100 ports) | packets | PORT_SCAN windows | C6 empty |
|---|---|---|---|---|---|---|
| c0 | calibration | 1, 2, 3, 4 | 4 / 0 | 896 | 158 | 65 |
| c0 | test | 5, 6, 7, 8, 9 | 1 / 4 | 162,163 | 251 | 66 |
| c0' | calibration | 1, 2, 3, 4, 5 | 4 / 1 | 60,044 | 207 | 73 |
| c0' | test | 6, 7, 8, 9 | 1 / 3 | 103,015 | 202 | 58 |
| c1 | calibration | 1, 3, 5, 8 | 2 / 2 | 71,701 | 253 | 92 |
| c1 | test | 2, 4, 6, 7, 9 | 3 / 2 | 91,358 | 156 | 39 |

c0 = C8 as written (first half = runs 1-4 of 9); c0' = runs 1-5; c1 = the first run of each pair ((1, 2), (3, 4), (5, 6), (8, 9)) calibrates, run 7 tests. A run with 0 windows is too short for the labeller's majority rule (no 2 s window lies at least half inside it); it is counted in the run column only.

- DDoS LOIT first half: 295 HTTP_FLOOD windows, 0 with no HTTP request line (C6).
- DDoS LOIT second half: 295 HTTP_FLOOD windows, 0 with no HTTP request line (C6).

## Proposed split (C8)

A record belongs to the part that holds the middle of its window (`part_for_record`). Within a day, each boundary sits halfway between the two neighbouring attack instances, so no attack is cut except the single-instance ones (SSH-Patator, DDoS LOIT), which are cut at their midpoint as C8 says.

### Monday: all calibration

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 438,790 | 0 | 0 |

### Tuesday: cut at the SSH-Patator midpoint (a0 / a1 above)

- a0: 2017-07-04T17:35:00.425Z (local 14:35:00)
- a1: 2017-07-04T17:40:13.576Z (local 14:40:13)

### Wednesday: Hulk calibrates, GoldenEye tests

- calibration: 2017-07-05T11:42:41.084Z - 2017-07-05T14:06:10.211Z (local 08:42:41 - 11:06:10)
- test: 2017-07-05T14:06:10.211Z - 2017-07-05T20:10:29.780Z (local 11:06:10 - 17:10:29)

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 131,786 | 274,272 | 0 |
| HTTP_FLOOD | 364 | 288 | 0 |
| OUT_OF_SCOPE | 1,220 | 612 | 0 |

### Friday: morning excluded; port-scan runs by (c); DDoS LOIT cut at its midpoint

Version c0:

- excluded: 2017-07-07T11:59:38.599Z - 2017-07-07T15:00:00.000Z (local 08:59:38 - 12:00:00)
- calibration: 2017-07-07T15:00:00.000Z - 2017-07-07T17:35:05.292Z (local 12:00:00 - 14:35:05)
- test: 2017-07-07T17:35:05.292Z - 2017-07-07T18:40:16.748Z (local 14:35:05 - 15:40:16)
- calibration: 2017-07-07T18:40:16.748Z - 2017-07-07T19:06:22.007Z (local 15:40:16 - 16:06:22)
- test: 2017-07-07T19:06:22.007Z - 2017-07-07T20:02:51.169Z (local 16:06:22 - 17:02:51)

Labels by part, c0 with b0:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 99,716 | 93,485 | 165,356 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 158 | 251 | 0 |

Labels by part, c0 with b1:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 89,170 | 84,630 | 157,424 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 158 | 251 | 0 |
| OUT_OF_SCOPE | 10,546 | 8,855 | 7,932 |

Version c0':

- excluded: 2017-07-07T11:59:38.599Z - 2017-07-07T15:00:00.000Z (local 08:59:38 - 12:00:00)
- calibration: 2017-07-07T15:00:00.000Z - 2017-07-07T17:53:40.142Z (local 12:00:00 - 14:53:40)
- test: 2017-07-07T17:53:40.142Z - 2017-07-07T18:40:16.748Z (local 14:53:40 - 15:40:16)
- calibration: 2017-07-07T18:40:16.748Z - 2017-07-07T19:06:22.007Z (local 15:40:16 - 16:06:22)
- test: 2017-07-07T19:06:22.007Z - 2017-07-07T20:02:51.169Z (local 16:06:22 - 17:02:51)

Labels by part, c0' with b0:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 114,265 | 78,936 | 165,356 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 207 | 202 | 0 |

Labels by part, c0' with b1:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 102,411 | 71,389 | 157,424 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 207 | 202 | 0 |
| OUT_OF_SCOPE | 11,854 | 7,547 | 7,932 |

Version c1:

- excluded: 2017-07-07T11:59:38.599Z - 2017-07-07T15:00:00.000Z (local 08:59:38 - 12:00:00)
- calibration: 2017-07-07T15:00:00.000Z - 2017-07-07T16:58:13.200Z (local 12:00:00 - 13:58:13)
- test: 2017-07-07T16:58:13.200Z - 2017-07-07T17:07:18.690Z (local 13:58:13 - 14:07:18)
- calibration: 2017-07-07T17:07:18.690Z - 2017-07-07T17:16:36.824Z (local 14:07:18 - 14:16:36)
- test: 2017-07-07T17:16:36.824Z - 2017-07-07T17:35:05.292Z (local 14:16:36 - 14:35:05)
- calibration: 2017-07-07T17:35:05.292Z - 2017-07-07T17:53:40.142Z (local 14:35:05 - 14:53:40)
- test: 2017-07-07T17:53:40.142Z - 2017-07-07T18:05:40.260Z (local 14:53:40 - 15:05:40)
- calibration: 2017-07-07T18:05:40.260Z - 2017-07-07T18:18:13.531Z (local 15:05:40 - 15:18:13)
- test: 2017-07-07T18:18:13.531Z - 2017-07-07T18:40:16.748Z (local 15:18:13 - 15:40:16)
- calibration: 2017-07-07T18:40:16.748Z - 2017-07-07T19:06:22.007Z (local 15:40:16 - 16:06:22)
- test: 2017-07-07T19:06:22.007Z - 2017-07-07T20:02:51.169Z (local 16:06:22 - 17:02:51)

Labels by part, c1 with b0:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 106,157 | 87,044 | 165,356 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 253 | 156 | 0 |

Labels by part, c1 with b1:

| label | calibration | test | excluded |
|---|---|---|---|
| BENIGN | 95,072 | 78,728 | 157,424 |
| HTTP_FLOOD | 295 | 295 | 0 |
| PORT_SCAN | 253 | 156 | 0 |
| OUT_OF_SCOPE | 11,085 | 8,316 | 7,932 |

### Source groups (whole day, per version)

monday -:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 20,233 | 70,792 | 2 | 347,763 |

tuesday a0:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 22,381 | 67,275 | 563 | 304,825 |
| SSH_BRUTEFORCE | 0 | 0 | 1,553 | 0 |
| OUT_OF_SCOPE | 0 | 0 | 1,701 | 0 |

tuesday a1:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 22,381 | 67,275 | 269 | 304,825 |
| SSH_BRUTEFORCE | 0 | 0 | 1,847 | 0 |
| OUT_OF_SCOPE | 0 | 0 | 1,701 | 0 |

wednesday -:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 22,209 | 65,771 | 2,317 | 315,761 |
| HTTP_FLOOD | 0 | 0 | 652 | 0 |
| OUT_OF_SCOPE | 0 | 0 | 1,832 | 0 |

friday b0:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 15,354 | 64,039 | 244 | 278,920 |
| HTTP_FLOOD | 0 | 0 | 590 | 0 |
| PORT_SCAN | 0 | 0 | 409 | 0 |

friday b1:

| label | victim servers | other internal | NAT address | other external |
|---|---|---|---|---|
| BENIGN | 15,354 | 38,422 | 244 | 277,204 |
| HTTP_FLOOD | 0 | 0 | 590 | 0 |
| PORT_SCAN | 0 | 0 | 409 | 0 |
| OUT_OF_SCOPE | 0 | 25,617 | 0 | 1,716 |

