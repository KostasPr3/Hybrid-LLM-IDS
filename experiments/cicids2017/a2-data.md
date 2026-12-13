# Phase 5C A2: CIC-IDS2017 data, ground truth and label check

Generated 2026-11-22T04:41:27Z by `python -m ptyxiaki.eval cicids-a2 report`. Spec: `docs/specs/phase-5c-cicids2017.md`.

## PCAPs

| day | file | bytes | packets | IPv4 | out of order (max s back) | first (UTC) | last (UTC) |
|---|---|---|---|---|---|---|---|
| monday | Monday-WorkingHours.pcap | 10,822,507,416 | 11,709,971 | 11,626,492 | 3,284 (1.4e-05) | 2017-07-03T11:55:58.598Z | 2017-07-03T20:01:34.472Z |
| tuesday | Tuesday-WorkingHours.pcap | 11,048,283,608 | 11,551,954 | 11,469,736 | 3,753 (1.7e-05) | 2017-07-04T11:53:32.364Z | 2017-07-04T20:00:31.076Z |
| wednesday | Wednesday-workingHours.pcap | 13,420,789,612 | 13,788,878 | 13,705,555 | 14,608 (1.8e-05) | 2017-07-05T11:42:42.084Z | 2017-07-05T20:10:19.780Z |
| friday | Friday-WorkingHours.pcap | 8,839,309,056 | 9,997,874 | 9,915,680 | 8,374 (1.4e-05) | 2017-07-07T11:59:39.599Z | 2017-07-07T20:02:41.169Z |

SHA-256 (also in `experiments/cicids2017/README.md`):

```
f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972  Monday-WorkingHours.pcap
080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57  Tuesday-WorkingHours.pcap
cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186  Wednesday-workingHours.pcap
beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0  Friday-WorkingHours.pcap
```

## Time-zone offset (C5)

Measured: local = UTC -3 h. For each whole-hour offset, the attack packets (source on the attack side, to the documented victim and port) that fall inside the documented intervals:

| offset (h) | attacks with packets | packets inside | FTP-Patator | SSH-Patator | DoS slowloris | DoS Slowhttptest | DoS Hulk | DoS GoldenEye | Heartbleed | PortScan | DDoS LOIT |
|---|---|---|---|---|---|---|---|---|---|---|---|
| -3 | 9 | 2,436,965 | 43,507 | 55,700 | 37,236 | 32,507 | 1,245,906 | 66,795 | 28,412 | 163,064 | 763,838 |
| -2 | 6 | 40,707 | 1,121 | 0 | 4 | 0 | 21,388 | 17,009 | 0 | 925 | 260 |
| -4 | 5 | 1,864,575 | 184 | 11,017 | 992,132 | 29,635 | 0 | 0 | 0 | 831,607 | 0 |
| -5 | 2 | 763,844 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 763,838 | 0 |
| -1 | 2 | 383 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 32 | 351 |

## Ground truth per attack (C5)

Source as seen in the capture, first and last packet to the victim on the attack's port inside the documented interval (the manifest times), and the same traffic in the 30 min before and after the interval, cut where a neighbouring attack of the day begins or ends (the margin in minutes is in brackets). `extent` grows the episode past the interval while the gap stays <= 60 s (reported only; the manifest follows C5).

| day | attack | class | victim:port | page (local) | source seen | measured (local) | packets inside | before (min) | after (min) | extent (local) |
|---|---|---|---|---|---|---|---|---|---|---|
| tuesday | FTP-Patator | OUT_OF_SCOPE | 192.168.10.50:21 | 09:20-10:20 | 172.16.0.1 | 09:20:00-10:20:17 | 43,507 | 365 (30) | 0 (30) | 09:19:20-10:20:17 |
| tuesday | SSH-Patator | SSH_BRUTEFORCE | 192.168.10.50:22 | 14:00-15:00 | 172.16.0.1 | 14:09:01-15:00:59 | 55,700 | 0 (30) | 9,995 (30) | 14:09:01-15:11:26 |
| wednesday | DoS slowloris | OUT_OF_SCOPE | 192.168.10.50:80 | 09:47-10:10 | 172.16.0.1 | 09:48:46-10:10:39 | 37,236 | 0 (30) | 2 (3) | 09:48:46-10:11:02 |
| wednesday | DoS Slowhttptest | OUT_OF_SCOPE | 192.168.10.50:80 | 10:14-10:35 | 172.16.0.1 | 10:15:37-10:35:52 | 32,507 | 2 (3) | 128 (7) | 10:15:37-10:36:04 |
| wednesday | DoS Hulk | HTTP_FLOOD | 192.168.10.50:80 | 10:43-11:00 | 172.16.0.1 | 10:43:23-11:00:57 | 1,245,906 | 128 (7) | 1,046 (9) | 10:43:23-11:02:17 |
| wednesday | DoS GoldenEye | HTTP_FLOOD | 192.168.10.50:80 | 11:10-11:23 | 172.16.0.1 | 11:10:03-11:20:08 | 66,795 | 1,046 (9) | 0 (30) | 11:10:03-11:20:08 |
| wednesday | Heartbleed | OUT_OF_SCOPE | 192.168.10.51:444 | 15:12-15:32 | 172.16.0.1 | 15:12:15-15:32:43 | 28,412 | 35 (30) | 0 (30) | 15:12:15-15:32:43 |
| friday | PortScan | PORT_SCAN | 192.168.10.50:any | 13:55-15:29 | 172.16.0.1 | 13:55:32-15:24:01 | 163,059 | 4 (30) | 0 (26) | 13:55:32-15:24:01 |
| friday | DDoS LOIT | HTTP_FLOOD | 192.168.10.50:80 | 15:56-16:16 | 172.16.0.1 | 15:56:31-16:16:12 | 763,838 | 0 (26) | 0 (30) | 15:56:31-16:16:12 |

Other sources seen in the intervals (packets):

- PortScan: {'172.16.0.2': 5}

## Port-scan runs (gap > 60 s splits a run)

| run | start (local) | end (local) | seconds | packets | ports | SYN only | protocols |
|---|---|---|---|---|---|---|---|
| 1 | 13:55:32 | 13:57:34 | 122.1 | 161 | 5 | 104 | {'tcp': 161} |
| 2 | 13:58:52 | 14:00:36 | 104.3 | 262 | 5 | 122 | {'tcp': 262} |
| 3 | 14:14:00 | 14:16:04 | 123.1 | 434 | 5 | 118 | {'tcp': 434} |
| 4 | 14:17:09 | 14:19:08 | 119.0 | 39 | 2 | 0 | {'udp': 39} |
| 5 | 14:51:02 | 14:53:05 | 123.1 | 59,148 | 997 | 58,827 | {'icmp': 4, 'tcp': 59144} |
| 6 | 14:54:15 | 14:56:00 | 105.2 | 81,568 | 998 | 80,758 | {'tcp': 81568} |
| 7 | 15:03:13 | 15:03:18 | 5.0 | 8 | 1 | 2 | {'tcp': 8} |
| 8 | 15:08:01 | 15:15:01 | 419.5 | 11,958 | 1,082 | 11,094 | {'tcp': 11579, 'udp': 228, 'icmp': 31, '2': 60, '132': 60} |
| 9 | 15:21:25 | 15:24:01 | 155.9 | 9,481 | 1,000 | 9,076 | {'icmp': 2, '2': 2, 'udp': 1, '132': 2, 'tcp': 9474} |

## DDoS LOIT check (C1)

Criterion: TCP/80 share >= 0.9 and request lines per TCP/80 payload segment >= 0.5. Result: **HTTP request flood -> HTTP_FLOOD**.

| packets to victim | by protocol | TCP/80 | TCP/80 SYN only | TCP/80 with payload | HTTP request lines | active s | duration s | requests/active s (median, max) |
|---|---|---|---|---|---|---|---|---|
| 763,838 | {'tcp/80': 763838} | 763,838 | 95,683 | 95,685 | 95,685 | 1095 | 1180.4 | 86, 270 |

Monday (benign only): no attack-side traffic to the victim servers.

## Manifests

- `experiments/cicids2017/manifests/monday.manifest.jsonl`: 0 lines
- `experiments/cicids2017/manifests/tuesday.manifest.jsonl`: 2 lines
- `experiments/cicids2017/manifests/wednesday.manifest.jsonl`: 5 lines
- `experiments/cicids2017/manifests/friday.manifest.jsonl`: 10 lines

## Label histograms

### monday (438,790 records, 2017-07-03T11:55:58Z - 2017-07-03T20:01:36Z)

| label | victim servers | other internal | NAT address | other external | total |
|---|---|---|---|---|---|
| BENIGN | 20,233 | 70,792 | 2 | 347,763 | 438,790 |

Features SHA-256 `595e4a13caf4144673bdbd27a227d53c292bd12933d5f43c98243edf60ed7920`, labelled SHA-256 `fc65ab86bf440785606076045734e7227625339db53731fd1e9f5fc159bffd08`, manifest SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

### tuesday (398,298 records, 2017-07-04T11:53:44Z - 2017-07-04T20:00:32Z)

| label | victim servers | other internal | NAT address | other external | total |
|---|---|---|---|---|---|
| BENIGN | 22,381 | 67,275 | 563 | 304,825 | 395,044 |
| OUT_OF_SCOPE | 0 | 0 | 1,701 | 0 | 1,701 |
| SSH_BRUTEFORCE | 0 | 0 | 1,553 | 0 | 1,553 |

Features SHA-256 `c32d6634520d065ae19b6febb06e5c8e7b0e630a78ce3ee339b4013052a77ed3`, labelled SHA-256 `edf8830c0113ffdd625eae62a6de9765bf3a3ce011d64abba329b014f444f56f`, manifest SHA-256 `1d8ac2e3f2df1bb250de0a4539a122790e350ecf6a3465fb0e123c483345e7b7`.

### wednesday (408,542 records, 2017-07-05T11:42:42Z - 2017-07-05T20:10:16Z)

| label | victim servers | other internal | NAT address | other external | total |
|---|---|---|---|---|---|
| BENIGN | 22,209 | 65,771 | 2,317 | 315,761 | 406,058 |
| HTTP_FLOOD | 0 | 0 | 652 | 0 | 652 |
| OUT_OF_SCOPE | 0 | 0 | 1,832 | 0 | 1,832 |

Features SHA-256 `a1247687cc6d39f80ee451617538033f45e64320525d56da14db0cb219b374dd`, labelled SHA-256 `aaecc37c1290fd84bd25db64e33536199d1ab8191fdd6b4b644f83083da7e317`, manifest SHA-256 `12b7a6b674746a612ed8813beab0e4dabb00ba2eb80c40df53e3e78da57f664c`.

### friday (359,556 records, 2017-07-07T11:59:50Z - 2017-07-07T20:02:42Z)

| label | victim servers | other internal | NAT address | other external | total |
|---|---|---|---|---|---|
| BENIGN | 15,354 | 64,039 | 244 | 278,920 | 358,557 |
| HTTP_FLOOD | 0 | 0 | 590 | 0 | 590 |
| PORT_SCAN | 0 | 0 | 409 | 0 | 409 |

Features SHA-256 `dc2b663fd2871c1283a880d1527ef1a4af7547957083ad8a30ebff8ff4cfa615`, labelled SHA-256 `306ab8980d234b36d93caa95c5371048110b85eaebf184368883f79f67080787`, manifest SHA-256 `15c22626b676ab15c0ebc9c1b7d3f36c5bed6354809974bc0c0577d3dd56cf94`.

## Label check (C6)

Labelled attack windows with no attack traffic. By features: SSH_BRUTEFORCE with no completed connection to port 22 in the window, HTTP_FLOOD with no HTTP request line, PORT_SCAN with fewer than two destination ports. By packets: no packet from the source to the victim on the attack's port (any port for the scan) inside the window. They stay labelled (C6).

| class | attack | windows | empty by features | no packets to victim:port |
|---|---|---|---|---|
| HTTP_FLOOD | DDoS LOIT | 590 | 0 (0.0%) | 0 (0.0%) |
| HTTP_FLOOD | DoS GoldenEye | 288 | 88 (30.6%) | 71 (24.7%) |
| HTTP_FLOOD | DoS Hulk | 364 | 126 (34.6%) | 55 (15.1%) |
| PORT_SCAN | PortScan | 409 | 131 (32.0%) | 1 (0.2%) |
| SSH_BRUTEFORCE | SSH-Patator | 1553 | 411 (26.5%) | 0 (0.0%) |

## Existing detectors on FTP-Patator windows (C1, unscored)

1701 windows labelled OUT_OF_SCOPE (FTP-Patator, source 172.16.0.1). Condition T: lab thresholds, the frozen Phase 5A models, the CIC-IDS2017 site filter. Predicted class per window:

| detector | predictions |
|---|---|
| rules | {'BENIGN': 1701} |
| Random Forest | {'BENIGN': 1656, 'SSH_BRUTEFORCE': 45} |
| XGBoost | {'PORT_SCAN': 1397, 'BENIGN': 259, 'SSH_BRUTEFORCE': 45} |

