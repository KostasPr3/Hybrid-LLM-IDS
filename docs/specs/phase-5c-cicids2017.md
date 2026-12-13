# Phase 5C: the pipeline on a public dataset (CIC-IDS2017)

Status: **approved 2026-11-20** (Cowork draft of 2026-11-20). Done: A1-A5 on branch `phase-5c-cicids2017`,
merged to `main` on 2026-11-24. Implementation notes and the A2 findings are in the section "Implementation
(2026-11-20 to 2026-11-22)"; the A5 review is in "Branch review (2026-11-24, after A4)" at the end.

## Why

The supervisor's email (2026-11-19, point 1): run the pipeline on real captures from the University of New
Brunswick, recalibrate on part of the dataset and test on the rest. This answers the strongest criticism of
the thesis, "does it only work in his lab?". After Phase 5A it also asks whether the lab-trained ML models
carry over to another network.

**Additions only.** No existing code path, threshold, prompt, zone file, model, label or reported number
changes. Everything network-specific that this phase needs is added next to the lab defaults, which stay
as they are.

## Source (from the dataset page, https://www.unb.ca/cic/datasets/ids-2017.html, read 2026-11-20)

- Capture from 09:00 Monday 3 July to 17:00 Friday 7 July 2017, full-packet PCAPs per day (page sizes:
  Monday 11.0G, Tuesday 11G, Wednesday 13G, Thursday 7.8G, Friday 8.3G) and labelled flows
  (`GeneratedLabelledFlows.zip`, `MachineLearningCSV.zip`). Download link on the page.
- Victim network 192.168.10.0/24: web server 192.168.10.50, Ubuntu server 192.168.10.51, DNS + DC
  192.168.10.3, plus Windows, Ubuntu and Mac workstations. Firewall 205.174.165.80 / 172.16.0.1.
  Attackers outside (Kali 205.174.165.73, Windows 205.174.165.69-71). Attacks on the web server pass the
  NAT: 205.174.165.73 → 205.174.165.80 → 172.16.0.1 → 192.168.10.50.
- Schedule (local time as on the page; the page gives no time zone):
  Tuesday FTP-Patator 09:20-10:20, SSH-Patator 14:00-15:00 · Wednesday DoS slowloris 09:47-10:10,
  Slowhttptest 10:14-10:35, Hulk 10:43-11:00, GoldenEye 11:10-11:23, Heartbleed 15:12-15:32 ·
  Friday port scans about 13:55-15:29, DDoS LOIT 15:56-16:16 (Thursday: web attacks and infiltration,
  Friday morning: botnet).

## Decisions

| ID | Decision |
|----|----------|
| C1 | **Days and classes.** Monday (benign only), Tuesday, Wednesday and Friday afternoon. In scope: SSH-Patator → `SSH_BRUTEFORCE`; DoS Hulk and GoldenEye → `HTTP_FLOOD`; port scans → `PORT_SCAN`; DDoS LOIT → `HTTP_FLOOD` only if A2 shows it is an HTTP request flood, otherwise out of scope. Out of scope (no class in the thesis): FTP-Patator, slowloris, Slowhttptest, Heartbleed, and Thursday and Friday morning entirely. FTP brute force would need a new class in `CLASSES` and the metrics, which changes existing code, so it stays out; A2 still reports how the existing detectors react to its windows (as `OUT_OF_SCOPE`, unscored), since the supervisor names it. |
| C2 | **Data outside the repo.** The PCAPs and every derived file stay on the user's E: drive (e.g. `E:\ptyxiaki-data\cicids2017\`), never in the repo. The SHA-256 of each PCAP and of each derived file used for a number is recorded in a committed README, as for eval-01/02/03. |
| C3 | **Network profile, added next to the lab.** A committed profile file (e.g. `config/sites/cicids2017.json`) holds what is network-specific: protected hosts (192.168.10.3, .50, .51), whitelist (none), home net, attacker address as seen in the capture. Every evaluation command gains an optional `--site` option; without it everything runs exactly as today with the lab values. A test proves the lab default is unchanged. |
| C4 | **Feature extraction unchanged.** The existing extractor (`--pcap`, 2 s windows) runs on each day as it is. Expect hours per day with Scapy; it runs unattended. |
| C5 | **Ground truth from the schedule, measured in the data, labelled with the existing labeller.** For each in-scope attack, a manifest line with the source as seen in the capture (expected 172.16.0.1 because of the NAT), and `t_start` / `t_end` = first and last packet from that source to the victim on the attack's port inside the documented interval. The time-zone offset between the page and the PCAP timestamps is found from the data and recorded. Out-of-scope attacks get their own manifest lines with `attack_type: OUT_OF_SCOPE`; those windows are left out of all scoring and reported as a count. The existing `label.py` labels the records unchanged. |
| C6 | **Label check (the known CIC-IDS2017 problem, Engelen et al. [9]).** Labelling by source and time can mark failed or empty attempts as attacks. A2 reports, per in-scope class, how many labelled attack windows carry no attack traffic to the victim (e.g. SSH windows with zero completed connections to port 22, HTTP windows with zero requests). They stay labelled; the share is reported as a limitation. |
| C7 | **Two conditions, side by side.** **T (transfer):** everything exactly as frozen in the lab: rule thresholds, hybrid zones, prompt v2, the Phase 5A models, Suricata `local.rules` with the lab thresholds. **R (recalibrated):** on the calibration part only (C8): rule thresholds re-derived with the method of 2A.2/2C.1 (benign maximum against attack minimum, threshold in the gap, table of both), Random Forest and XGBoost retrained with the 5A hyperparameters, hybrid zones recomputed with the 4A zone method, Suricata `local.rules` with the new thresholds. The prompt stays v2 in both (frozen; the LLM gets no CIC-specific knowledge, which the text states). |
| C8 | **Split: calibration part and test part.** Monday is calibration only. Where an in-scope attack has several instances, the first ones calibrate and the later ones test (Wednesday: Hulk calibrates, GoldenEye tests; Friday: the first half of the port-scan runs calibrates, the rest tests). Where there is one instance, the split is by time at its midpoint (SSH-Patator, DDoS LOIT). Each test window's benign traffic is that of the test period. The cut-off times are fixed in this spec's amendment after A2, before any scoring. |
| C9 | **Freeze before the test part.** The R thresholds, zones and models, the split cut-offs and the manifest are committed and tagged `prereg-cicids2017` before any test-part prediction, with the same guards as 5A (hash check, one run, `--rescore` for repeats). |
| C10 | **Detectors, no paid service.** Rules, Random Forest, XGBoost, Suricata (ET Open default and `local.rules`) on every test window, in both conditions. The LLM runs only locally, at no cost: the hybrid with `gemma3:4b` (prompt v2) on its CONFIRM/ESCALATE windows of the test part, capped at 3,000 calls per condition (about 4 h at 4.4 s per call, run unattended); if the cap is reached, the run stops cleanly, the uncovered windows are reported, and the cap is not raised after seeing results. No Gemini and no LLM-only run on CIC-IDS2017 (cost; stated in the text as a limitation). |
| C11 | **Tables.** As in 4A/5A, with `compute_metrics` and Wilson intervals: T1 binary, T2 per class, T3 FPR per source group (victim servers, other internal hosts, the NAT address, other external), T4 episodes with time to first detection, and the cost per window. Condition T and condition R next to each other. New files only: `experiments/evaluation-5c-cicids2017-summary.md` and `experiments/cicids2017/calibration.md`. |

## Expected caveats (to be written in the summary, not fixed)

- The NAT puts every external attacker, including the three DDoS machines, behind 172.16.0.1, so per-IP
  detection sees one source; the DDoS is therefore not a test of distributed detection.
- The labels come from the published schedule and the source address, the weakness documented for this
  dataset [9]; C6 measures how much it matters here.
- The benign side is much larger and more varied than in the lab (many hosts, Windows, a domain
  controller), so false-positive rates are expected to rise in condition T.
- Out-of-scope attacks are left out, so the result says nothing about them.
- (Added 2026-11-22, from A2.) On Friday the extractor's half-open connection memory filled at the SYNs from
  172.16.0.1 (`pending_syn_dropped=90188`, `experiments/cicids2017/README.md`). SYNs over the cap are not
  tracked and cannot count as completed, so the completed-connection features of the 172.16.0.1 windows in
  the port scan and in the DDoS LOIT are lower bounds, in both conditions (T and R). The extractor stays
  unchanged (C4).

## Acceptance

- A1 tests pass on Windows; no change to any existing test, default or summary (C3 test included).
- A2 extraction of the four days, manifest, label histograms, the C6 label check, the measured time-zone
  offset, the DDoS LOIT check (C1). Reviewed with the user; the split cut-offs (C8) are fixed in a dated
  amendment.
- A3 calibration of condition R on the calibration part (`experiments/cicids2017/calibration.md`),
  reviewed with the user; tag `prereg-cicids2017` (C9).
- A4 the runs of C10 on the test part (the gemma3:4b hybrid run unattended, Ollama on the Windows host, VMs closed); `experiments/evaluation-5c-cicids2017-summary.md` committed.
- A5 `/code-review`; findings in the new code fixed or listed as known issues; merge to `main`.

## Implementation (2026-11-20 to 2026-11-22)

A1 and the A2 tooling: commit `8ab5e16`. Ground truth and manifests: `c3fdd25`, `6cc3cba`. A2 data: the four
extractions ran on 2026-11-21 (`experiments/cicids2017/README.md`, "Extraction runs"), labelled with the
unchanged `label.py` (`cicids-a2 label`). The A2 note is `experiments/cicids2017/a2-data.md`. The numbers of both
versions of the three open decisions, and the proposed C8 cut-offs, are in `experiments/cicids2017/a2-options.md`
(new module `eval/cicids2017_a2_options.py`, read-only). Findings, as measured:

- Offset (C5): local = UTC -3 h. All 9 scheduled attacks have packets inside their interval only at -3 h.
- DDoS LOIT (C1): an HTTP request flood (all 763,838 packets to the victim are TCP/80, 95,685 request lines,
  one per payload segment), so it is `HTTP_FLOOD`.
- Labels (committed manifests): SSH_BRUTEFORCE 1,553 windows; HTTP_FLOOD 652 (Wednesday) + 590 (Friday);
  PORT_SCAN 409; OUT_OF_SCOPE 1,701 (Tuesday) + 1,832 (Wednesday). All attack windows have source 172.16.0.1.
- C6, empty by features: SSH 26.5%, Hulk 34.6%, GoldenEye 30.6%, port scan 32.0%, DDoS LOIT 0%.
- FTP-Patator (C1, unscored), condition T: rules BENIGN 1,701; Random Forest SSH_BRUTEFORCE 45; XGBoost
  PORT_SCAN 1,397 and SSH_BRUTEFORCE 45.
- Known issues, not fixed (additions only): the `a2-data.md` ground-truth paragraph prints
  `{truth['extent_gap_seconds']:.0f}` literally (a missing `f` prefix in `cicids2017_a2.render_note`); the Friday
  extractor hit its half-open connection cap (README).

Open for the amendment, not decided here: (a) SSH-Patator end, (b) Botnet C&C label, (c) port-scan split,
the Friday morning boundary, and the C8 cut-offs. No A3, training or test-part prediction before the amendment.

## Amendment 2026-11-22 (after A2, before any scoring)

Decided by the user on 2026-11-22, from `experiments/cicids2017/a2-data.md` and `a2-options.md`, before any
calibration, training or test-part prediction. The A2 manifests (`experiments/cicids2017/manifests/`) stay as the
A2 record. From here on, every step reads the **amended manifests** in `experiments/cicids2017/manifests-amended/`
(written by `python -m ptyxiaki.eval.cicids2017_amend manifests`) and the records labelled from them
(`cicids2017_amend label`: unchanged `label.label_for_record` and `label.part_for_record`, in
`labelled-amended/` on the data drive). Local time = UTC −3 h.

### Measured attack times, where they differ from the page

| Attack | Page (local) | Measured (local) | Source of the measurement |
|---|---|---|---|
| FTP-Patator | 09:20-10:20 | 09:17:52-10:20:17 | first and last packet 172.16.0.1 → .50:21, whole Tuesday |
| SSH-Patator | 14:00-15:00 | 14:09:01-15:11:26, stragglers to 16:04:19 | `extent` (gap ≤ 60 s); last packet → .50:22 of the day |
| DoS slowloris | 09:47-10:10 | 09:48:46-10:11:02 | `extent` |
| DoS Slowhttptest | 10:14-10:35 | 10:15:37-10:36:04 | `extent` |
| DoS Hulk | 10:43-11:00 | 10:43:23-11:02:17, a tail of `GET /?…` requests to 11:10 | `extent`; the NAT windows of 11:01-11:10 |
| DoS GoldenEye | 11:10-11:23 | 11:10:03-11:20:08, a keep-alive tail at 11:20-11:29 | `extent`; NAT windows |
| Heartbleed | 15:12-15:32 | **14:52:55**-15:32:43 (ping to .51 from 14:58:54) | first and last packet 172.16.0.1 → .51:444, whole Wednesday |
| PortScan | 13:55-15:29 | 13:55:32-15:24:01, 9 runs | the runs of the ground truth |
| DDoS LOIT | 15:56-16:16 | 15:56:31-16:16:12, RST tail to 17:01 | `extent`; NAT windows 16:16-17:01 |
| Botnet ARES | 10:02-11:02 | C&C beacon 10:04:13-17:01:21 | packets between the 5 bots and 205.174.165.73 |

The manifest follows C5 except where a decision below says otherwise. Where measured traffic runs outside its
manifest line, the NAT rule below makes those windows OUT_OF_SCOPE.

### Decisions

1. **(a) SSH-Patator** ends at its measured last packet, 15:11:26 local (`extent`), not at the last packet inside
   the documented hour (15:00:59). 1,847 SSH_BRUTEFORCE windows instead of 1,553.
2. **(b) Botnet ARES C&C** is OUT_OF_SCOPE: one manifest line per host (the bots 192.168.10.5, .8, .9, .14, .15
   and the server 205.174.165.73), from its first to its last C&C packet. The labeller works by source and
   time, so every window of these hosts in that span is unscored, also the ones without C&C packets.
3. **(c) Port-scan split by pairs:** runs 1, 3, 5, 8 calibrate; runs 2, 4, 6, 7, 9 test. Small and large runs
   are on both sides. Run 7 (5 s, 8 packets) has no window.
4. **NAT rule.** A window of 172.16.0.1 or 172.16.0.2 that the manifest leaves BENIGN stays BENIGN only if every
   packet of that address in the window is one of two kinds. The first kind is the firewall's own HTTPS
   reply: TCP to a client that opened a connection to 172.16.0.1:443. Those clients are .51, .3 and .25, and the
   server certificate is the FortiGate's (`FG100D3G168411411`, `support`). The second kind is ICMP
   time-exceeded (traceroute replies). Every other such window is OUT_OF_SCOPE, because it looks like an attack
   or is not explained (`cicids2017_amend.nat_window_is_explained`). Result: Monday 2 stay BENIGN. Tuesday 21
   become OUT_OF_SCOPE and 248 stay BENIGN. Wednesday 75 become OUT_OF_SCOPE and 2,242 stay BENIGN. Friday all
   246 become OUT_OF_SCOPE: the LOIT RST tail, ICMP unreachable to the bots, nmap probes, manual DVWA browsing,
   and 2 windows of 172.16.0.2.
5. **C8 cut-offs.** A record belongs to the part that holds the middle of its window (`part_for_record`). The
   part lines are in the amended manifests:
   - Monday: calibration, all day.
   - Tuesday: calibration until 14:40:13.576 local (17:40:13.576Z), the midpoint of SSH-Patator as in (a);
     test after.
   - Wednesday: calibration until 11:06:10.211 local (14:06:10.211Z), halfway between Hulk's last packet
     (11:02:17) and GoldenEye's first (11:10:03); test after.
   - Friday:
     - Excluded until 12:00 local (C1, Friday morning).
     - Then the parts alternate, with each boundary halfway between neighbouring runs: calibration
       12:00:00-13:58:13 (run 1), test -14:07:18 (2), calibration -14:16:36 (3), test -14:35:05 (4),
       calibration -14:53:40 (5), test -15:05:40 (6, 7), calibration -15:18:13 (8), test -15:40:16 (9).
     - Calibration -16:06:22, the first half of DDoS LOIT.
     - Test to the end, its second half.
6. **C6 sensitivity, pre-registered.** The main T1/T2 tables keep the labels above. A second T1/T2 pair, computed
   the same way, leaves out every attack window that `cicids2017.window_is_empty` marks: SSH_BRUTEFORCE with no
   completed connection to port 22 in the window, HTTP_FLOOD with no HTTP request line, PORT_SCAN with fewer
   than two destination ports. The packet-based C6 count is reported only as a number.
7. **Threshold rule for A3.** Where the highest benign value and the lowest attack value of a rule's class leave
   a gap, the method of 2A.2/2C.1 applies: the threshold is the midpoint of the gap, the next integer above
   the benign maximum for an integer metric. Where there is no gap, or no attack window of the rule's class,
   no threshold is chosen in A3. The report lists the options with their cost, and the rule stays **open**
   until the user decides, before the tag.
8. **Models of condition R.** The calibration part has 946,502 scored windows: 944,658 BENIGN, 932
   SSH_BRUTEFORCE, 659 HTTP_FLOOD, 253 PORT_SCAN. The feature matrix is 182 MB, and a 20-tree trial on 200,000
   windows took 4 s and gave a 0.4 MB model. So the full calibration set fits with a safe margin
   (> 500 MB free RAM), and **no sample is taken**: every calibration window is used. The hyperparameters are
   the 5A ones (`ml_baseline.make_model`, seed 20261119; RF `class_weight="balanced_subsample"`, XGBoost
   balanced sample weights). The part has no SYN, UDP or ICMP flood. Each model is fitted on the four classes
   present and wrapped (`cicids2017_calibrate.PaddedModel`) to answer with the seven `CLASSES` columns, with the
   absent classes at probability 0. The model files stay on the data drive (C2); their SHA-256 is in
   `experiments/cicids2017/calibration.md`.
   Trained on 2026-11-22 as a detached process (`runner	rain.ps1`): RF 459 s, XGBoost 156 s, peak working
   set 527 MB, lowest available RAM 2,116 MB.

### Window counts (amended labels)

| Day | Calibration (BENIGN / attack / OUT_OF_SCOPE) | Test (BENIGN / attack / OUT_OF_SCOPE) | Excluded |
|---|---|---|---|
| Monday | 438,790 / 0 / 0 | - | - |
| Tuesday | 279,044 / 932 SSH / 1,719 | 115,685 / 915 SSH / 3 | - |
| Wednesday | 131,771 / 364 HTTP / 1,235 | 274,212 / 288 HTTP / 672 | - |
| Friday | 95,053 / 295 HTTP + 253 SCAN / 11,104 | 78,509 / 295 HTTP + 156 SCAN / 8,535 | 165,356 |

### Caveats added by this amendment

- **Wednesday, .51 and the firewall.** The HTTPS flow between the Ubuntu server 192.168.10.51 and the firewall
  (172.16.0.1:443) runs from 09:51 to 14:58 local. Its longest block is 13:43-14:58, and it ends shortly after
  Heartbleed begins (14:52:55, against the same .51). It stays BENIGN (decision 4). The attack went to port
  **444**, not 443, and the 443 flow is TLS to the FortiGate's own certificate, opened by .51. The timing
  coincidence is stated, not explained.
- The NAT rule's OUT_OF_SCOPE windows are unscored, so attack traffic outside its manifest line (tails,
  early starts) does not count as a false positive or as a miss.

## Amendment 2026-11-22 (b) (after the A3 report, before the tag)

Decided by the user on 2026-11-22, from `experiments/cicids2017/calibration.md` of 205abc7, before the tag
`prereg-cicids2017` and before any test-part prediction. It closes what decision 7 left open and changes the
training set of decision 8. Nothing else changes; the labels of the test part stay as they are.

1. **Open rule thresholds, one rule.** Where a rule has no gap (decision 7), or no attack window of its class
   in the calibration part, R = the larger of the lab value and just over the highest benign value of the
   calibration part (integer metric: benign maximum + 1; rate: + 0.1;
   `cicids2017_calibrate.open_rule_threshold`). So:

   | rule | lab (T) | benign max | R | from | benign alerts (calibration) | attack windows caught |
   |---|---|---|---|---|---|---|
   | `http_flood` | 78 | 92.5 | 92.6 | just over the benign maximum | 0 | 188 / 659 |
   | `port_scan` | 20 | 169 | 170 | just over the benign maximum | 0 | 51 / 253 |
   | `syn_flood` | 200 | 181 | 200 | lab value | 0 | no attack window |
   | `udp_flood` | 200 | 1,193.5 | 1,193.6 | just over the benign maximum | 0 | no attack window |
   | `icmp_flood` | 100 | 3 | 100 | lab value | 0 | no attack window |

   `ssh_bruteforce` keeps R = 6 from its gap (decision 7). Why: as in 2C.1, a missed attack window is preferred
   to a false alert, and the hybrid's ESCALATE zone is the part meant to catch the slow attacks under the
   threshold. Most HTTP_FLOOD and PORT_SCAN windows of the calibration part fall under R; this goes to the
   limitations. **The R thresholds of `syn_flood`, `udp_flood` and `icmp_flood` come from benign traffic only
   and were never tested on an attack** (neither part has such an attack, so on CIC-IDS2017 they change only
   false positives).
2. **Hybrid zones (4A method).**
   - `ssh_bruteforce`: ESCALATE [5, 6), CONFIRM [6, 8), CLEAR_ATTACK >= 8. Calibration part: 0 benign windows
     in ESCALATE or CONFIRM, all 932 attack windows in CLEAR_ATTACK.
   - `http_flood`, with the 4A default factor 0.7: ESCALATE [64.8, 92.6), CONFIRM [92.6, 116),
     CLEAR_ATTACK >= 116. Calibration part: ESCALATE 29 benign and 242 attack windows, CONFIRM 0 benign and 48
     attack, CLEAR_ATTACK 140 attack; 229 attack windows are under ESCALATE (103 of them C6 non-empty).
   - The other four rules have no zone (4A).
3. **Suricata `local.rules` of condition R** (`experiments/cicids2017/local.rules`): all six rules active, with
   the 3B E5b translation of the thresholds above (a rate R/s over 2 s becomes count ceil(2R); SSH N
   connections in 60 s becomes `detection_filter` count N-1): port_scan 170, syn_flood 200, udp_flood 2388,
   icmp_flood 200, http_flood 186, ssh_bruteforce 5. The report's count table now rounds up as well, like the
   file (it rounded UDP/ICMP to the nearest integer; the only value this changed is UDP, 2387 -> 2388).
4. **Models of condition R: training without the C6-empty attack windows.** The full-set training of decision 8
   is kept, with one change: the attack windows that `cicids2017.window_is_empty` marks (C6) are left out of
   the training, because they are wrong labels: a window labelled with an attack that carries none of that
   attack's traffic. Why: the first full-set training made 7,713 (Random Forest) and 8,848 (XGBoost)
   BENIGN -> PORT_SCAN errors on its own training windows. Every BENIGN window stays; same hyperparameters,
   same seed (20261119); `cicids2017_calibrate.is_training_window`. Left out: 287 SSH_BRUTEFORCE (no completed
   connection to port 22 inside the window), 126 HTTP_FLOOD, 92 PORT_SCAN; the training set is 945,997
   windows (944,658 BENIGN, 645 SSH_BRUTEFORCE, 533 HTTP_FLOOD, 161 PORT_SCAN). The models of 205abc7
   (RF `e1056da7…`, XGBoost `dc3d13c6…`) are kept in `models-r-superseded-2026-11-22/` on the data drive and
   are not the condition-R models. The errors were measured again on the calibration part, and whatever they
   came out to, nothing else changes (the user's rule).

   Trained on 2026-11-22 (16:33Z, detached, `runner\train.ps1`): Random Forest 290 s, 4,774,205 bytes, SHA-256
   `487e396d0f9bee544f772103374126981a3ea5d35a7842699adba3b5151efeb5`; XGBoost 152 s, 1,199,387 bytes, SHA-256
   `f8bb25c1d75b236a128344a167259f577c18dc906fc3ec7394f1db7920539b0b`; peak working set 519 MB, lowest
   available RAM 473 MB. Errors measured again on the calibration part (not a result):

   | windows | Random Forest | XGBoost |
   |---|---|---|
   | training (945,997) | BENIGN -> PORT_SCAN 6,339 | BENIGN -> PORT_SCAN 6,340 |
   | left out, C6 empty (505) | PORT_SCAN -> BENIGN 92, SSH_BRUTEFORCE -> BENIGN 10, HTTP_FLOOD -> BENIGN 2 | PORT_SCAN -> BENIGN 90, HTTP_FLOOD -> BENIGN 2 |
   | before (b), full set, training windows | BENIGN -> PORT_SCAN 7,713, PORT_SCAN -> BENIGN 1 | BENIGN -> PORT_SCAN 8,848 |

   The BENIGN -> PORT_SCAN errors fall by 18% (RF) and 28% (XGBoost) but remain. By the user's rule, nothing
   else changes; the condition-R models are these.

## Freeze before the test part (C9, 2026-11-22)

Asked by the user on 2026-11-22, after amendment (b), before the tag and before any test-part prediction.

- **Zone file of condition R:** `config/sites/cicids2017-hybrid-zones.json`, next to the lab file
  `config/hybrid-zones.json`, which stays as it is (condition T). SHA-256
  `4b9a7026c6d8e5748653c3d331f3f1b5c1a38280898b132d3fe2a0f6249e379b`. Bounds as in amendment (b), point 2.
- **R thresholds:** `config/sites/cicids2017-r-thresholds.json` (the rule overrides of amendment (b), point 1),
  SHA-256 `d06e12209bcf9aa9612eccf7910125063b38671afc4d3104d23e2b38118221c8`.
- **Freeze list:** `experiments/cicids2017/freeze.json`, SHA-256
  `395ae807a429802d16adb9946ac6c45889e4573972286342ff78d61e2974cf7f`, pinned in
  `eval/cicids2017_a4.FROZEN_FREEZE_SHA256`. It lists the SHA-256 of everything A4 uses: the R thresholds, both
  zone files, both `local.rules`, the R models (`models-r/`, with `models.json`) and the 5A models (also checked
  by `ml_baseline.FROZEN_MODEL_SHA256`), the site profile, `calibration-data.json`, the four amended manifests
  (with the part lines of C8), and the three labelled test-day files; and as values the prompt v2 hash, the
  Ollama digest of gemma3:4b (`68ceab7e468a…`), the ET Open file hash, the PCAP SHA-256 and the cap of 3,000
  LLM calls per condition.
- **Guard:** every A4 command (`python -m ptyxiaki.eval.cicids2017_a4 ...`) first checks the list's own hash and
  every file in it, and refuses to run on a mismatch, as 5A does for its models. Each detector writes its output
  once (`.partial`, then renamed); an existing output is never overwritten.
- **Hybrid run:** resumable. It continues from the last saved decision; the cap of 3,000 counts the calls made
  before an interruption; a continuation is a `run` line with `continuation: true` and is not a second run. The
  file holds one row per window not routed CLEAR_BENIGN (those have no alert and no call, and the router is
  deterministic; the summary routes every window again to check the file). If the cap is reached, the windows
  left get `uncovered: true` with the 4A fallback and are reported.

## Branch review (2026-11-24, after A4)

`/code-review` of the whole branch (`main..phase-5c-cicids2017`, 13 commits) after the A4 summary (6511490). Each
fix has a test that fails on the code before it. No number changes: the summary rebuilt with the fixed code
(`summary --rescore`) is byte for byte the committed one except the `Generated` line, and the amended manifests and
`build-report.json` rebuilt with the fixed NAT rule are byte for byte the committed ones. The freeze list, its hash
and the tag `prereg-cicids2017` are unchanged.

1. **Frozen bytes of `calibration-data.json`.** The freeze list pins the file as A3 wrote it on Windows: one JSON
   line ending in CRLF (`b62e578a…`). Git stored it with LF (`1075881e…`, `* text=auto eol=lf`), so on a clone
   or a checkout every A4 command refused to run. Fix: `.gitattributes` keeps this file as is (`-text`) and it is
   committed again with its frozen bytes; `cicids2017_calibrate measure` writes exactly those bytes (CRLF) on
   every platform. A checkout of the tag itself still gives LF; use `main`.
2. **PCAP hash before the copy.** `scripts/cicids2017/suricata_defender.py` copied the eve file to the data drive
   before it compared the PCAP SHA-256 with the freeze, so a wrong PCAP's alerts could be mapped. Now the hash is
   checked first; on a mismatch nothing is copied and the outputs stay on the Defender (exit 2).
3. **No `suricata.pid`.** If Suricata did not start, the script went on and waited for the queue forever. Now it
   stops with exit 3 after `PID_WAIT` (30 s); in the A4 runs the pid file appeared about 2 s after the start.
4. **Cut section header.** `blocks()` now stops with "cut pcapng section header block" instead of copying a
   short header into every chunk.
5. **NAT rule for 172.16.0.2.** The code checked only 172.16.0.1 and made every BENIGN window of .2
   OUT_OF_SCOPE; item 4 of the amendment checks both addresses. Fixed; on the data no window changes (Friday's
   two .2 windows are not explained either way).
6. **Amended `label`** now refuses a day whose extract log has no `exit 0`, as the A2 `label` does.
7. **T4 local start** takes `offset_hours` from `ground-truth.json` instead of a fixed −3 h (the value is −3).
8. **`summary`** checks whether its output exists before the freeze check and the re-routing.

Not changed: the division by the window count in "Cost per window" (a summary with no scored window fails
earlier, in the metrics).
