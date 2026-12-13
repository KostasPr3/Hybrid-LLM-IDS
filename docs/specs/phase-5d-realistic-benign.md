# Phase 5D: realistic benign traffic (eval-04)

Status: **approved** (Cowork draft of 2026-11-21; moved here on 2026-11-24, text otherwise unchanged). Implemented
on branch `phase-5d-realistic-benign`, A1 first. The lab runs start only after the CIC-IDS2017 extractions of
Phase 5C have finished (host RAM): they have (Phase 5C merged 2026-11-24).

## Why

The supervisor's email (2026-11-19, point 2): the benign side of the evaluation is too simple. Today every
benign window comes from one client (.40) that runs `scripts/benign/background.sh`: browsers fetching the
same page and its assets, an occasional SSH login, a ping. The email asks for traffic that a real network
has and that looks like an attack to a per-source threshold: several benign addresses, a flash crowd, an
SSH backup job, DNS and NTP, and background traffic.

This phase records **one new capture, eval-04**, with that traffic plus a short attack part, and runs every
existing detector on it **frozen**. It measures where each detector raises false alarms on legitimate
traffic, and why.

**Additions only.** No threshold, zone file (`81cb6531…`), prompt (v2 `ecb3d765…`), Phase 5A model, label
or reported number changes. `background.sh`, the existing scenarios and the existing summaries stay as
they are. New scripts, new flags on the traffic agent and new Victim services are added next to what exists.

## Decisions

| ID | Decision |
|----|----------|
| N1 | **Several benign sources on the client VM.** The client VM gets secondary addresses on its host-only interface, from a fixed pool `192.168.56.41`-`.51` (A2 checks that the pool is outside VirtualBox's host-only DHCP range and unused). Each benign stream binds to its own source address (`curl --interface`, `ssh -b`, `nc -s`, a bound UDP socket for DNS/NTP). `.40` sends only the ping of `lab_guard` toward the Victim, before the streams start (amendment of 2026-11-27 (b); "sends nothing" before it). Attacks come only from `.10`, as before. Labelling stays per `src_ip` (D3 of 2D): every pool address is `BENIGN` throughout. |
| N2 | **Client CPU.** In eval-03 part K the client topped out at 51.5 req/s with 1 vCPU (H10 finding). Before anything else, A2 gives the client VM a second vCPU (VirtualBox setting, no extra RAM). If the flash-crowd rates of N4 are still not reachable, the maximum reached is used and reported. The target is never raised or lowered after seeing a detector's output. |
| N3 | **Always-on background, the whole capture (1,800 s).** (a) **Browsing**, 8 addresses `.41`-`.48`, each with its own profile drawn once from the seed: 3 light (2 users, think 2-8 s), 3 busy (6 users, think 0.5-2 s), 1 API poller (one keep-alive client, 1 request/s to a small JSON file), 1 polite crawler (one user, think 0.5-1.5 s, walks 200 distinct static pages). (b) **Monitoring** from `.51`: a TCP check on port 22 every 10 s (open and close, no login) and an HTTP health check on `/lab/health.txt` every 2 s, as a monitoring server or load balancer does. (c) **DNS and NTP** from every pool address: DNS lookups to the Victim at 0.2-2 queries/s per address with a burst of 20-50 queries at each simulated page load (2-5 since the amendment of 2026-11-25 (b)), and an NTP poll every 16-64 s. |
| N4 | **Events, at fixed offsets from the start (parts in the scenario file).** **F1 flash crowd, spread** (300-420 s): `.41`-`.48` each jump to 6 users with think 0.2-1 s, so the total is high but each address stays well under 78 req/s. **F2 flash crowd behind one address** (480-540 s; "480-600 s" before the amendment of 2026-11-27 (b)): `.49` carries 8 users with think 0.2-1 s (20 before that amendment), the traffic of an office behind a NAT or a proxy, aiming at the HTTP CONFIRM zone [78, 98) req/s for 60 s (80-110 req/s before that amendment) (the browsing users of `.41`-`.48` pause during F2 since the amendment of 2026-11-26). **B1 SSH backup, small** (660 s): `.50` copies 6 files from the Victim with one `scp` per file, key authentication, no wrong password. **B2 SSH backup, large** (840 s): the same job with 12 files. Two backup jobs are at least 120 s apart, so they never add up in the 60 s memory. |
| N5 | **Attack part A (1,200-1,740 s), from `.10`, while the background goes on.** The eval-03 episodes that each detector was tuned for and the two below-threshold ones: port scan (1-1000), SYN flood (port 80, 2,000/s), HTTP flood 200 req/s, UDP flood (port 53, 3,000/s), ICMP flood, SSH brute force with 4 threads, then SSH brute force with 2 threads and HTTP flood 74 req/s. Same scripts and arguments as `scenarios/eval-03.json`, with gaps of at least 70 s after SSH and HTTP. Its only job is to check that recall does not fall apart under the heavier background. It is not a new recall estimate. |
| N6 | **Why each event is there (stated in the text, not hidden).** The scenarios are chosen to hit the zones on purpose: monitoring at 6 completed connections to port 22 per 60 s falls in the SSH ESCALATE zone [3, 9). B1 (6 files) falls in the same zone, B2 (12 files) at or above 12, CLEAR_ATTACK. F2 lands in the HTTP CONFIRM zone [78, 98) ("at or above the HTTP threshold of 78" before the amendment of 2026-11-27 (b)). The DNS bursts test the UDP rule (200 packets/s) and the ML models on port 53, the port of the training UDP floods. So eval-04 is a **stress test of known weak points**, not an unbiased estimate of the false-positive rate of a real network. The real-network estimate comes from CIC-IDS2017 (Phase 5C, condition T, benign windows), which has real two-way background traffic. |
| N7 | **No replay of public background traces (tcpreplay of MAWI or similar).** Replayed backbone traffic toward the Victim is one-sided: the Victim did not take part in the recorded sessions, so it answers with resets, handshakes never complete, and the features (SYN/ACK ratio, completed connections) describe the replay, not real traffic. MAWI traces are also anonymised backbone captures without payload, not traffic of a small network. The real-network background is covered by CIC-IDS2017 (N6). The reason goes in the text. **Open for the user (O1).** |
| N8 | **Victim additions.** On the Victim, bound to the host-only interface only: `dnsmasq` answering a local zone (`lab.internal`, about 100 names, no upstream, no recursion), an NTP server (`chrony` with `allow 192.168.56.0/24`, `local stratum 8`), 200 small static pages under `/lab/pages/` and `/lab/health.txt` (committed in `scripts/victim/site/`, added next to the existing files), a `backup` user with key authentication only, from `.50` only (`from=` in `authorized_keys`), and 12 files of 1-5 MB in its home. All of it is written down in `docs/lab-setup.md` (new section). Packages are installed during setup, with the temporary NAT adapter as before, then removed. |
| N9 | **Capture and labels as in eval-03.** Capture on the Defender with the evaluation BPF `not host 192.168.56.1` (2D D4), mitigation OFF, 0 kernel drops expected. Scenario file `scenarios/eval-04.json` with seed, parts (`N` background only 0-300, `F1`, `F2`, `B1`, `B2`, `A`; each event part spans exactly its event, amendment of 2026-11-27 (b)) and the attack episodes. Manifest from the run, `label.py` unchanged, histogram checked. **One capture.** A repeat is allowed only for a technical failure (as H10 of 4A: kernel drops, orchestrator error, a stream that did not run; and, since the amendment of 2026-11-27 (d), a stop of a VM during the capture: `Guest seems to be unresponsive` or a lag of more than 2 s in a VirtualBox log of the four VMs, read as that amendment says), decided before any detector runs. |
| N10 | **Detectors, all frozen, offline on the eval-04 records, no paid service.** Rules (lab thresholds) with `evaluation_filter`. Hybrid with `gemma3:4b` (prompt v2, zones `81cb6531…`, H1b), locally, capped at 3,000 LLM calls. If the cap is reached the run stops cleanly and the uncovered windows are reported. Random Forest and XGBoost: the Phase 5A models, hash-checked, not retrained. Suricata ET Open default and `local.rules` (lab thresholds). No Gemini and no LLM-only run (cost and time; stated as a limitation). |
| N11 | **Expectations, committed before the capture (tag `prereg-eval-04`).** E1: rules quiet on the background parts (`N`, `N2`-`N6`), F1, monitoring, DNS/NTP and B1; rules fire on B2 (SSH) and on F2 (HTTP, `.49`). In the dry run f2d the median of `.49` over the 29 full F2 windows was 92.0 req/s: 27 windows at or above the rule's 78 (20 in CONFIRM [78, 98), 7 in CLEAR_ATTACK) and 2 below it (69.0 and 74.5, ESCALATE); no UDP window reached 200 packets/s (Victim max 63.0, `.49` max 37.0). This is the known limit of per-source thresholds. Rewritten in the amendment of 2026-11-27 (c); before: "rules fire on B2 (SSH) and, if F2 reaches 78 req/s, on F2 (HTTP)". E2: the hybrid adds false alarms where the rules are quiet but the traffic sits in an ESCALATE zone (monitoring, B1, and the F2 windows of `.49` that fall in ESCALATE [45, 78), 2 of 29 in the dry run f2d; added in the amendment of 2026-11-27 (d)), as with `.40` in A7. F1 is not expected to add any: in the A2 dry runs no F1 address reached the zone's 45 req/s (max 19.0, bound by the client CPU, N2); reworded in the amendment of 2026-11-25 (b). E3: the ML models are free of the zones; whether they flag B1/B2 (completed connections to port 22) or the DNS bursts is open. E4: recall in part A stays within the eval-03 Wilson intervals of each detector. E5 (added in the amendment of 2026-11-27 (c)): in the F2 windows of `.49` that fall in CONFIRM [78, 98) (20 of 29 in f2d), the hybrid asks the LLM; whether it rejects the rule's alert is open. F2 is `BENIGN`, so a rejection there removes a false alarm of the rules. The F2 windows in CLEAR_ATTACK are alarms of the hybrid by the rule alone. The expectations are written down, not tested for significance, and a miss is reported as it is. |
| N12 | **Tables.** As in 4A/5A, with `compute_metrics` and Wilson intervals. **T1** FPR on all benign windows per detector, next to the eval-03 FPR from the committed summaries. **T2** FPR per event or part (`N`, F1, F2, B1, B2, A-background). **T3** FPR per source address (`.41`-`.51`), with the profile of each. **T4** routing of the hybrid per part (CLEAR_BENIGN / ESCALATE / CONFIRM / CLEAR_ATTACK, LLM calls). **T5** part A: recall and time to first detection per episode. **T6** for each false alarm group, the feature values that caused it (e.g. `recent_completed_conns_per_port[22]` = 6) and, for the hybrid, the LLM's reason. New file only: `experiments/evaluation-5d-eval04-summary.md`. |

## Expected caveats (to be written in the summary, not fixed)

- All benign addresses run on one VM. They share a clock, a CPU and a network card, so their traffic is more
  regular than that of separate machines. The per-source features, which are what the detectors see, are
  unaffected.
- The scenarios target the zones on purpose (N6). The FPR of eval-04 describes these situations, not a
  typical day.
- The backup and monitoring patterns are legitimate only because we know who sends them. No detector here
  knows the role of a host. The usual remedy is an allow-list of known services, which the text names as
  operational practice, not as something this thesis tested.
- No LLM-only and no Gemini run (N10).

## Code (suggested layout)

- `scripts/benign/realistic.sh` (new): the streams of N3/N4, each bound to its source address, driven by
  arguments the orchestrator passes from `scenarios/eval-04.json`; `--seed` for reproducibility; `lab_guard`
  as in `background.sh`. Small helpers for DNS/NTP in Python 3 (standard library only).
- `scripts/eval/ptyxiaki-traffic-agent`: `realistic.sh` added to the allow-list with its own flags; a new
  `--src` check accepts only the N1 pool; `--target` stays the Victim only. Reviewed by Cowork as in 2D A1.
- `scripts/victim/site/pages/`, `health.txt`, `data.json` (new files) and a setup section in `docs/lab-setup.md`.
- Tests: the agent refuses a `--src` outside the pool and a target other than `.20`; `realistic.sh --help`
  and argument checks; `label.py` labels pool addresses `BENIGN` and keeps the single-attacker guard;
  the scenario parser reads the new part names. No existing test changes.

## Open decisions for the user

All three were decided by the user on 2026-11-21 as recommended (recorded here on 2026-11-24):

- O1 (N7): leave tcpreplay/MAWI out and cover real background with CIC-IDS2017. **Decided: no tcpreplay/MAWI.**
- O2 (N2): a second vCPU for the client VM, if the host has the cores. **Decided: 2 vCPU on the client.** The
  alternative, benign addresses on Kali, was rejected in 2D (L0) and stays rejected.
- O3 (N5): keep attack part A (about 9 minutes of the 30). **Decided: part A stays**, so eval-04 also shows
  the effect of the background on recall. Without it eval-04 is benign only and T5 drops out.

## Acceptance

- A1 Code and tests pass on Windows; no change to any existing test, default, script or summary.
- A2 Lab setup (N1, N2, N8), then a dry run of about 5 minutes per stream and event. The run checks only the
  generators and the feature values (rates, completed connections, client CPU), with no detector run.
  Parameters may change here only to land in the zones that N6 states, and the changes go in a dated
  amendment.
- A3 `scenarios/eval-04.json`, the amendment and N11 committed and tagged `prereg-eval-04`.
- A4 One capture (N9), technical check, extraction, labels, histogram; PCAP SHA-256 in the summary.
- A5 The runs of N10 (the hybrid unattended, Ollama on the Windows host, VMs closed);
  `experiments/evaluation-5d-eval04-summary.md` committed.
- A6 `/code-review` and `/security-review` (the agent changed); findings fixed or listed as known issues;
  merge to `main`.

Estimated effort: code one session; lab setup and dry run 1-2 h; capture 30 min; offline runs minutes for
rules, ML and Suricata, a few hours for the hybrid (overnight).

## Implementation, A1 (2026-11-24)

Additions only; no existing test, default, summary, `background.sh` or attack script changed.

- `scripts/benign/realistic.sh`: the streams of N3 and the events of N4, each bound to its source
  (`curl --interface`, `scp -o BindAddress`). Defaults are the spec's values (duration 1,800 s; F1 300 s for
  120 s, 6 users, think 0.2-1 s; F2 480 s for 60 s, 20 users; B1 660 s, 6 files; B2 840 s, 12 files;
  monitoring every 10 s / 2 s; DNS 0.2-2 q/s, bursts 20-50; NTP 16-64 s). Every value is an option, so the A2
  amendment can move one without a code change. `--only` runs a subset of the streams and events (A2 dry
  runs); `--print-plan` prints the plan and sends nothing. It checks before sending: the target is the Victim,
  every source is in the pool and configured on the VM, the roles are distinct, the events fit, and B1/B2 start
  >= 120 s apart.
- `scripts/benign/realistic_helper.py` (standard library only): the seeded profile plan, DNS and NTP (one
  process per address, a burst per page load through a FIFO), the API poller, and the TCP check on port 22.
  `nc -s` is not used: the client has no `nc` (R1 installs none).
- `scripts/eval/ptyxiaki-traffic-agent`: `realistic.sh` on the allow-list, with its own flag check
  (`check_realistic_flag`; no other flag reaches it). The source flags `--proxy-src`, `--backup-src` and
  `--monitor-src` accept only the pool (`check_src`, exact match of .41-.51). `--target` stays the Victim
  only. The other scripts are checked exactly as before. Reviewed by Cowork on 2026-11-24 and approved; see
  "Cowork review of A1 (2026-11-24)" below.
- `eval/scenario.py`: `benign.generator` (`background`, the default, unchanged; or `realistic`) and
  `benign.realistic` (the options above). With parts, each event must start at the part of its name (F1, F2,
  B1, B2) and end inside it. An episode from the pool is refused. The labeller is unchanged.
- Victim: `scripts/victim/site/pages/p001-p200.html`, `health.txt` and `data.json`, plus `dnsmasq-lab.conf`
  and `chrony-lab.conf`, all written by `scripts/victim/make_5d_site.py` (a test checks the committed copies);
  setup in `docs/lab-setup.md`, section "Phase 5D".
- Tests (new files): `test_traffic_agent_5d.py`, `test_realistic_benign.py`, `test_eval04_scenario.py`.

How some points of N3/N4 were read. Cowork approved all five on 2026-11-24:

1. F1: "each jump to 6 users" means the address's light, busy or crawler users pause during F1 while the 6
   crowd users run. The API poller goes on at 1 request/s (a machine, not a person).
2. A crawler page counts as a page load, so it triggers a DNS burst. An API request does not.
3. The backup user is `ptyxbackup`, because Ubuntu already has a system user `backup` (uid 34, no login shell).
4. F2 runs for 60 s from 480 s ("80-110 req/s for 60 s"), inside the part F2 [480, 600).
5. Client CPU. In eval-03, one curl process per request topped out at 51.5 req/s on one vCPU. F1 as written
   (8 addresses x 6 users, think 0.2-1 s) would need several hundred requests/s. A2 measures what the client
   reaches; N2 then applies: the maximum reached is used and reported.

## Cowork review of A1 (2026-11-24)

Cowork reviewed the traffic-agent diff of A1 (d28dad0) and approved it, with two changes and their tests. It
also approved the five readings above. Fixed in the commit after d28dad0:

1. Bounds on the numeric flags of `realistic.sh`. `--crowd-think-min` and `--crowd-think-max` must be in
   [0.05, 60] s, and `--dns-rate-min` and `--dns-rate-max` in [0, 50] queries/s per address. The script checks
   min <= max for both pairs itself. Inside [0, 50], `--dns-rate-min` must still be above 0, as before, because
   the helper draws the gaps between queries from an exponential distribution with that rate. The scenario
   parser (`eval/scenario.py`, `crowd_think` and `dns_rate`) uses the same bounds, so a scenario that parses
   also runs. The defaults (0.2-1.0 s and 0.2-2.0 q/s) are inside the bounds and do not change. The traffic
   agent is unchanged: it still checks only that these four values are numbers, and the script checks the
   bounds.
2. `realistic.sh` itself refuses every source address outside the pool 192.168.56.41-.51, not only the agent.
   The script already had this check (`in_pool`, on the browse list and on `--proxy-src`, `--backup-src`,
   `--monitor-src`, before anything is sent). The commit adds tests for it: each of the three flags with .40,
   .52, the Victim, partial and padded forms, and an empty value, on `--print-plan` and on a real run. A
   source-text test pins that every address the script binds goes through the check.

Tests: new cases in `tests/test_realistic_benign.py` and `tests/test_eval04_scenario.py`. The six
out-of-bounds cases that the old script accepted fail on d28dad0 and pass now. No existing test changed.

## Amendment of 2026-11-25 (A2 dry runs)

Six dry runs (browse, monitor, f1, f2, b1, b2), seed 20261124, 0 kernel drops in each, no detector run.
Report: `experiments/eval04/a2-dry-runs-2026-11-25.md`. Files: `E:\ptyxiaki-data\eval04-dry\`; PCAPs on the
Defender in `~/captures/`.

**No parameter changes.** Every value that N6 gives a band for falls in it:

| N6 target | measured |
|---|---|
| Monitoring: 6 completed connections to 22 per 60 s, ESCALATE [3, 9) | 6 (.51, once the 60 s memory is full) |
| B1: 6 files, ESCALATE [3, 9) | 6 completed (.50), copy 4.8 s, no error |
| B2: 12 files, >= 12, CLEAR_ATTACK | 12 completed (.50), copy 8.4 s, no error |
| F2: >= 78 req/s | median 93.0 req/s over the 29 full windows; 28 at 80-95.5, the first at 0 (start-up) (.49) |

So the defaults of A1 stay as they are for `scenarios/eval-04.json`.

Recorded from the dry runs, without a change:

- F1 is bound by the client CPU (N2): 13.0-14.2 req/s per address on average, max 19.0; pool total mean 107
  req/s against 98 before F1. The client CPU is about 100% busy during browsing and F1. Under N2 this is the
  maximum reached, and it is reported as such. No F1 address reaches the ESCALATE zone (45 req/s).
- F2 was measured with the UDP helpers only, not with the browse stream that runs in the capture. Whether .49
  reaches 78 req/s with both running is not measured yet. Open for the user before the tag: a combined dry run.
- DNS bursts (N6 gives no band): pool addresses at most 151 UDP packets/s outside F2; .49 at 200 or more in
  27 of 29 F2 windows (max 401). The Victim's DNS and NTP replies reach 200 UDP packets/s or more in 145 of 152
  background windows, and `udp_flood` is not suppressed for a protected host (`REPLY_SHAPED_RULES`). E1 ("rules
  quiet on ... DNS/NTP") does not foresee this. Open for the user before the tag: whether E1 is reworded.

## Amendment of 2026-11-25 (b): the user's decisions on the A2 findings

Decided by the user on 2026-11-25, after the six dry runs and before any detector ran on any eval-04 record.

1. **DNS burst per page load: 2-5 queries instead of 20-50** (`--dns-burst-min 2 --dns-burst-max 5`, in
   `scenarios/eval-04.json` as `dns_burst`; the script's defaults stay as they are, as A1 intended). It models
   the operating system's DNS cache: a page load asks only for the names it does not already hold. Why: with
   20-50, the pool sent about 300 DNS queries/s in all, far above what a network of 11 computers sends. The
   Victim went over 200 UDP packets/s in 145 of 152 background windows, and .49 in 27 of 29 F2 windows. This
   replaces, for the DNS burst only, the sentence "the defaults of A1 stay as they are" of the amendment of
   2026-11-25. E1 stays as it is.
2. **F1 accepted under N2.** The F1 rates of the dry run are the maximum the client reaches. E2 (N11) no longer
   expects false alarms from F1. Its old wording was: "(monitoring, B1, F1 addresses above 45 req/s)".
3. **F2: a combined dry run** (browse + udp + f2, 120 s, F2 at 30 s for 60 s, the new DNS bursts). The rule,
   fixed before that run:
   - if the median HTTP rate of .49 over the full F2 windows is >= 78 req/s, F2 stays as it is;
   - if not, the browsing users of .41-.48 pause during F2, as in F1 (the API poller, DNS and NTP go on). This
     is a code change, with a test, followed by one more combined dry run;
   - if the median is still below 78, N2 applies: the maximum reached is used and reported.

## Amendment of 2026-11-26: the combined F2 dry run (f2b), the F2 pause and hard deadlines

**The run.** `d5-dry-f2b` (browse + udp + f2, 120 s, F2 at 30 s for 60 s, DNS burst 2-5), run on 2026-11-26 as
amendment (b) item 3 asks. It did not run as defined: the client was overloaded (load average 29.6 / 24.9 / 12.3
on 2 vCPU). The log has start 21:26:42Z and F2 start 21:27:14Z, but F2 end at 21:33:57Z instead of 21:28:14Z
(6.7 minutes instead of 60 s) and done at 21:34:07Z. Three curls failed with exit 28 (their 5 s `--max-time`, at
21:33:57-58Z), and the API poller had one `Remote end closed connection without response`.

**Measured** (2026-11-27, the method of the A2 report: windows wholly inside the interval). Files in
`E:\ptyxiaki-data\eval04-dry\`: `d5-dry-f2b.jsonl` (404 records, SHA-256 `320af35fb96b90b3...`), `.gen.log`,
`.tcpdump.txt` (70,468 packets, 0 dropped by the kernel), `vmstat-f2b.txt` (2 s samples, with UTC time).

| interval | .49 HTTP req/s | .49 UDP packets/s | Victim UDP packets/s |
|---|---|---|---|
| F2 as logged (21:27:14.583-21:33:57.726Z), 19 windows | median **48.0**, max 58.0, 0 windows >= 78 | median 13.5, max 27.5, 0 >= 200 | median 45.0, max 61.5, 0 >= 200 (21 windows) |
| F2 as defined (60 s from its start), 17 windows | median 48.5, max 58.0, 0 >= 78 | median 14.0, max 27.5, 0 >= 200 | median 47.2, max 61.5, 0 >= 200 (18 windows) |
| background before F2, 15 windows | - | max 32.5 | max 72.0, 0 >= 200 |

- **The client VM stopped for 369 s.** .49 sent its crowd traffic from the window of 21:27:10Z to that of
  21:27:46Z (15 windows at 43.5-58.0 req/s, median 51.0). From 21:27:48Z to 21:33:56Z no pool address sent a
  packet, DNS and NTP included, and `vmstat` on the client has no sample between 21:27:47Z and 21:33:57Z. The
  client's VirtualBox log (`E:\client\Logs\VBox.log`, VM time 00:13:06, that is 21:33:58Z) has `TM: Not
  bothering to attempt catching up a 369 305 143 621 ns lag` and `Guest seems to be unresponsive. Last heartbeat
  received 369 seconds ago`. So the whole VM did not run, not only the generator: the late F2 end and the three
  exit-28 curls (in flight across the stop) come from that. The Defender went on capturing (records of the
  Victim at 21:28:18Z, 21:28:38Z, 21:29:46Z). The same log has one more stop of 16 s at 21:38:40Z, after the run.
  The cause on the host is not known. The host has 7.9 GB of RAM; the four lab VMs are set to 2 + 2 + 2 GB and
  768 MB.
- Client CPU while it ran: run queue 6-13 and idle 0-7% before F2, run queue 26-41 and idle 0% in F2, no swap
  (`swpd` 0), at least 100 MB free.
- The busy addresses .41, .42 and .47 fell from a median of 26.5-29.0 req/s before F2 to 12.5-13.5 req/s in F2
  (the shared client CPU).
- With the DNS burst of 2-5 (amendment (b) item 1), no address and not the Victim reached 200 UDP packets/s in
  any window.
- 8 of the 11 UDP helpers printed their summary; .46, .47, .48 and the API poller did not (with the old code, the
  `timeout` around each helper ends it with TERM and no summary; this is the likely cause, not checked).

On the rule's own terms the median, 48.0 req/s, is below 78, so its second branch would apply too. The run is
nevertheless not a valid measurement of F2: about 36 s of crowd traffic, then a stopped VM.

**Decision (the user, 2026-11-26): the second branch of the rule of amendment (b) item 3 applies.** The light,
busy and crawler users of `.41`-`.48` pause during F2, as in F1. The API poller, DNS and NTP go on. The user
took this branch whatever the median of f2b is: with this load F2 did not run as defined, so the median the
rule reads does not describe the F2 of N4 (the measurement above came later and does not change it). One more
combined dry run follows (`d5-dry-f2c`, same arguments). If its median is still below 78 req/s, N2 applies, as the rule says. No parameter changes.

**Deadlines (code, same date).** Every event and the run must end on time, with load too:

- Every stream (the browsing, the health check, each Python helper) and every event (f1, f2, b1, b2) runs in a
  process group of its own,
  at nice 10. The script itself is the scheduler, at the normal priority, so it still gets the CPU under load.
- At each deadline the scheduler sends KILL to the whole group. A group that holds one Python helper gets
  TERM first (the helper prints its summary) and KILL 1 s later if it is still there. The deadlines are: f1 and
  f2 at their end; b1 and b2 60 s after their start (a job still copying then is cut, with a warning; B1 took
  4.8 s and B2 8.4 s in the A2 dry runs); everything at `--duration`. Every curl keeps `--max-time 5`.
- The browsing users wait for the start and the end of a pause to the microsecond (`EPOCHREALTIME`), not to
  the next whole second as before. This also applies to F1.
- The generator's log gives the real time of every end, with its deadline and the delay after it
  (`f2 end (deadline ..., 0.12 s after it)`, `done (deadline ..., ...)`). A delay above 2 s is also a
  `warning:` line. A backup that finishes logs `b1 end` as before.
- The Python helpers (udp, api, tcpcheck) stop at once on SIGTERM and still print their summary line.
- The deadlines bound what runs inside the client. They cannot bound a VM that the host stops, as in f2b: there
  the scheduler wakes after the stop, ends the groups, and the log shows the delay with a `warning:` line.

Code: `scripts/benign/realistic.sh`, the new `scripts/benign/lib_deadline.sh` (sourced by it), and
`scripts/benign/realistic_helper.py`. No flag was added, so the traffic agent's allow-list is unchanged. Tests
in `tests/test_realistic_benign.py`: the F2 pause (the poller goes on), a hung crowd ended at its deadline with its
whole group, a backup cut at its deadline, the delay warning, the group kill (KILL after TERM is ignored), and
the helpers' summary on a stop. Four of them fail on the code before this amendment. The test fixture also
copies `lib_deadline.sh`.

## Amendment of 2026-11-27: the second combined F2 dry run (f2c)

**The run.** `d5-dry-f2c`, 2026-11-26, with the code of the amendment of 2026-11-26 (F2 pause, deadlines) and
the same arguments as f2b: browse + udp + f2, 120 s, F2 at 30 s for 60 s, DNS burst 2-5, seed 20261124. Files in
`E:\ptyxiaki-data\eval04-dry\`: `d5-dry-f2c.jsonl` (633 records, SHA-256 `ad7e03f4940692d2...`), `.gen.log`,
`.tcpdump.txt`, `vmstat-f2c.txt` (1 s samples, without a time column; they are placed by their order, since
`vmstat` started on the same command line as the generator, so a phase boundary is good to about 2 s).

**Timing (generator log).** Start 22:13:35.601Z; F2 start 22:14:05.635Z; `f2 end` 0.08 s after its deadline
22:15:05.601Z; `done` 0.15 s after its deadline 22:15:35.601Z. No `warning:` line, no failed curl. The API poller:
119 requests, 0 failed. All 11 UDP helpers printed their summary (in f2b, 8 of 11).

**The capture covers the whole run.** `d5-dry-f2c.tcpdump.txt` starts with `sudo: Authentication failed, try
again.` (the first password), then tcpdump: 141,955 packets captured, 0 dropped by the kernel. The records run
from the window of 22:13:34Z (before the start, 22:13:35.6Z) to a last `window_end` of 22:15:36Z (after `done`,
22:15:35.8Z): 61 windows, with no gap between them. Every pool address appears in the first or second window
(.50 and .51 at 22:13:36Z) and up to 22:15:32-34Z.

**Measured** (the method of the A2 report: windows wholly inside the interval).

| interval | .49 HTTP req/s | .49 UDP packets/s | Victim UDP packets/s |
|---|---|---|---|
| F2 (22:14:05.635-22:15:05.688Z), 29 windows | median **115.0**, min 86.0, max 119.5; **29 of 29 >= 78** | median 36.5, max 47.0, 0 >= 200 | median 49.0, max 57.5, 0 >= 200 |
| background before F2, 14 windows | 0 | max 2.5 | median 49.2, max 62.0, 0 >= 200 |
| background after F2, 14 windows | 0 | max 2.5 | median 47.5, max 62.5, 0 >= 200 |

- By zone (`http_flood` zones ESCALATE [45, 78), CONFIRM [78, 98), CLEAR_ATTACK >= 98): 1 F2 window in CONFIRM
  (the first, 86.0), 28 in CLEAR_ATTACK. 21 of the 29 windows lie above the 110 req/s that N4 aims at (80-110).
  In the first F2 dry run (udp + f2 only, DNS burst 20-50) the median was 93.0, with 28 windows in CONFIRM.
- The pause works: .41-.48 sent no HTTP request in the F2 windows except the API poller (.45, 1.0 req/s). The
  busy addresses (.41, .42, .47) were at a median of 29.75-30.75 req/s before F2 and 29.75-32.25 after it.
- Client CPU (`vmstat`): idle median 1% before F2, 0% in F2 and 0.5% after F2; run queue median 9, 14 and 9
  (max 27, 23, 27); no swap (`swpd` 0), free memory at least 45 MB. After the run: idle 99%. In f2b the run queue
  was 26-41 in F2.
- The client's VirtualBox log has no new `lag` or `unresponsive` line: the last ones are those of f2b (21:33:58Z
  and 21:38:40Z), and the log goes on to VM time 00:57:16 (22:18:09Z), after the run.
- The capture has one record of .40 (one ICMP packet, window 22:13:34Z): the ping of `lab_guard` toward the
  Victim, sent from the client's own address before the streams start. f2b has it too.

**By the rule of amendment (b) item 3 F2 stays as it is**: the median of .49 over the full F2 windows, 115.0 req/s,
is >= 78. No parameter changes. Two points are open for the user before A3, recorded here without a change:

1. F2 now lands above the 80-110 req/s that N4 aims at, and in CLEAR_ATTACK rather than CONFIRM (28 of 29
   windows). N6 asks only for >= 78. In CLEAR_ATTACK the hybrid decides F2 by the rule alone, with no LLM call.
2. The `lab_guard` ping puts one ICMP packet from .40 in the capture, while N1 says that .40 sends nothing in
   eval-04. It is benign (labelling per `src_ip`, D3 of 2D) and one window.

## Amendment of 2026-11-27 (b): the user's decisions before A3

Decided by the user on 2026-11-27, after the f2c dry run and before any detector ran on any eval-04 record.

1. **F2 is set to land in the CONFIRM zone of N6.** Target of A2 for F2: the median HTTP rate of .49 over the
   full F2 windows in [78, 98) req/s, the `http_flood` CONFIRM zone, so that the hybrid asks the LLM about F2
   (in f2c, 28 of 29 F2 windows were in CLEAR_ATTACK, where the hybrid decides by the rule alone). This is a
   setting for the zone of N6, made before any detector ran, as acceptance A2 allows. The only change:
   **`f2_users` 8 instead of 20** (`--f2-users 8`, in `scenarios/eval-04.json`; the script's default stays 20).
   Think 0.2-1 s, the pause of .41-.48 and every other parameter stay as they are.

   Why 8 and not a count in proportion to the rate (115 x 16 / 20 = 92 req/s for 16 users): in f2c the client
   was CPU-bound during F2 (idle 0%, run queue median 14 on 2 vCPU). With 20 users and a mean think of 0.6 s per
   page load of 11 requests, about 13 users are in a request at any time, which matches the run queue. So the
   115 req/s is the client's capacity, not 20 times a per-user rate, and it stays about the same while the users
   are enough to fill the CPU. A closed-system estimate (mean value analysis, 2 CPUs, think 0.6 s per 11
   requests, CPU demand per request fitted to 115 req/s at 20 users, 2-10 ms of other delay per request) gives
   114-115 req/s for 16 users, 93-98 for 9, 85-91 for 8 and 77-83 for 7. 8 is the count whose estimate lies
   inside [78, 98) with a margin on both sides. With 30 ms of other delay, 8 users would give 72. The estimate
   is a model, not a measurement; the dry run decides.

   **Dry run f2d** (browse + udp + f2, 120 s, F2 at 30 s for 60 s, DNS burst 2-5, seed 20261124, `--f2-users 8`;
   otherwise the commands of f2c). The rule, fixed before that run: if the median of .49 over the full F2
   windows is in [78, 98), `f2_users` 8 goes into `scenarios/eval-04.json`. If not, one more correction of
   `f2_users` and one more dry run; that run's value is used and reported as it is.

2. **The `lab_guard` ping of .40 stays.** N1 now reads: `.40` sends only the ping of `lab_guard` toward the
   Victim, before the streams start. In f2c it is one ICMP packet in one window, labelled `BENIGN` (per
   `src_ip`, D3 of 2D).

3. **Each event part spans exactly its event.** Part `F2` is 480-540 s (F2 lasts `f2_len_s` 60 s); 540-600 s
   belongs to the background. The same for the others: `F1` 300-420 s, `B1` 660-720 s and `B2` 840-900 s (a
   backup event lasts until its deadline, 60 s after its start; the amendment of 2026-11-26). N4's "480-600 s"
   for F2 was a slip: `f2_len_s` has been 60 since A1. The scenario parser needs unique, contiguous part names,
   so the background around the events gets parts of its own (e.g. `N`, `N2`, `N3`, ...) and T2 reports them
   together as `N`. The exact names are fixed in `scenarios/eval-04.json` (A3).

4. **E1 and a new E5 after f2d.** E1 (N11) is rewritten with the values f2d measures. A new expectation E5 is
   added: in the F2 windows that fall in CONFIRM, whether the hybrid rejects the rule's alert is open.

**Test timing (same date, no change to the scripts).** Two tests of the amendment of 2026-11-26 failed now and
then on Windows (Git Bash) when the host was loaded: the UDP-helper test ran for 1 s and the F2-pause test put F2
at 2 s, too short for Git Bash to start 11 helpers or 25 browsing users. They now run 3 s, and F2 at 4 s of 14 s.
The assertions are unchanged. After it: 4 of 4 runs of `tests/test_realistic_benign.py` pass, and the full suite
gives 1563 passed and 9 skipped.

## Amendment of 2026-11-27 (c): the dry run f2d, E1 and E5, and the scenario file

**The run.** `d5-dry-f2d`, 2026-11-27, the commands of f2c with `--f2-users 8` (browse + udp + f2, 120 s, F2 at
30 s for 60 s, DNS burst 2-5, seed 20261124), code of 25a04d2. Files in `E:\ptyxiaki-data\eval04-dry\`:
`d5-dry-f2d.jsonl` (646 records, SHA-256 `81171f41754aecd2...`), `.gen.log`, `.tcpdump.txt`, `vmstat-f2d.txt`
(1 s samples placed by their order, as in f2c; 18 columns, a `gu` column more than in f2c).

**Timing and capture.** Start 21:16:20.169Z; F2 start 21:16:50.272Z; `f2 end` 0.16 s after its deadline; `done`
0.15 s after its deadline 21:18:20.169Z. No `warning:` line. API poller 118 requests, 0 failed; all 11 UDP helpers
printed their summary. tcpdump: 131,578 packets, 0 dropped by the kernel. 61 windows from 21:16:20Z to a last
`window_end` of 21:18:22Z, with no gap; the pool addresses send in every window (at least 900 packets per full
window). One record of `.40` (one ICMP packet, the `lab_guard` ping, window 21:16:20Z), as N1 now allows.

**Measured** (windows wholly inside the interval, as in the A2 report).

| interval | `.49` HTTP req/s | `.49` UDP packets/s | Victim UDP packets/s |
|---|---|---|---|
| F2, 29 windows | median **92.0**, min 69.0, max 103.5 | median 31.0, max 37.0, 0 >= 200 | median 42.0, max 51.0, 0 >= 200 |
| before F2, 14 windows | 0 | max 2.5 | median 48.0, max 63.0, 0 >= 200 |
| after F2, 14 windows | 0 | max 3.0 | median 48.75, max 62.0, 0 >= 200 |

- By zone (`http_flood`: ESCALATE [45, 78), CONFIRM [78, 98), CLEAR_ATTACK >= 98): 20 F2 windows in CONFIRM,
  7 in CLEAR_ATTACK (98.0-103.5), 2 in ESCALATE (69.0, 74.5). 27 of 29 at or above 78.
- The pause holds: in F2, `.41`-`.48` sent no HTTP request except the API poller (`.45`, median 1.0 req/s). The busy
  addresses (`.41`, `.42`, `.47`) were at a median of 31.75-33.25 req/s before F2 and 33.0-34.25 after it.
- Client CPU (`vmstat`): idle median 1% before F2, **30% in F2**, 1% after F2; run queue median 7.5, 3 and 8 (max 28,
  32, 24); no swap (`swpd` 0), free memory at least 175 MB. After the run: idle 99-100%. With 8 users the client
  is no longer CPU-bound during F2 (f2c: idle 0%, run queue 14).
- The client's VirtualBox log (`E:\client\Logs\VBox.log`, opened 21:09:05Z, NEM execution engine) has 8 lines
  `TM: Giving up catch-up attempt at a 60 ... ns lag` in this VM session, between 21:11:46Z and 21:21:59Z (total
  480 s), and one `Guest seems to be unresponsive` of 10.5 s at 21:19:32Z. None falls inside the run: the closest
  are 48 s before the start (21:15:32.7Z) and 2.3 s after `done` (21:18:22.6Z). The run itself shows no stop: the
  deadlines held to 0.16 s and the Defender, on its own clock, has client traffic in every 2 s window. The previous
  client session (`VBox.log.1`) ended with a lag of 1,148 s at 21:07:58Z, before the VM was powered off and started
  again for f2d. The cause on the host is not known (as for f2b).

**By the rule of amendment (b) item 1, `f2_users` 8 goes into `scenarios/eval-04.json`**: the median, 92.0 req/s,
is in [78, 98). No other parameter changes.

**E1 rewritten and E5 added** (N11), with the values above, as item 4 of amendment (b) said.

**`scenarios/eval-04.json`.** Seed 20261124 (that of the A2 dry runs, so the browsing profiles drawn from it are
those measured: `.41`, `.42`, `.47` busy, `.43` crawler, `.44`, `.46`, `.48` light, `.45` API). `benign`:
1,800 s, generator `realistic`, `realistic` = `{"f2_users": 8, "dns_burst": [2, 5]}`; every other option is the
script's default. Parts (amendment (b) item 3; the background parts are `N`, `N2`-`N6`, which T2 reports together
as `N`):

| part | from-to (s) | what runs |
|---|---|---|
| N | 0-300 | background (browse, monitoring, DNS/NTP) |
| F1 | 300-420 | F1 flash crowd on `.41`-`.48` |
| N2 | 420-480 | background |
| F2 | 480-540 | F2 flash crowd on `.49`, 8 users |
| N3 | 540-660 | background |
| B1 | 660-720 | B1 backup, 6 files, `.50` |
| N4 | 720-840 | background |
| B2 | 840-900 | B2 backup, 12 files, `.50` |
| N5 | 900-1200 | background |
| A | 1200-1740 | attack part A from `.10`, background goes on |
| N6 | 1740-1800 | background |

Part A, the eval-03 scripts and arguments (N5), with at least 70 s after every SSH and HTTP episode:

| at (s) | episode | scheduled end (s) |
|---|---|---|
| 1210 | PORT_SCAN 1-1000, x3 | ~1225 |
| 1230 | SYN_FLOOD port 80, 2,000/s, 20 s | 1250 |
| 1270 | HTTP_FLOOD 200 req/s, keep-alive, 30 s | 1300 |
| 1370 | UDP_FLOOD port 53, 3,000/s, 20 s | 1390 |
| 1400 | ICMP_FLOOD 2,000/s, 20 s | 1420 |
| 1440 | SSH_BRUTEFORCE 4 tasks, 60 s | 1500 |
| 1570 | SSH_BRUTEFORCE 2 tasks, 60 s | 1630 |
| 1700 | HTTP_FLOOD 74 req/s, keep-alive, 20 s | 1720 |

`python -m ptyxiaki.eval.scenario scenarios/eval-04.json eval-04 --dry-run` reads the file, prints the benign
command `realistic.sh --target 192.168.56.20 --duration 1800 --seed 20261124 --f2-users 8 --dns-burst-min 2
--dns-burst-max 5`, the eight episodes and the eleven parts, and writes the manifest of scheduled times.

## Amendment of 2026-11-27 (d): the user's decisions before the tag

Decided by the user on 2026-11-27, after the f2d dry run and the scenario of amendment (c), before the tag and
before any detector ran on any eval-04 record. The user approved the scenario and the part names of amendment (c).

1. **E2 also covers the F2 windows in ESCALATE** (N11): the F2 windows of `.49` that fall in ESCALATE [45, 78) are
   windows where the rules are quiet and the hybrid asks the LLM, as for monitoring and B1. In f2d they were 2 of 29
   (69.0 and 74.5 req/s).

2. **VM memory for A4.** The Victim (2048 MB), the Defender (2048 MB) and the client (768 MB, 2 vCPU) stay as in the
   A2 dry runs, on which `f2_users` 8 was set. **The Attacker goes from 2048 to 1536 MB before A4.** Why: the host
   has 7.9 GB of RAM, and the client stopped for 369 s in f2b with only three VMs running (Defender, Victim, client;
   the Attacker's VirtualBox log has no session after 2026-11-02). A4 runs all four. The Attacker sends only the
   episodes of part A, at the rates their arguments set, so its memory does not touch the benign traffic.
   - A correction of the record, found while checking this: in eval-03 (2026-10-31, capture 16:26-16:41Z) and in A7
     (2026-11-02) the Attacker ran with 2.0 GiB (`RamSize` in its `VBox.log.2` and `VBox.log`), not 1536 MB as
     `experiments/hybrid/a7-runbook.md` (0α) says. The setting Victim 1024 / Attacker 1536 is documented only for
     E7 (2026-10-25, `experiments/llm/e7-live-demo-note.md`, reverted after it). So the Attacker of eval-04 has less
     memory than that of eval-03. This is stated in the summary; no effect is expected.
   - **Check before the capture starts:** the host's free RAM is at least 800 MB with all four VMs on (`FreePhysicalMemory`,
     as in the A7 runbook). If it is lower, the capture does not start; stop and ask.

3. **Technical check of N9: a stop of a VM.** Besides kernel drops, an orchestrator error and a stream that did not
   run, a stop of any of the four VMs during the capture is a technical failure, and one repeat is allowed (as N9
   says). It is read with `scripts/eval/eval04_check.py`, written for this before the tag (tests in
   `tests/test_eval04_check.py`), on the interval of the manifest's parts:
   - a VirtualBox log line `Guest seems to be unresponsive`, or `TM: Not bothering to attempt catching up a N ns
     lag` with N > 2 s, whose stop overlaps the interval (VirtualBox writes such a line when the VM runs again, so a
     line at time t with a lag of L covers [t - L, t]; the 369 s stop of f2b is logged 5 min after the end of its
     scheduled run);
   - or, in the Defender's capture, a gap between windows or a window inside the interval without a record of the
     pool .41-.51 (the monitoring address .51 sends an HTTP check every 2 s for the whole run).

   The lines `TM: Giving up catch-up attempt at a N ns lag` are listed in the check, not counted as a failure. The
   user's first wording was "lag > 2 s in a VBox.log"; before the tag Claude Code pointed out that the client wrote
   eight such lines (60 s each, about one per 72 s) during the f2d session while it ran without a stop: the deadlines
   held to 0.16 s and the Defender had its traffic in every 2 s window. A 30 min capture would then fail on them
   almost surely, the repeat too. The user chose to count only a real stop. On the dry runs the check gives: f2d
   PASS (one `Giving up` line listed, whose 60 s overlaps F2), f2b FAIL on both sides (the 369 s lines; a gap from
   21:29:48Z to 21:33:56Z and two windows without the pool).

## Amendment of 2026-11-30: the user's decisions after A4, before A5

Decided by the user on 2026-11-30, after the A4 capture, its technical check and the labels (note
`experiments/eval04/eval-04-note.md`, histograms in `data/evaluation/README.md`), and **before any detector ran on
any eval-04 record**. Committed before the first A5 run.

1. **Client CPU.** The client VM was CPU-bound for the whole background (`vmstat`: idle median 0-1% in every part
   except F2, 27% there; run queue median 8-9, 41 in F1; no swap). **No repeat**: N9 does not list it, and the
   window check (runbook 3.11) passed. It is written as a limitation in the note and in the summary: the background
   rates of eval-04 are the measured ones, bounded by the client's 2 vCPU (N2).
2. **`EXPECTED_ROWS`.** `detect/llm/offline.py` gets `"eval-04": 10394`, and `tests/test_llm_offline.py`, which pins
   the dict, is updated with it. A technical fix: it is the row-count check of the input, as for eval-03, and changes
   no metric, threshold or order.
3. **The 5 BENIGN windows of `.10` and the 23 records without a part.** The labels do not change.
   - **T1** counts them as eval-03 did. Checked in the code that made the eval-03 summary: T1 (`compare.binary`) is
     over every window of the capture, every source, after the shared evaluation filter. So a BENIGN window of the
     attacker at or after an episode's `t_end` is a BENIGN window (an alert on it is a false positive), and it is
     also listed in the attacker-BENIGN table (T3t). The two that start after a `t_end` (20:08:24, 20:10:32) also
     count as tail FP in T4 if they fire (`ts` in `(t_end, t_end + 60 s]`, `eval/episodes.py`); the three that start
     exactly at a `t_end` (20:03:34, 20:05:02, 20:12:02) do not, by the same rule as in eval-03. The windows outside every part are in T1 (the
     12 of eval-03; `eval/parts.py`: "counted in a note, not in a part row; they stay in T1").
   - **T2**: the row `A-background` holds only the windows of the pool `.41`-`.51` in part A. The 5 BENIGN windows of
     `.10` get a row of their own, and so do the 23 records without a part (the windows 20:13:20 and 20:13:22, after
     N6). As a consequence, the windows of `.20`, `.30` and `.40` in part A are in T1 but in no T2 row; the summary
     states their number.
4. **LLM call cap of the hybrid (N10): 3,000 -> 10,394**, the number of records, so it never cuts. It is a time
   budget, not a parameter of the detector: the prompt (v2 `ecb3d765…`), the zones (`81cb6531…`), the model
   (`gemma3:4b`) and H1b stay frozen. At ~4.4 s per call (eval-03) the run takes about 4-13 hours, so it runs
   overnight with the VMs closed, and resumes (the same command) if it does not finish. The run is
   `python -m ptyxiaki.detect.hybrid run data/evaluation/eval-04.parquet --backend ollama --model gemma3:4b
   --limit 10394`. `--limit` caps the calls of one invocation, and one invocation calls the LLM at most once per
   record (a resume calls only the records still undecided or transient), so it never binds.

## Branch review of 2026-12-01 (A6)

`/code-review` of `fc9bb46..c954481` found 2 important issues and 6 nits. Decided by the user on 2026-12-01: fix 1,
2, 3, 4, 6 and 8, each with a test that fails on the code before it; 5 is a known issue; 7 is a wording fix in
`CLAUDE.md`. None of the fixes changes a reported number: eval-04 is already captured and every run is done. The
summary was rebuilt after the fixes (to a scratch file; the committed one is kept): it is the committed one apart
from the `Generated` line with the code commit, and the rules' p95 time per window (0.054 -> 0.053 ms, wall-clock),
as in the 4A review.

Fixed:

1. `realistic.sh`, `think`: it read `$RANDOM` inside `$(think ...)`, a subshell that bash reseeds from the clock, so
   `--seed` did not reproduce the think times. The caller now draws `$RANDOM` in its own shell and passes it in
   (`test_the_seed_gives_the_same_think_times`: every pause of a user is one of the first values its seed gives).
2. `realistic_helper.py`, `run_api` and `run_tcpcheck`: `if due > clock(): sleep(due - clock())` read the clock
   twice, so a negative sleep could stop the API poller or the port-22 monitor with a `ValueError`. One read now.
   It did not happen in eval-04 (A4 check: `api .45: 1799 requests, 0 failed`, `tcpcheck .51: 180 checks, 0 failed`).
3. `eval/scenario.py`: a `[min, max]` pair with a non-number raised a raw `TypeError` before its validator ran;
   each element is now validated before the comparison, so it is a `ScenarioError`.
4. `eval/scenario.py`, `_number`: `str(1e-05)` is `1e-05`, which the traffic agent's and `realistic.sh`'s `is_num`
   refuse; a value in exponent form is now written in plain decimals. Values already in plain form are unchanged.
6. `scripts/eval/eval04_ml.py`: only `MlError` was caught, so a missing input gave a traceback; it now exits 2 on
   `CompareError`, `OSError` and `ValueError` too (reading `models.json` included).
8. `eval/eval04_summary.py`: E2 counted a window as BENIGN only if its label was the string `BENIGN`; it now uses
   the rule of T4 and `eval.metrics` (a missing or null label is BENIGN). Every eval-04 record has a label.

7. `CLAUDE.md`, roadmap "Cut": "NTP" means NTP time sync between the VMs (one capture point, all timing from the
   Defender clock), not NTP traffic; reworded. The benign NTP polls of N3 are in scope.

Known issues (not fixed):

- **K36 — the seed reproduces the profiles and the order, not the think times, in eval-01, eval-02, eval-03 and
  eval-04.** Every think time of the benign generators was drawn from a `$RANDOM` read inside `$(...)`, which bash
  reseeds from the clock: `scripts/benign/lib_web.sh` (`background.sh`, eval-01/02/03) and `realistic.sh` before fix
  1 (eval-04). So `--seed` reproduces the browsing profiles of eval-04 (`realistic_helper.py plan`) and the order of
  every run (the streams and events at their fixed offsets, the crawler's page order), not the think times. The
  header of `background.sh` and the comment in `lib_web.sh` say the opposite. They are not changed: the captures are
  the record of what ran, and no number depends on reproducing them from the seed.
- **K37 — the part check gives a backup job no length.** In `eval/scenario.py` the B1/B2 events have length 0 in the
  check "starts at its part and ends inside it", while `realistic.sh` lets a backup job run up to 60 s. A part B1 or
  B2 shorter than the job would pass, and the rest of the job would be labelled with the next part. In
  `scenarios/eval-04.json` both parts are 60 s, and B1 ended after 9.2 s, so eval-04 is not affected.

## Security review of 2026-12-01 (A6)

`/security-review` of `fc9bb46..d8b794a` found **no vulnerability** with a confidence of 8 or more. Surfaces checked:

- **Traffic agent, `realistic.sh` branch** (the untrusted input is `SSH_ORIGINAL_COMMAND`): parsed as for the older
  scripts (`set -f`, one line by `read -ra`, no `eval`, `exec "$path" "${args[@]}"`); a closed flag list per script;
  every value matched by an anchored regex (`--target` only `192.168.56.20`, sources only `.41`-`.51`, numbers digits
  only), so no value can start with `-` or carry an option; arithmetic only after `is_int`; no sudo.
- **`realistic.sh`, `lib_deadline.sh`**: every check is repeated before anything is sent (target, pool and distinct
  sources, bounds, streams), then `lab_guard`; `curl` and `scp` get only checked, quoted values (fixed user, fixed
  file names); `kill` only to the process groups the script recorded.
- **`realistic_helper.py`**: `check_source` / `check_target` on every address; no subprocess, shell or
  deserialisation.
- **`scripts/eval/eval04_ml.py`**: through `ml_baseline.load_model`, which hashes the bytes it read and unpickles the
  same bytes only after the frozen-hash check (no TOCTOU).
- **`eval/scenario.py`**: a local, trusted scenario; every value checked before the argv, and again by the agent.
- **Victim services**: dnsmasq `bind-interfaces` on `enp0s8`, `no-resolv` (no open resolver), only `lab.internal`;
  chrony `bindaddress 192.168.56.20`, `allow 192.168.56.0/24`.
- `eval04_check.py`, `make_5d_site.py`, `eval04_summary.py`, `eval/__main__.py`, `detect/llm/offline.py`: local I/O on
  trusted paths only; no hardcoded secret.

Known issue (below the bar, confidence 3/10; decided by the user on 2026-12-01: recorded, not changed for eval-04):

- **K38 — the `ptyxbackup` key has no `command=`.** The Victim's `authorized_keys` line (`docs/lab-setup.md`, Phase 5D)
  is `restrict,from="192.168.56.50" ssh-ed25519 ...`. Whoever holds the client's passphrase-less
  `~/.ssh/ptyxiaki-backup` key can run any command on the Victim as `ptyxbackup`, not only copy the backup files.
  `ptyxbackup` has no privileges (`passwd -l`, no sudo), the traffic agent cannot reach it (the `scp` source, user and
  files are fixed), and it needs the client account first. **Proposed hardening for a future setup:**
  `command="internal-sftp"` in front of the key, so it serves only scp/sftp (modern scp uses SFTP). The Victim and
  `docs/lab-setup.md` are not changed: they are the setup eval-04 ran with.

## Test run on the Defender of 2026-12-02 (A6)

`tests/test_realistic_benign.py` on the Defender (Ubuntu 26.04, run by the user): 87 passed, 1 failed, 0 skipped.
The two POSIX-only tests (`test_the_udp_helper_sends_a_burst_per_line_of_its_fifo`,
`test_the_helper_turns_sigterm_into_a_clean_stop`) passed. The failure was
`test_fmt_us_is_the_utc_time_to_the_millisecond`: `fmt_us` printed `2026-11-26T21:43:50.117431000Z` instead of
`2026-11-26T21:43:50.117Z`. The Defender's `date` is `date (uutils coreutils) 0.8.0`, which ignores the width in
`%3N`.

Fixed: `fmt_us` in `scripts/benign/lib_deadline.sh` no longer calls `date`. Bash's own `printf '%(%FT%T)T'` with
`TZ=UTC0` formats the seconds, and the milliseconds are the first three of the six microsecond digits (truncated,
as GNU `%3N`). The test is unchanged; it fails on the Defender with the old code.
The fix was checked on Windows (Git Bash, bash 5.3: the whole file, 86 passed and 2 skipped) and with a stub `date`
that prints nine decimals as uutils does (old code nine, new code three). **It was not run again on the Defender
(Ubuntu 26.04)**: the user's decision of 2026-12-02.

Known issue (fixed for later runs; eval-04 not affected):

- **K39 — `fmt_us` depended on GNU `date`.** With uutils `date` every stamp of `realistic.sh`'s log (the lines
  `start`, `f1/f2/b1/b2 start|end`, `done`, and each deadline) would have nine decimals. **eval-04 was not affected:
  the client ran Ubuntu 24.04 with GNU `date`.** `experiments/eval04/a4-check/eval-04.orchestrator.log` has 10 stamped
  lines with 13 stamps (3 deadlines included), all with three decimals, none with nine. No code reads these stamps:
  the labels come from the orchestrator's manifest (Python `to_iso`), `eval04_check.py` reads the extractor JSONL and
  the VBox logs, and the summary (`eval04_summary.read_profiles`) reads only the `browse:` lines of that log. Only the
  tests parse them (`_times`, and the F2 deadline test, with `datetime.fromisoformat`). The fix was checked on
  Windows (Git Bash) and with a stub `date` that imitates uutils, not again on the Defender (Ubuntu 26.04).

## Test suite at the merge (2026-12-02)

The whole suite on Windows at the merge into `main`: 1592 passed, 9 skipped, 1 failed.

Known issue (not fixed):

- **K40 — `tests/test_dashboard.py::test_untrusted_text_is_shown_as_plain_text` fails only inside the whole suite on
  Windows.** It passed alone (1 run), and in three runs of `tests/test_dashboard.py` (44 passed each). The dashboard
  code has not changed since Phase 4B. A possible cause is the time limit of Streamlit's `AppTest.run()` under load;
  this was not verified. No Phase 5D code or number depends on it.
