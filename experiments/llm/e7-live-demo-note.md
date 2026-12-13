# Phase 3B E7: live demonstration note (B5), 2026-10-25

**This is a demonstration, not a metric** (spec §E7). It shows that the live LLM path works end to end
on real attacks, and how fast it decides. Detection quality is measured on eval-01/02
(`experiments/evaluation-3b-summary.md`), not here. No real block was made: both detectors ran with
`--mitigate dry-run` (the LLM blocks only in Phase 4).

## Setup

- Defender on `08beae0` (branch `phase-3b-eval`; it has `scenarios/e7-demo.json` and the runbook).
  Kali and Client on main `bf54e96`. The commands are those of `experiments/llm/e7-live-demo-runbook.md` §4.
- Scenario `scenarios/e7-demo.json`: background traffic from the Client `.40` for 240 s (10 web users,
  SSH every 120 s); SSH brute force **t4** (`hydra -t 4`) from `.10` at 30 s for 60 s; HTTP flood from
  `.10` at 150 s for 30 s (200 rps, keep-alive on). Target: the Victim `.20`.
- LLM run, live on `enp0s8`: `--detector llm --llm-model gemma3:4b`, `--mitigate dry-run`,
  `--mac-bindings` (the real MACs of the 4 VMs), `--cooldown 0`. The log shows `prompt v2 ecb3d765b246`
  (the frozen prompt). The model loaded in 17.1 s.
- Rules run: replay of the same capture afterwards with `--pcap-realtime`, the same dry-run,
  bindings and cooldown, without the LLM options.
- RAM (host 8 GB): Victim 1024, Attacker 1536, Defender 2048, Client 768 MB; VS Code closed.
  `Available MBytes` was **1539 MB** before the run, with all 4 VMs up and the model loaded
  (rule ≥ 800 MB, so the Client stayed on). Afterwards Victim and Attacker went back to 2048 MB.
- Capture: tcpdump 118 555 packets, **0 dropped by kernel**. The detector's own socket reports
  `capture_kernel_packets` 118 554, `capture_kernel_drops` 0.
- PCAP (kept on the Defender, not committed):
  `sha256 fac6980d9efa537766229aa322bffdb9ff9d1b4de2f31bf278d5647fe6f4852d  e7-demo.pcap`
- Raw files in `experiments/llm/e7/`: `run_log_{llm,rules}.txt`, `alerts_{llm,rules}.jsonl`,
  `mitigation_{llm,rules}.jsonl`, `e7-demo.manifest.jsonl`, `e7-demo.tcpdump.txt`, `pcap-sha256.txt`.

All times are UTC of 2026-10-25 and come from one clock, the Defender's: the manifest (the
orchestrator runs on the Defender), the window times (packet timestamps of the capture) and the
wall-clock prefix that the timestamp loop puts in front of each LLM alert.

## Timeline

| Event | Attack start (manifest `t_start`) | 1st rules alert (`window_end`) | 1st LLM alert for `.10` (`window_end` → output, wall clock) |
|---|---|---|---|
| SSH_BRUTEFORCE t4 (`t_end` 21:32:36) | 21:31:35 (launch); traffic from ≈ 21:31:45, see below | **21:32:10** (+35 s) | window **21:31:48** (+13 s) → output **21:34:44.7** (+190 s) |
| HTTP_FLOOD (`t_end` 21:34:05) | 21:33:35 | **21:33:38** (+3 s) | **none** |

The `+` values are measured from `t_start`.

**SSH start.** Hydra found an old `./hydra.restore` and waited 10 s before it started. So the
manifest `t_start` (21:31:35) is when the attack was launched, not its first packet. The files
bound the real start: the first `.10` window with SSH evidence is 21:31:46–21:31:48, where the LLM
reports `recent_completed_conns_per_port` 22 = 5. So the first SSH connections were completed by
21:31:48, which agrees with t_start + 10 s ≈ 21:31:45. The files do not give the first SYN itself
(windows of `.10` decided BENIGN are not logged). It can be read from the PCAP on the Defender:

```bash
tcpdump -r ~/captures/e7-demo.pcap -n -tttt -c 1 'src host 192.168.56.10 and tcp dst port 22 and tcp[tcpflags] & tcp-syn != 0'
```

Measured from ≈ 21:31:46 instead of `t_start`, the rules fire ≈ 24 s after the start and the LLM
window is ≈ 2 s after it.

**Rules.** The rules decide when the window closes, so the alert comes at `window_end` (A4 measured
≈ 0 s). The replay ran later, so the rules' `t_alert` wall clock (21:53) is not comparable with the
live run; the rules column is in traffic time only.
- SSH: the first alert is the window that ends at 21:32:10, with 9 completed connections in the
  60 s horizon (`min_attempts` 9). Hydra t4 completes 4–5 connections per round of ≈ 22 s, so the
  threshold is reached in the second round. 10 alerts, windows 21:32:08–21:32:38, all inside the
  episode.
- HTTP flood: the first alert is the first window of the flood (400 requests in 2 s = 200 rps,
  threshold 78 rps). 15 alerts, windows 21:33:36–21:34:06, every window of the flood.

**LLM.** As in A4, the LLM calls SSH brute force on fewer connections than the rule (5 instead of
9), so in traffic time its first `.10` window comes 22 s *earlier* than the rules' window. But the
decision was output at 21:34:44.7: 177 s after that window ended and 128 s after the SSH attack had
ended. It decided 8 windows of `.10` (21:31:46–21:32:12), all SSH_BRUTEFORCE; the later SSH windows
of `.10` were not decided.

The LLM raised **no alert for the HTTP flood**. None of the alerts it made for windows of the flood
(21:33:36–21:34:06) is for `.10`; there are 5, for `.20` and `.40`. The files do not show whether
the flood windows of `.10` were dropped at the full queue or decided BENIGN: drops and BENIGN
decisions are not logged per record. The queue was full long before the flood (161 records dropped
of 294, queue wait p50 208 s), so dropping is the likely cause, but this is not proven.

## LLM summary (end of `run_log_llm.txt`)

| | LLM (gemma3:4b, v2) |
|---|---|
| records (= `records_seen` of the rules replay) | 294 |
| `llm_decisions` | **123** (100 attack, 23 BENIGN) |
| `llm_queue_dropped` | **161** (55 % of the records; a new record is dropped when the queue is full) |
| `llm_skipped_filtered` (whitelisted sources, not queued) | 10 |
| parse failures / transient errors / abandoned / worker errors | 0 / 0 / 0 / 0 |
| queue wait p50 / p95 | **208.0 s / 280.1 s** |
| inference p50 / p95 | **4.4 s / 4.9 s** (4372 / 4945 ms) |
| `alerts_protected` (dropped by the filter, from `.20`) | 4 |
| alerts fired | 96: HTTP_FLOOD 43, SYN_FLOOD 39, SSH_BRUTEFORCE 14 |
| first decision after its `window_end` (wall clock) | 18.3 s (window 21:31:08, output 21:31:26.3) |
| last decision after its `window_end` (wall clock) | 277.6 s (window 21:35:04, output 21:39:41.6) |

Every 2 s window has about three records (`.10`, `.20`, `.40`), and each takes ≈ 4.4 s to decide.
So the model needs ≈ 13 s of work per 2 s of traffic. The queue therefore falls behind from the
first windows, and most records are dropped. gemma3:4b on this host cannot keep up with the live
rate when more than one source is active; A4 (one attacker, a replay of 42 records, no drops) had a
queue wait p50 of 62 s.

## IPs that would have been blocked (dry-run)

| | LLM | rules |
|---|---|---|
| IPs | **2: `.40` and `.10`** | **1: `.10`** |
| `.10` (attacker, MAC `08:00:27:fc:32:05`) | applied 21:34:44.6 (SSH_BRUTEFORCE, window 21:31:46–48) + 7 refreshes | applied (SSH_BRUTEFORCE, window 21:32:08–10) + 24 refreshes |
| `.40` (Client, MAC `08:00:27:b7:b5:7f`) | applied **21:31:26.2** (SSH_BRUTEFORCE, window 21:31:06–08) + 48 refreshes | — |
| `.20` (Victim, protected) | 39 refused by the never-block guard (`ipmac: null`) | — |
| summary | requested 96, applied 2, refreshed 55, refused 39 | requested 25, applied 1, refreshed 24, refused 0 |

The second IP of the LLM is the Client `.40`, the source of the benign background traffic: the
blocks name `192.168.56.40` with MAC `08:00:27:b7:b5:7f`, and that binding was `verified` in every
block event. It was also the LLM's *first* block of the run: at 21:31:26, from the first window
it decided (21:31:06–08), 9 s before the SSH attack was launched. Every block event of both detectors
has `ipmac: verified`; there were 4 bindings and 0 conflicts.

## False positives per source

| Source | Role | LLM alerts | rules alerts |
|---|---|---|---|
| `.10` | attacker | 8 SSH_BRUTEFORCE, all inside the SSH episode: **0 FP** | 10 SSH_BRUTEFORCE + 15 HTTP_FLOOD, all inside the episodes: **0 FP** |
| `.40` | Client (benign) | **49 FP**: 43 HTTP_FLOOD, 6 SSH_BRUTEFORCE | **0** |
| `.20` | Victim (replies) | **39 FP** SYN_FLOOD (refused by the guard) + 4 dropped by the filter | **0** fired; 121 PORT_SCAN dropped by the filter as protected-host replies |

- `.40` HTTP_FLOOD: the benign web users make 64–96 requests per 2 s window (≈ 32–48 rps), below the
  rule threshold (78 rps). The model calls it "a request flood". The SSH_BRUTEFORCE on `.40` is the
  benign SSH session every 120 s plus the web connections (e.g. "recent_completed_conns_per_port 22 is
  3 and 80 is 630").
- `.20` SYN_FLOOD: the Victim's replies (SYN/ACK) read as many SYNs. The filter does not drop
  SYN_FLOOD from the protected host (3A D10 drops only port_scan/icmp_flood from it), so these alerts
  are fired and only the never-block guard stops the block.
- In the dry-run, the LLM would have blocked the benign Client for 300 s from 21:31:26 and kept
  refreshing the block until the end. This is the live view of the high FP rate on benign traffic
  measured offline in 3B, and the reason why the LLM does not block alone (Phase 4 hybrid).

## Deviations from the runbook

1. **SSH start 10 s late.** Hydra waited 10 s on an old `./hydra.restore`, so the real start is
   ≈ 21:31:45 and not the manifest `t_start` 21:31:35 (see "SSH start"). The attack still ran inside
   its episode (last rules alert window 21:32:36–38, `t_end` 21:32:36).
2. **The benign generator did not end by itself.** The orchestrator printed "benign generator did
   not finish in time; terminating it". The files show `.40` traffic up to the window
   21:34:58–21:35:00 (planned end 21:35:05), so the background covered both attacks.
3. **No mid-run RAM measurement** (runbook §1δ). Only the value before the run (1539 MB) exists.

Nothing else changed: prompt, thresholds, labels and filter are those of 3B (E8), the Client was on,
and no real block was made.

Thesis figure 10 is `docs/figures/e7-timeline.png`.
