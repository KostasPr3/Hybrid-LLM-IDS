# Phase 3A A4: live replay with the LLM detector (2026-10-19)

**This is calibration data, not a metric.** The capture is `ssh_bruteforce_t4` from the 2C.1
calibration set: the rule thresholds were tuned on it, and the prompt's few-shot examples come from
the same set. The numbers show that the live path works, and how fast it is. They do not measure
detection quality; that is Phase 3B, on eval-01/02.

## Setup

- Defender on `e670702` (branch `phase-3a-llm`). NAT was off, so the Defender had no default route.
  Ollama 0.40.6 runs on the Windows host and listens only on `192.168.56.1:11434` (checked with
  `netstat`).
- Input: `~/captures/ssh_bruteforce_t4.pcap`, replayed with `--pcap-realtime` (spec amendment 25).
  It has 42 records: 21 windows, each with one record for the attacker .10 and one for the
  Victim .20.
- Both runs use `--mitigate dry-run`, `--mac-bindings data/lab/mac-bindings.json` and
  `--cooldown 0`. The bindings file has the real MACs of the 4 VMs; it was created on the
  Defender for this run.
- LLM run: `--detector llm --llm-model gemma3:4b --prompt-version v2`. The log shows
  `prompt v2 ecb3d765b246`, the frozen prompt (A6). The model loaded in 25.6 s.
- Rules run: the same command without the `--detector llm` options.
- Raw files are in `experiments/llm/a4/`: `run_log_a4_{llm,rules}.txt`,
  `alerts_a4_{llm,rules}.jsonl` and `mitigation_a4_{llm,rules}.jsonl`.

## Summary

| | rules | LLM (gemma3:4b, v2) |
|---|---|---|
| records | 42 | 42 decisions |
| attack decisions (before the filter) | 13 | 36 (20 from .10, 16 from .20) |
| parse failures / transient / dropped / abandoned | n/a | 0 / 0 / 0 / 0 |
| `alerts_protected` (PORT_SCAN from .20, dropped) | 0 | 15 |
| alerts fired | 13 (SSH_BRUTEFORCE) | 21 (SSH_BRUTEFORCE 20 from .10, SYN_FLOOD 1 from .20) |
| blocks applied / refreshed / refused | 1 / 12 / 0 | 1 / 19 / 1 (.20, never-block guard) |
| `ipmac` | 4 bindings, 0 conflicts, blocks `verified` | 4 bindings, 0 conflicts, blocks `verified` |
| inference p50 / p95 | n/a | 4058 / 4569 ms |
| queue wait p50 / p95 | n/a | 62.2 / 117.7 s |
| first window called SSH_BRUTEFORCE (`window_end`) | 20:27:48 | **20:27:24** |
| decision after that `window_end` (wall clock) | ≈ 0 s | ≈ 4 s |
| decision after the last `window_end` (wall clock) | ≈ 0 s | ≈ 113 s |

The timestamps are traffic time of 2026-10-04 (UTC). The first record of the capture opens at
20:27:12.

## Time to the first SSH_BRUTEFORCE

- **LLM:** the first SSH_BRUTEFORCE is the window that ends at 20:27:24. That is the second window
  of .10, 12 s after the capture starts. The model's reason was
  "recent_completed_conns_per_port 22 is 5: repeated SSH logins". The rule needs 9 completed
  connections (`min_attempts` 9), so the LLM fires on fewer.
- **Rules:** the first alert is the window that ends at 20:27:48, 36 s after the capture starts,
  with 9 attempts in the horizon. So in traffic time, the LLM's first decision came 24 s earlier.

### How the wall-clock delay was measured

The run logs have no timestamps. The only wall-clock times are `t_alert` in the mitigation logs,
and those exist only for alerts that reached the firewall. With `--pcap-realtime`, a record is
released at `start + (window_end − 20:27:12)`, but `start` itself is not logged.

- **Rules:** consecutive `t_alert` values are exactly 2.000 s apart, the same as their `window_end`
  values. So each rule alert comes out at its record's release time, plus milliseconds.
  - In the replay the delay is ≈ 0 s.
  - Live, the window is sealed a little after `window_end` (0.65–0.81 s in the Phase 2A.1 runs),
    and the replay leaves that out.
- **LLM, first SSH alert:** this is an estimate.
  - Records 1 and 2 are released 2 s after the start (window 20:27:12–14).
  - The next records come 10 s later, because 20:27:14–22 has no traffic.
  - So both earlier records were decided (2 × ~4.1 s) before the 20:27:24 record arrived. That
    record found an empty queue, and its decision took one inference, ≈ 4 s
    (p50 4.06 s, p95 4.57 s).
- **LLM, later alerts:** taking that first alert as the anchor, the last alert (window ending
  20:28:16) came ≈ 113 s after its `window_end`. This agrees with the queue wait p95 of 117.7 s.

## What it shows

1. **The live path works end to end.**
   - The frozen prompt was loaded.
   - No record failed, was dropped or was abandoned.
   - Alerts went through the same `AlertFilter` as the rules: 15 PORT_SCAN alerts from the Victim
     were dropped as reply traffic.
   - The one SYN_FLOOD from .20 passed the filter, as spec D10 requires. The never-block guard then
     refused to block it.
   - Every block on .10 was IP-to-MAC `verified`.
2. **gemma3:4b cannot keep up with the live rate.**
   - Records arrive at about 1 per second (2 per 2 s window).
   - One decision takes about 4.1 s, so about 0.24 records/s are decided.
   - The queue only grows while traffic lasts. The 64-slot queue did not overflow here, because the
     whole capture is only 42 records.
   - On a longer attack the queue fills, and then new records are dropped (`llm_queue_dropped`).
   - By the end of this replay, decisions were ≈ 2 minutes behind the traffic.
3. **Early first detection, then high lag.** On this capture the LLM's first SSH_BRUTEFORCE came
   24 s earlier in traffic time than the rules', about 20 s earlier in wall time. After that, its
   decisions fall behind the traffic.
4. **The LLM calls the Victim an attack.** It called 16 of 21 Victim windows an attack:
   - 15 PORT_SCAN alerts, dropped by the filter;
   - 1 SYN_FLOOD, which passed the filter.

   The rules called none.
