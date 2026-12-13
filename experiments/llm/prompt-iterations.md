# Prompt iterations, Phase 3A (prompt v1 to v2)

Calibration data only. Every number here comes from 50 calibration records, never from eval-01/02.
The numbers come from `python scripts/eval/smoke_report.py FILE` on the predictions files listed below.

## Protocol (decided 2026-10-19)

- Only `gemma3:4b` was tuned. `gemma3:1b` was only run with the final v2, for the record.
- Tuning used **sample A** only: `samples/smoke-A.txt`, the 50 records of the A3 smoke
  (`smoke --n 50 --seed 20261018`, prompt v1), sent in the same order every round.
- The budget was three rounds on sample A. After the third round, the best round became v2.
- v2 was checked once on **sample B**: `samples/smoke-B.txt`, 50 other records
  (`--seed 20261019 --exclude-sample smoke-A.txt`). Sample B does not overlap sample A or the
  v2 few-shot examples. The prompt was not changed after the sample B run.
- Fixed settings: Ollama 0.40.6 on the Windows host, `temperature` 0, `seed` 42, `num_ctx` 8192,
  `num_predict` 96 (v1 used 64; spec amendment 19).

## How to read the columns

The calibration records have no per-window label, so the "true" label is a heuristic
(`smoke_report.true_label`). The attacker .10 gets the label of its run. The Victim .20, and every
record of a benign run, get BENIGN. These columns are sanity checks of a prompt, not metrics.

- **correct**: rows where the raw prediction equals the heuristic label (BENIGN for .20).
- **.20 FP after filter**: Victim windows that still raise an alert after the D10 `AlertFilter`.
  The filter drops only `port_scan` and `icmp_flood` alerts from the protected host.
- **benign .10 FP**: windows of benign runs that the model calls an attack. The filter does
  not touch .10, so raw and filtered are the same.
- **attacks correct**: attacker windows of attack runs with the run's label.
- **p50**: warm latency in ms. The first call of each run is left out.

## gemma3:4b

| round | sample | prompt_hash | correct | .20 FP after filter | benign .10 FP | attacks correct | parse_ok | p50 ms | file |
|---|---|---|---|---|---|---|---|---|---|
| v1 | A | `7ddfd51f0c5a` | 11/50 | 18/25 | 14/16 | 4/9 | 49/50 | 4446 | `smoke.ollama.gemma3-4b` |
| v2 r1 | A | `ecb3d765b246` | 18/50 | 10/25 | 8/16 | 6/9 | 50/50 | 4251 | `v2/r1.A.ollama.gemma3-4b` |
| v2 r2 | A | `70c47a5eada3` | 15/50 | 15/25 | 13/16 | 6/9 | 50/50 | 4223 | `v2/r2.A.ollama.gemma3-4b` |
| v2 r3 | A | `817a959ea72d` | 19/50 | 17/25 | 9/16 | 6/9 | 50/50 | 4464 | `v2/r3.A.ollama.gemma3-4b` |
| **v2 = r1** | **B** | `ecb3d765b246` | **25/50** | **8/24** | **4/12** | **12/14** | 50/50 | 4093 | `v2/final.B.ollama.gemma3-4b` |

Sample B has a different mix from sample A: 24 Victim windows, 12 benign .10 windows and
14 attack windows, against 25, 16 and 9 in A.

After the filter, more rows are correct, because a dropped Victim alert counts as BENIGN:
v1 13, r1 29, r2 19, r3 21, B 36.

The one v1 parse failure is a truncation: one answer used all 64 tokens (`done_reason: length`),
which led to `num_predict` 96.

### What each round changed, and why v2 is round 1

- **r1** (`edb0542`): the glossary says `syn_count` includes SYN-ACK replies, so a server that
  answers its clients has a high `syn_count` with `new_conns` at zero, and a server's replies are
  not an attack. SYN_FLOOD is defined by many `new_conns` with almost no completed connections.
  A second BENIGN example comes from `2c1/benign_web_busy.jsonl` (spec D8, amended 2026-10-19).
- **r2** (`77f3388`): PORT_SCAN is defined by `new_conns` to many destination ports. SYN_FLOOD is
  judged from `new_conns` only. The `unique_ports` line says a server's replies go to its
  clients' source ports. The result was worse: 15 of 25 Victim windows became SYN_FLOOD, and the
  reasons repeated the prompt's own "SYNs without ACK" words.
- **r3** (`cbc03a9`): the SYN_FLOOD text and the PORT_SCAN / SYN_FLOOD example reasons cite
  `new_conns` and `completed_conns_per_port` instead of "SYN without ACK". The Victim was still
  called SYN_FLOOD in 16 of 25 windows.
- **v2 = r1** (`731a5c9`): rounds 2 and 3 were reverted. On sample A, round 1 had the fewest
  false alarms on BENIGN windows after the filter (18, against 28 and 26), and the fewest
  benign .10 FPs. Round 3 has one more raw correct row (19 against 18), but it has 7 more Victim
  FPs after the filter.

## gemma3:1b (run only, not tuned)

| prompt | sample | prompt_hash | correct | .20 FP after filter | benign .10 FP | attacks correct | parse_ok | p50 ms | file |
|---|---|---|---|---|---|---|---|---|---|
| v1 | A | `7ddfd51f0c5a` | 18/50 | 11/25 | 13/16 | 1/9 | 50/50 | 2012 | `smoke.ollama.gemma3-1b` |
| v2 | A | `ecb3d765b246` | 12/50 | 19/25 | 11/16 | 1/9 | 50/50 | 2015 | `v2/final.A.ollama.gemma3-1b` |
| v2 | B | `ecb3d765b246` | 8/50 | 18/24 | 12/12 | 2/14 | 50/50 | 1993 | `v2/final.B.ollama.gemma3-1b` |

gemma3:1b is about twice as fast as gemma3:4b, but it finds almost none of the attacks. With
v2 it calls most windows HTTP_FLOOD or SSH_BRUTEFORCE.

### The gemma3:1b Ollama failure on 2026-10-19

In the first `final.B` run, 49 of 50 gemma3:1b calls came back with HTTP 200 and an empty or cut
message, with no `eval_count`, `done_reason` or durations. 48 of these bodies were byte-identical
(`raw_sha256` `c48a0716…`). `final.A` had one such row. The code at that time scored them as
fail-open BENIGN with `parse: empty answer`.

The Ollama server log (`%LOCALAPPDATA%\Ollama\server.log`) shows the cause. 262 times, between
21:29 and 21:44 local time, the runner logged this error:

    got exception: Unexpected empty grammar stack after accepting piece: <unused41> (47)

Each one came right after the runner restored a context checkpoint of the prompt cache (gemma3
sliding-window attention, `n_swa = 512`). The model then sampled a token that cannot occur in
JSON, the JSON-schema grammar rejected it, and Ollama sent an empty answer. The failure depends on
the state of the cache, not on the record: the same records passed when they were sent again later.

Fix (`2d6f614`): the Ollama backend treats an answer without `eval_count` or `done_reason` as
`incomplete_response`. It retries the call, like a 5xx answer. If the error persists, the row is
a `transient_error` row: offline it is retried on resume and never scored, live it fails open.
Older rows with null counts are read as transient too (`offline.is_transient`).

The resume with the fix ran twice:

1. First resume: 22 of 49 decided. 27 stayed transient after 2 retries each, with the same
   grammar error in the log.
2. Second resume: the last 27 were decided, with no new grammar error.

`final.A` needed one resume for its one row. Both files now have 50/50 decided rows; the table
above is from them. gemma3:4b never had this failure (0 rows with null counts in any 4b file).
