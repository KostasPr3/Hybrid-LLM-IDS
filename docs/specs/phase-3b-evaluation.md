# Phase 3B — Evaluation of the LLM detector against rules and Suricata

Status: **v1 APPROVED by the user 2026-10-20 (16:12)** (written while the first offline runs are in progress,
before any metric is computed). After approval it moves to `docs/specs/phase-3b-evaluation.md`.
Base: main `bf54e96` (Phase 3A merged). Prompt **v2 frozen**, `prompt_hash ecb3d765…`.

Purpose: answer RQ1 (rules vs LLM), RQ3 (local small vs cloud large LLM) and the Suricata comparison
on the **independent evaluation set** (eval-01, eval-02). Everything below is fixed **before** looking
at results (pre-registration). After results are seen, nothing here changes except to complete an
incomplete run.

## E1 — Detectors and runs

| Detector | How | Output |
|---|---|---|
| Rules (baseline) | `eval.rule_baseline.run_rules` (cooldown 0, min_conf 0.5, whitelist {.1, .30}, protected {.20}) | existing 2D reports + episode table |
| gemma3:4b | offline, Ollama, v2, temperature 0, seed 42, num_ctx 8192, num_predict 96 | `experiments/llm/eval/eval-0N.ollama.gemma3-4b.predictions.jsonl` |
| gemma3:1b | same | `…gemma3-1b…` |
| Gemini 3.8 Flash | offline from Windows, v2, thinking `low` (the accepted minimum), **one run only**, after the Ollama runs are complete and checked | `…gemini-3.8-flash…` |
| Suricata | `suricata -r` on `eval-0N.pcap` (E5) | `experiments/suricata/eval-0N/eve.json` |

Order: 4b → 1b → Gemini → Suricata. Runs execute outside the Claude Code process
(`scripts/eval/run_llm_eval.sh`, own terminal), resumable.

## E2 — A run is complete only if

- every record of the input has a row (eval-01: 1021, eval-02: 1015), including `skipped_filtered` rows;
- `transient_error == 0` and (Gemini) `http_400 == 0` in the final file (K3 of the 3A known issues);
- header: `prompt_hash = ecb3d765…`, input SHA-256 = the labelled file / Parquet of that capture, the
  same options on every resume;
- the predictions file is committed with its header.
An incomplete run is completed with resume; it is never reported as a result.

## E3 — Metrics (same for every detector)

Headline = **after the shared evaluation filter** (D10 of 3A). Also reported, next to it: unfiltered.

1. Multiclass, 7 labels: confusion matrix, per-class P/R/F1 (scikit-learn, `zero_division=nan` →
   "n/a"), accuracy (secondary only, because ~93% of windows are BENIGN).
2. **Binary (attack vs BENIGN):** P/R/F1, **FPR**. This is the common ground with Suricata.
3. **FPR per source:** client .40 (pure benign traffic), Victim .20 (server replies), attacker .10
   outside episodes. Counts **and** rates (e.g. 3/452).
4. **Macro-F1 over the 6 attack classes** (one number per detector and capture).
5. **Episode table (D11 of 3A):** per episode `ttd_s`, `windows_before_first`, `recall_e`, `tail_fp`;
   per attack type the median `ttd_s`, misses, summed `tail_fp`. SSH_BRUTEFORCE is the main RQ1 point.
6. **Uncertainty:** 95% Wilson interval for every recall and FPR (small counts: PORT_SCAN has 5
   windows in total). Always print the counts next to the rates.
7. **Cost/latency (RQ3):** per detector inference p50/p95 (ms), mean prompt / output (/ thought)
   tokens, total run time, Gemini cost from `usageMetadata` at the price in force on the run date.
8. eval-01 and eval-02 are reported **separately** and as a pooled sum of counts (not an average of rates).

## E4 — Comparison tables (the deliverable of 3B)

- T1: binary P/R/F1/FPR — rules, 4b, 1b, Gemini, Suricata × eval-01, eval-02, pooled.
- T2: per-class recall (+ counts) — rules, 4b, 1b, Gemini.
- T3: FPR per source — all detectors.
- T4: episode table, SSH and HTTP rows first — rules, 4b, 1b, Gemini.
- T5: latency/cost — 4b, 1b, Gemini (rules: ms).
Script: `python -m ptyxiaki.eval compare …` (or an extension of `report`) writes
`experiments/evaluation-3b-summary.md`; every number in the thesis comes from that file.

**Addition to E3/E4, 2026-10-21 (presentation only; fixed before `compare` was run on the evaluation
runs, so before any metric was seen).** The only thing known at that point was the operational count
from the E2 check (Gemini: 76 + 85 parse failures, all `finishReason MAX_TOKENS`; the Ollama runs: 0).
No metric, label or detector setting changes; only how parse failures are shown:
- T1 (and T1u) and T5 get a column "parse failures" for every LLM: the count, its % of the decided
  rows, and the cause (the row's `error`, with Gemini `finishReason` / Ollama `done_reason`, e.g.
  `truncated/MAX_TOKENS 76`). Rules and Suricata: "–".
- A line under T1: "Parse failures count as BENIGN (fail-open, 3A D4); see the parse-failure table for
  their effect."
- A separate small table (T1p), per LLM and scope (eval-01, eval-02, pooled), per source (client .40,
  Victim .20, attacker .10): of the parse failures, how many had true label BENIGN (fail-open scored
  them "correct" by chance, as TN) and how many were an attack window (an attack lost, scored as FN),
  with the attack classes lost.

## E5 — Suricata (offline, same PCAPs)

- Version recorded (`suricata -V`). Ruleset: **ET Open**, downloaded once with `suricata-update`
  (NAT on, before the run); ruleset date/version and SHA-256 of the rules file recorded. Default
  `suricata.yaml` with `HOME_NET = [192.168.56.0/24]`; no rule is added, removed or tuned
  (same principle as D7 of 2D: no tuning on the evaluation set).
- Run: `suricata -r eval-0N.pcap -l experiments/suricata/eval-0N/ -k none`; PCAP SHA-256 checked first.
- **Mapping alert → window:** an alert counts for the window with the alert's `src_ip` that contains
  the alert `timestamp` (same 2.0 s grid as the extractor). Several alerts in one window → one
  attack prediction.
- **Mapping signature → class** (fixed now, by keywords in `alert.signature`/`category`):
  "SCAN" + port/nmap → PORT_SCAN · "SYN" flood → SYN_FLOOD · "UDP" flood → UDP_FLOOD · "ICMP" flood/ping
  sweep → ICMP_FLOOD · "HTTP"/"web" flood/DoS → HTTP_FLOOD · "SSH" brute/scan → SSH_BRUTEFORCE; any other
  alert → `ATTACK_OTHER` (counts as attack in binary metrics, never as a correct class). The final
  table of signatures seen and their mapping is published in the report.
- Same evaluation filter as all detectors. Binary metrics are the headline for Suricata; multiclass
  only where the mapping applies. Expected (and acceptable) result: few or no alerts for floods and
  brute force with default ET rules — that is the finding, not a failure.

## E6 — Explainability (LLM `reason` field)

- Sample per LLM run (4b and Gemini; 1b optional): **all FP and FN** (capped at 40, seeded random
  if more) + **30 seeded random TP**. Seed 20261020.
- Automatic check: every number in `reason` is compared with the record's feature values
  (exact or rounded); every field name in `reason` must exist in the record. Output: % of reasons with
  a wrong number / wrong field.
- Manual rubric (scored by the student, blind to the true label where possible, then checked):
  **C** correct — cites the fields that support the label with the right values · **P** partial —
  right label/direction but incomplete or vague · **H** hallucinated/wrong — cites values or fields
  not in the record, or reasoning that contradicts the record.
- Report: counts C/P/H per detector and per outcome (TP/FP/FN), with 3–5 quoted examples.

**E6 details, 2026-10-24 (approved by the user; written before the automatic check was run and before any
rating).** The rating guide is `docs/specs/e6-rating-guide.md` (committed 5ed7b36, before this section). Code:
`src/ptyxiaki/eval/explain.py`.

- *Runs.* gemma3:4b and Gemini 3.8 Flash, the pre-registered runs of E1
  (`eval-0N.ollama.gemma3-4b…`, `eval-0N.gemini.gemini-3.8-flash.predictions.jsonl`), both captures. The post-hoc
  `maxtok2048` re-run is not used. gemma3:1b is left out (optional above).
- *Outcome* of a window: the binary convention of `compare` on the headline (filtered) predictions: TP = attack
  window predicted as any attack class, FP = BENIGN window predicted as an attack, FN = attack window predicted
  BENIGN. The sheet shows the model's own `label_pred` (before the filter), because that is the label its reason
  argues for.
- *Parse failures* have no reason. They are left out of the sample and of the automatic check, and counted
  separately per outcome (known from E2: Gemini 161, gemma3:4b 0).
- *Sample*, per model: all FP and all FN, each outcome capped at 40 separately (the cap is read per outcome, so
  that the per-outcome report keeps the rare FN), plus 30 TP. Candidates are sorted by (capture, ts, window_end,
  src_ip); one `random.Random(20261020)` draws, in the order 4b FP, 4b FN, 4b TP, Gemini FP, Gemini FN, Gemini
  TP, with `rng.sample` where an outcome has more rows than its cap. The rating sheet holds both models' samples,
  shuffled with a fresh `random.Random(20261020)`; ids R001… follow the shuffled order.
- *Blinding.* The sheet `experiments/explainability/rating-sheet.xlsx` shows only id, the record's features (no
  IP, no time, no label), the model's label, the reason, a grade (dropdown Σ/Μ/Ε) and a comment. The key (id →
  model, capture, window, true label, outcome, automatic-check flags) is `experiments/explainability/key.csv`,
  and the automatic check of all reasons is `experiments/explainability/auto-check.csv`; neither is opened
  before the rating is finished.
- *Automatic check, scope:* every decided row with a parsed, non-empty reason of the two runs (all outcomes,
  TN included), not only the sample. Two flags per reason: **wrong field**, **wrong number**.
- *Field names.* A field reference is a token of letters/digits with at least one underscore
  (`[A-Za-z][A-Za-z0-9]*(_[A-Za-z0-9]+)+`), compared in lower case. A class name (`SYN_FLOOD`, `port_scan`, …) is
  not a field. A token is a known field if it is one of the 16 feature names of `schema.KNOWN_FEATURES`, or one
  of the per-port names without `_per_port` (`completed_conns`, `recent_new_conns`, `recent_completed_conns`;
  `new_conns` is a feature already). Any other such token is a **wrong field**. Words without an underscore
  ("SYN", "packets") are never read as fields.
- *Numbers.* A number is a run of digits with an optional decimal part, not inside a word (`gemma3`) and not
  glued to a letter before it; a thousands form `1,234` is one number. A dotted quad (`192.168.56.10`) is one
  number and always wrong (the model never sees an address). `P:C` (also `"P": C`) is a port-count pair.
  - *Bound* number: it follows a field name with only a connector between them (`=`, `:`, `(`, "is", "of",
    "at", "was", "equals", optionally an approximation or comparison word below), or it comes right before a
    field name with only spaces between (`60 new_conns`). A bound number is checked against that field only:
    a scalar against its value; a per-port field (or its short name) against any port, any count, or the sum
    of the counts; `tcp`/`udp`/`icmp` next to a number in the same way against that protocol's count (a percentage
    also against its share of `packet_count`). A pair bound
    to a per-port field must be a port of that dict with that count; a pair right after a bound pair
    (`80:59, 22:1`) is bound to the same field.
  - *Unbound* number: checked against the pool of the record: every scalar value, every port and count of the
    per-port dicts, each dict's sum, the protocol counts. An unbound pair must match a port and count in any
    per-port dict. A percentage `n%` also matches if n/100 matches a pool value, `syn_ack_ratio`, or a
    protocol's share of `packet_count`.
- *Rounding tolerance.* A written number n matches a value v if: they are equal; or v rounded or truncated to
  the decimals written in n gives n (`0.077` and `0.07` for 0.0769, `185` for 185.0); or n is an integer ending
  in zeros and v rounded to 10^k gives n, for a k that leaves n at least two significant figures (`450` for 448,
  not `500`; `1000` for 1001; `100` never matches 59); or n follows an approximation word
  (`~`, `≈`, about, around, approximately, roughly, nearly, almost) and |n − v| ≤ 5 % of v. After a comparison
  word, the claim is checked as a bound: `>`, `≥`, over, above, more than, exceeding, at least → v ≥ n (with
  the same rounding); `<`, `≤`, under, below, less than, fewer than, at most → v ≤ n.
- *Constants that are never a wrong number* when unbound: 2 (the window, also `2s`, `2 s`), 60 (the horizon),
  and the ports 22 and 80 (named in the prompt). Bound to a field, they are checked like any number
  (`syn_count 60` with syn_count 3 is wrong).
- *Truncated reasons.* When `reason_truncated` is set, a number that touches the end of the cut text is not
  checked (it may be cut, e.g. `30` from `307`).
- *Tightened while writing the code, before the check was run on any reason (2026-10-24):* the two-significant-
  figure limit of the rounding rule above (the first draft let `100` match 59), and the protocol share for a
  percentage next to `tcp`/`udp`/`icmp`. Unit tests: `tests/test_eval_explain.py`.
- *Corrections after the first run of the check (2026-10-24, during its validation, before any number of it was
  reported or any rating):* the first run over 3737 reasons flagged 3. One was a checker bug against the rule
  above: `completed_conns 0` with an empty dict was flagged, because the sum of an empty dict was left out (it is
  0). A look at the unbound numbers found one form the rules missed: "`<per-port field>` [for/on/to] [port] P is
  C" (`recent_completed_conns_per_port 22 is 2485`), where C was read as an unbound number and matched the count
  of another port. That form is now a port-count pair bound to the field (chained with "and" or a comma, like
  `P:C`); 6 reasons had it with a wrong count. Nothing else changes. The same look found no constant hiding an
  error (every "80 ports" or "60 ports" matched `unique_ports`).
- *User review of the 8 flagged reasons (2026-10-24):* the six "`22 is C`" reasons are wrong numbers, as
  flagged (the count of port 80 given to port 22). The two `syn_ack` reasons are **not** errors: "syn_ack" is a
  correct description of `syn_count`, whose glossary in the prompt says it includes the SYN-ACK replies. Decision:
  `syn_ack` is a known field name, an alias of `syn_count`; a number bound to it is checked against `syn_count`.
  With it, 6 of 3737 reasons are flagged. The rating sheet gets a tab "Πεδία" with the prompt's field glossary,
  verbatim (`field_glossary`, from `prompts/v2.txt`); the rating rows do not change.
- *Output:* per reason the two flags and what triggered them; per model and outcome the % of reasons with a
  wrong number, a wrong field, and either. The checker is validated before its numbers are reported: 10 flagged
  reasons from outside the rating sample are read by the user against their records.
- *Rating rule clarified during the rating (2026-10-24, the user):* at row R016 the rule for H (Ε) was made
  precise: H only when the record contradicts the explanation, not because the model calls a true value "many"
  (or "high"). The rater re-checked R001–R015 under that rule before going on. This departs from rule 6 of the
  guide ("do not go back to change old grades"); the departure is limited to R001–R015 and was made blind, before
  the key was opened. The grades were committed as final in `e283ec6`, before the key was opened.
- *Report (B4), fixed before the grades were joined to the key:*
  - Grades: C/P/H counts per model and outcome (TP/FP/FN), and per model over its whole sample, each share with
    its 95% Wilson interval. The per-model row is the sample's mix (FP capped at 40, TP 30), not an estimate for
    all the model's reasons.
  - Comments: counted after trimming spaces and a final full stop and folding case; each distinct comment with
    its count, and the grades, models and outcomes of its rows.
  - Automatic check next to it: per model and outcome (TP/FP/FN/TN) the reasons checked, % with a wrong number,
    a wrong field, either (Wilson), and the parse failures (no reason); and, in the rating sample, how many rows
    of each grade the check flagged.
  - Examples: 5 rows quoted verbatim (record, model label, reason, grade, comment, with model, outcome and true
    label), drawn with `random.Random(20261020)` from rows in id order: one H and one P per model (gemma3:4b
    first; skipped where the cell is empty), then one C from the whole sample.
  - Written by `python -m ptyxiaki.eval.explain report` into `evaluation-3b-summary.md` as the section "E6".

## E7 — Live demonstration (not a metric)

- 1–2 real attacks from Kali (SSH brute force t4, HTTP flood) against the Victim, with background
  client traffic on, detector `--detector llm` gemma3:4b, `--mitigate dry-run`, `--mac-bindings`,
  capture recorded in parallel. Reported: attack start (manifest), first LLM decision, queue wait
  p50/p95, drops. Rules run on the same capture afterwards (replay) for the side-by-side timeline.
- No real block from the LLM in Phase 3 (Phase 4 hybrid).
- Run 2026-10-25 (Defender on `08beae0`, runbook `experiments/llm/e7-live-demo-runbook.md`): note
  `experiments/llm/e7-live-demo-note.md` (B5), raw files in `experiments/llm/e7/`, summary section "E7" (v1.2).

## E8 — Not allowed in 3B

Changing the prompt, the few-shot set, the rules' thresholds, the labels, the filter or the Suricata
rules; re-running a completed run with other settings after seeing its results; reporting numbers from
calibration data as evaluation results.

**Deviation from E8, post-hoc, approved by the user 2026-10-21.** After the results were seen, the 161
Gemini rows that failed with `finishReason MAX_TOKENS` at `max_output_tokens 512` (eval-01: 76,
eval-02: 85) are re-run once with `max_output_tokens 2048`; prompt (`ecb3d765…`), thinking (`low`),
temperature 0 and seed 42 stay the same. Only these rows: every other decided row ended with `STOP`
below the cap (at most 493 of 512 tokens), so the cap did not bind them.
- Input: `data/evaluation/maxtok2048-eval-0N.jsonl`, the failed rows' records taken unchanged from
  `eval-0N.parquet` by `scripts/eval/make_maxtok_subset.py` (deterministic).
- Output: `experiments/llm/eval/eval-0N.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl`, complete
  by the E2 rules applied to the subset (161/161 rows, `transient_error` 0, `http_400` 0, committed).
- A sensitivity analysis only: the headline tables T1–T5 stay those of the original run. The result
  is reported in a separate table marked "post-hoc, deviation from E8": the original Gemini metrics
  next to the same metrics with these rows replaced. A row that hits 2048 too stays a parse failure.
  Gemini is not fully deterministic at temperature 0, so a changed answer is not attributed to the
  cap alone.
- Estimated cost before the run: $0.7–1.6 (input ~0.43M tokens ≈ $0.32; output $0.36–1.24).
- Run 2026-10-21 (code `5b4a957`): 161/161 rows decided, all `STOP` (largest output 2012 tokens incl.
  thoughts), parse failures 0; actual cost $0.89 from `usageMetadata` (eval-01 $0.41, eval-02 $0.47).
  Result: `evaluation-3b-summary.md` v1.1, section "Post-hoc sensitivity analysis" (S1–S4).

## Acceptance (3B)

B1 all runs complete (E2) and committed · B2 `evaluation-3b-summary.md` with T1–T5 from the script ·
B3 Suricata report with version, ruleset and mapping table · B4 explainability report (E6) · B5 live
demo note (E7) · B6 thesis text §8.4, §8.5, §9 updated from B2–B5.

## E5b — Suricata tuned with the calibration thresholds (added 2026-10-21, approved by the user, before any tuned run)

Reason: real deployments tune their IDS; comparing only an untuned Suricata would be unfair. E5 (out of the box)
stays as the "general knowledge only" row; E5b is the "general knowledge + site calibration" row.

- A `local.rules` file, written **before** the run and committed, adds rate rules (`detection_filter` /
  `threshold`) that translate **the thresholds of our own rule detectors** (the 2A.2 / 2C.1 calibration values in
  `detect/rules/*`: port scan, SYN, UDP, ICMP, HTTP flood, SSH brute force) as faithfully as Suricata's language
  allows. Where a condition cannot be expressed (e.g. completed connections, SYN/ACK ratio, the 60 s horizon of
  completed SSH connections), the closest expressible form is used and the difference is written next to the rule.
  No value comes from the evaluation captures.
- Run: same Suricata 8.0.3, same ET Open file (SHA-256 abf63432…d692a), `HOME_NET=[192.168.56.20]`,
  `EXTERNAL_NET=!$HOME_NET`, `-k none`, ET Open + `local.rules`, on eval-01/02.
- Same mapping, filter and metrics as E5 (local rules carry the class name in their `msg`). Reported as a separate
  row "Suricata (tuned)" in T1–T4.
- Amendments of 2026-10-21 to E5 (before metrics): main Suricata row uses HOME_NET = Victim (with /24 the attacker is
  "internal" and `$EXTERNAL_NET → $HOME_NET` rules cannot fire; the /24 run is reported for transparency); engine/
  decoder events (`signature` starting with "SURICATA ", e.g. TCPv4 invalid checksum) are excluded from the main
  result, with the all-alerts result next to it.
- Review of `local.rules`, 2026-10-21 (approved by the user, before any tuned run): sids 1000002–1000006 as
  written. sid 1000001 (PORT_SCAN) changes from "20 SYN within 2 s by source", which fired on every SYN flood and,
  PORT_SCAN being first in the class order, took the flood's windows, to the Victim's RST-ACK replies to closed
  ports: `tcp $HOME_NET any -> any any`, `flags:RA,12`, `threshold: type threshold, track by_dst, count 20,
  seconds 2`. **Mapping rule for sid 1000001 only:** its alert counts for the window of the alert's `dest_ip` (the
  scanner), not its `src_ip` (the Victim, whose port_scan alerts the protected-host filter would drop). Every
  other sid keeps the E5 rule (`src_ip`). Checked in `scripts/attacks/` (not in evaluation data): `syn_flood.sh`
  floods port 80 by default and `http_flood.sh` targets port 80, both open on the Victim (Apache), so a flood gets
  SYN-ACKs, not RST-ACKs.
- The /24 row stays as E5 was first written (all alerts), with the note that without engine events it has 0 alerts.
- Before the evaluation run, `suricata -T` and a sanity run on the calibration PCAPs only (alerts per sid and per
  source/destination). Any change they lead to is written here before the evaluation run.
- Syntax fix of 2026-10-22 (approved by the user, after `suricata -T` and before any tuned or evaluation run):
  `suricata -T` rejected sids 1000003 (UDP) and 1000004 (ICMP) with "detect-dsize: Parsing '>=0' failed", so
  Suricata loaded no signatures (ET Open itself loaded normally; both SHA-256 matched). `dsize:>=0` becomes
  `dsize:<65535` (rev 2 of both sids): always true on the lab network (MTU 1500), and it keeps the rule per packet
  rather than IP-only. No count, period or other condition changes.
- Sanity run on the calibration PCAPs only, 2026-10-22 (before any tuned evaluation run): `suricata -T` passed
  (`local.rules` SHA-256 `9abfb12a…bb13df899`, ET Open `abf63432…d692a`); ET Open + `local.rules`, HOME_NET
  [192.168.56.20], `-k none`, on the 2A.2 and 2C.1 calibration PCAPs and `spread15`. Results in
  `experiments/suricata/sanity-calibration/` (alerts, logs, `windows.txt` from
  `scripts/eval/suricata_sanity_windows.py`). Truth there: every attacker (.10) window of an attack run is that
  run's class, every other window BENIGN. Local rules fire 0 times on the benign runs.
  - **Class order: A (PORT_SCAN first) stays for the tuned row.** A is the fixed class order of E5, in force before
    this analysis. With A, a SYN flood on a *closed* port is classed PORT_SCAN, because the Victim answers every SYN
    with an RST-ACK and sid 1000001 fires: 2A.2 `syn_flood` (port 80, no web server on the Victim then; replies
    0x14 RST-ACK) class right 0/6, `spread15` (ports 1-15, closed) 0/4. On *open* ports the Victim answers SYN-ACK
    (0x12), sid 1000001 stays silent and A is right: 2C.1 `syn_flood_22` 11/11, `syn_flood_80` 10/12; `port_scan`
    2/2. The alternative B (SYN_FLOOD before PORT_SCAN, tuned row only) fixes the closed-port floods (6/6, 3/4) but
    breaks the scan (0/2): nmap's 1000-port scan sends more than 200 SYN in 2 s, so sid 1000002 fires in both scan
    windows. Rejected; the closed-port case is a stated limitation of the tuned row. The SYN floods of the
    evaluation target ports 80 (eval-01) and 22 (eval-02), both open; they were set in `scenarios/eval-0N.json`
    (committed 2026-10-14) before this analysis, which read only the target port there.
  - **SSH translation unchanged, 9 unchanged.** `ssh_bruteforce_t1` gives 0 alerts of sid 1000006, and our rules
    detect 0/20 of its windows too: the whole run has 5 connections, so 9 is never reached (the known `-t 1` blind
    spot of the 2C.1 calibration). In `ssh_bruteforce_t4` neither suspected cause matters: 13 flows to port 22 and 13
    parsed SSH version strings, and the fixed 60 s period of `detection_filter` alerts on exactly the connections a
    sliding 60 s count would (23.0, 43.2, 43.4, 45.3, 45.4 s). The lower window recall (tuned 4/21 class right, rules
    13/21) comes from the rule's 60 s memory, which fires in windows without a new connection; Suricata alerts only
    on a new connection (written next to the rule).
  - Other runs, class right (rules / tuned A): `udp_flood` 5/6 / 5/6, `icmp_flood` 5/6 / 6/6, `http_flood_200`
    16/16 / 16/16, `http_flood_20` and `_50` 0/16 / 0/16 (below 78/s, as for the rules). FP of the tuned row come
    from ET Open rules, not local ones: `baseline` 21/42 (GPL ICMP PING *NIX of .10), `benign_web_*` 2 + 2,
    `benign_ssh` 2.
- Observation after the tuned results were seen, 2026-10-22 (descriptive only; no rule, class order, mapping or
  number changes, per E8): in eval-02, 15 of the 16 HTTP_FLOOD windows of `suricata-tuned` are classed SYN_FLOOD
  (binary TP, wrong class; T2 HTTP_FLOOD eval-02 0/16, eval-01 15/16). The eval-02 HTTP flood runs with
  `keepalive off` at 200 requests/s (`scenarios/eval-02.json`; eval-01 has `keepalive on`), one connection per
  request, so about 400 SYN in 2 s: sid 1000002 (200 SYN within 2 s) fires next to sid 1000005, and SYN_FLOOD comes
  before HTTP_FLOOD in the class order. Our `syn_flood` rule stays silent there because it also needs SYN:ACK >= 5
  (an HTTP flood completes its handshakes, about 1:1), the condition already recorded as not expressible in
  Suricata next to sid 1000002. The calibration sanity run could not show it: `http_flood_200` there uses
  keep-alive, and `http_flood_50` without keep-alive stays near 100 SYN in 2 s, below 200.

## Known issues (left open at the merge, 2026-10-26)

Numbered after the 3A known issues K1-K10 (`docs/specs/phase-3a-llm-detector.md`).

| # | Issue | What to do |
|---|---|---|
| K11 | On the Kali, `ssh_bruteforce.sh` runs hydra in a directory with an old `./hydra.restore` from an earlier killed run. Hydra then waits 10 s before it starts (E7, 2026-10-25), so the manifest `t_start` is the launch time and the first SSH packet comes ≈ 10 s later. | Phase 4: run hydra with `-I` (ignore the restore file), or delete `hydra.restore` before the run. Until then, read the SSH start from the capture, not from `t_start`. |
