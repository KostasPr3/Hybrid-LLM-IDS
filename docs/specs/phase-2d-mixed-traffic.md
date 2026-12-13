# Phase 2D spec: benign client, mixed-traffic evaluation captures, labelled dataset

Status: approved (user, 2026-10-14) · Author: planning session (Cowork) · Date: 2026-10-14
Open: L0 (host RAM → size of the .40 VM) and L1 (client OS) are settled at the lab step, not needed for the code.
Branch: `phase-2d-mixed-traffic` from `main` (`229e9d0`).
Scope: a fourth node that generates **benign background traffic**, a way to run attacks **on top of** that
background, a deterministic **labeller** that turns the capture into a labelled dataset, **Parquet** export, and the
measurement of **false positives and collateral damage** that the rule baseline produces under realistic load.
Out of scope: the LLM (Phase 3), the hybrid (Phase 4), Suricata (Phase 3B), the dashboard. No change to the rule
contract or the thresholds — if the thresholds turn out wrong under load, that is a **finding**, decided with the
user, not a silent edit.

Why this phase exists: every detector (rules, LLM, hybrid) is evaluated on the **same** captures, and those captures
must contain normal traffic beside the attacks, or there are no true negatives and no false-positive rate. The
calibration set (Phase 2A.2 / 2C.1) was attacker-vs-victim only and was used to **set** thresholds, so by the
methodology rule (§5.5) it can never be the evaluation set. Phase 2D builds the independent evaluation set.

Source alignment: `deep-research-report` Stage 2 — "stress-test with legitimate traffic patterns (mix of attacks and
normal web browsing)"; a separate benign client; label the data; compute precision/recall against ground truth.

## Decisions this spec implements

- D1. **A fourth node, the benign client, at `192.168.56.40`.** Not Kali (the attacker), not the Windows host
  `.1` (management, never-blocked), not the Victim (the target). A distinct source IP is what lets the per-IP,
  per-window records carry a clean label: `.40` windows are benign even while `.10` is attacking.
- D2. **Labels come from source IP + time, not from guesswork.** The orchestrator writes a ground-truth manifest
  (one line per attack episode: `attack_type, src_ip, t_start, t_end`). A labeller reads the manifest and the
  extractor JSONL and sets each record's `label`: the attack type if the record's `src_ip` is an attacker inside
  an episode window, else `BENIGN`. One capture point, one clock, so times are directly comparable (no NTP).
- D3. **Mixed at the capture, clean at the record.** Benign and attack traffic overlap in time, but each record is
  one `(window, src_ip)`, so no record is half-benign-half-attack. The realism is in the capture; the labels stay
  unambiguous. This is stated in the thesis as a methodological choice.
- D4. **The evaluation BPF is `not host 192.168.56.1`** (management only removed), unlike the 2B acceptance filter
  `host .10 and host .20`. Evaluation must see the benign client and all of the Victim's replies, or FPR is
  meaningless.
- D5. **Pre-loaded IP↔MAC bindings** (`--mac-bindings`) for `.10 .20 .30 .40`, so verification is `verified` from
  the first window and no warm-up is needed. The benign client entering the binding file is the use case named in
  the 2B.1 limitation note. **Amended by A2:** the bindings are loaded only inside `start_mitigation()`
  (`detect/rules/__main__.py`), so they take effect only with `--mitigate`. Evaluation captures run with
  mitigation OFF (R6.7), so the bindings have no effect there; they stay a live-run concern. The committed
  template lets a live run pre-load all four.
- D6. **Parquet beside JSONL.** The labelled dataset is written as JSON Lines (source of truth, diff-friendly) and
  exported to Parquet for analysis (pandas); the exporter flattens `features` and keeps `label`, `src_ip`,
  timestamps, `src_macs`.
- D7. **No threshold changes in this phase.** 2D measures the rule baseline's FPR and collateral damage under load.
  If heavy benign browsing trips `http_flood`, or benign SSH trips `ssh_bruteforce`, the number is reported and the
  fix (a threshold, a feature, or "accept and document") is a separate decision with the user.
- D8. **Repeatable.** Each capture is driven by a seeded scenario file (episodes + benign profile + seed), the
  capture is kept as PCAP, and `--pcap` replay of it reproduces the exact records and labels. Reproducibility is
  the committed scenario files plus the PCAPs, not a promise.

## Changes at approval (user, 2026-10-14)

Settled after the pre-implementation read of the code (same shape as the 2C.1 A-list). These override the
decisions above where they conflict.

- A1. **The orchestrator runs on the Defender and reaches the other nodes over SSH, with the same restrictions
  as the Victim's firewall agent (Phase 2B).** A separate key per destination (Kali `.10`, client `.40`), used
  only for this job. Each key is bound in the destination's `authorized_keys` with
  `restrict,from="192.168.56.30",command="…ptyxiaki-traffic-agent"` to a **wrapper** that accepts only a script
  name from a fixed allow-list of the repo's traffic scripts and validates the arguments (numbers and ranges),
  refusing anything else. `sudoers` grants `NOPASSWD` only for the specific scripts by full path, nothing else.
  The key/wrapper/sudoers setup is documented in `docs/lab-setup.md`, and the evaluation report records one line
  on this added trust (the Defender can now start traffic on `.10`/`.40`, bounded by the wrapper).
- A2. **Bindings are a live-run concern only.** See the amendment on D5. No code change; evaluation runs without
  `--mitigate` and without `--mac-bindings`.
- A3. **One prediction per `(window, src_ip)` for the metrics.** When a window raises more than one alert for the
  same source (e.g. `port_scan` + `syn_flood`), the metrics helper keeps the alert with the highest `confidence`;
  a tie is broken by a fixed class order. The report states how many windows raised more than one alert.
- A4. **Scenario files are JSON, not YAML**, so no new dependency. The `scenarios/eval-01.yaml` example in R3 is
  read as `scenarios/eval-01.json` with the same fields.
- A5. **Episodes carry `duration_s` and `args`.** Each episode may set a duration and extra script arguments;
  the orchestrator holds a fixed `type → script` map (it never runs an arbitrary command), validates the
  arguments before launch, and a `repeat` count lets a short attack (the nmap port scan) fill several windows.

## Open decisions (settled with the user / in the lab)

- L0 (**needs the user**). **Host RAM.** Three VMs run now (Kali, Victim 2 GB, Defender 2–4 GB). The benign client
  is small (CLI only). If the host has ≥ 12 GB, give it 1–2 GB with margin. If it is 8 GB and tight, the fallbacks,
  in order: (a) a 768 MB minimal Ubuntu/Alpine CLI VM; (b) run the benign client only while the Defender is at
  2 GB (LLM not loaded in this phase, so the Defender does not need its 4 GB here); (c) last resort, the benign
  client shares the Kali box via a **second host-only IP alias** `.40` on Kali — rejected unless RAM forces it,
  because then attacker and benign share a MAC and the per-IP label story gets a caveat. Decide after the user
  gives the host RAM.
- L1. **Benign client OS.** A minimal Ubuntu Server (consistent with Victim/Defender, apt has everything) or Alpine
  (smaller). Preference: minimal Ubuntu for consistency unless RAM pushes to Alpine. Needs only: `curl`,
  `openssh-client`, `python3`, `ping`. No Apache, no attack tools.

## Requirements

**R1 — the benign client node (`.40`).** A new VM on the host-only network, static `192.168.56.40`, no NAT (same
isolation as the others; it may take a temporary NAT only to install the handful of packages, then NAT off, exactly
as the Victim was set up). Documented in `docs/lab-setup.md`: creation, static IP, packages, snapshot
`phase-2d-base`. Its MAC is recorded for the bindings file (R5).

**R2 — a benign background generator (`scripts/benign/background.sh`).** Runs on `.40` for a set duration and
produces a realistic *continuous* mix toward the Victim, NOT a calibration preset:

- web: several simulated browsers fetching `/lab/` and its assets with random think times (reuse the logic of
  `scripts/attacks/benign_web.sh`; factor the shared core into `scripts/benign/` or source it);
- ssh: occasional correct `ptyxtest` logins spread out over the run (reuse `benign_ssh.sh` logic; well below the
  `ssh_bruteforce` threshold);
- ping: a low-rate heartbeat.

Parameters: `--duration`, `--seed` (so a run is reproducible), intensity knobs with documented defaults that stay
**below** the calibrated thresholds (busy web peaked at 71 req/s < 78; the generator's web intensity default sits at
the "busy" profile so the evaluation is a genuine stress of the FPR, not a trivially quiet run). It calls
`common.sh`'s `lab_guard` first, like every other script.

**R3 — the scenario orchestrator (`scripts/eval/run_scenario.py`, on the Defender or the host).** Drives one
evaluation capture end to end from a committed scenario file:

```yaml
# scenarios/eval-01.yaml
seed: 20261014
benign:  {duration_s: 900, web_users: 10, think: [0.5, 2.0], ssh_every_s: 120}
episodes:                     # attacks fired on top of the benign background
  - {at_s: 120, type: PORT_SCAN,      src: 192.168.56.10}
  - {at_s: 240, type: SYN_FLOOD,      src: 192.168.56.10}
  - {at_s: 360, type: UDP_FLOOD,      src: 192.168.56.10}
  - {at_s: 480, type: ICMP_FLOOD,     src: 192.168.56.10}
  - {at_s: 600, type: HTTP_FLOOD,     src: 192.168.56.10}
  - {at_s: 720, type: SSH_BRUTEFORCE, src: 192.168.56.10}
```

- Starts the benign generator on `.40`, then at each `at_s` launches the matching `scripts/attacks/` script against
  the Victim, recording the real `t_start`/`t_end` of each episode (wall clock on the one capture host) into a
  **manifest** `eval-01.manifest.jsonl`. Episodes are spaced so each attack gets several clean windows and the block
  (if any) expires before the next (the 300 s TTL matters only if two episodes from the same IP are closer than
  that — the schedule keeps them apart, or mitigation is OFF for evaluation; see R6).
- The orchestrator does **not** capture; capture is a separate `capture.sh` invocation on the Defender so the
  existing zero-drop capture path is reused. The orchestrator prints the exact `capture.sh` command and waits for
  the operator to confirm capture is running (or, if run on the Defender, starts it itself).

**R4 — the labeller (`scripts/eval/label.py`).** Input: an extractor JSONL (from `--pcap` of the capture) + the
manifest. Output: the same JSONL with `label` filled. Rule: for a record with source `src_ip` and window
`[ts, window_end)`, if `src_ip` is an episode's `src` and the window **overlaps** that episode's `[t_start, t_end]`,
label = that episode's type; otherwise `BENIGN`. A window that overlaps the first/last fraction of an episode (ramp
up/down) is labelled by a documented rule: majority overlap wins, ties → attack (conservative for recall). Victim
(`.20`) reply windows and all `.40` windows are `BENIGN`. The labeller refuses to run if any record falls inside two
different episodes of different `src` (cannot happen with one attacker, but the guard documents the assumption). It
reports the label histogram so a thin class is caught before measurement.

**R5 — bindings file (`data/lab/mac-bindings.json`, gitignored if it carries real MACs; a template committed).**
`{ "192.168.56.10": "...", ".20": "08:00:27:7a:19:94", ".30": "...", ".40": "..." }`. Used by the detector with
`--mac-bindings` for every evaluation and live run from here on, so IP↔MAC is `verified` without warm-up (D5). The
file is built once in the lab from the four VMs' MACs.

**R6 — the evaluation run protocol (documented in `docs/running-live.md`, section "Evaluation captures").**

1. All four VMs up, NAT off, `--mac-bindings` ready, snapshots taken.
2. `capture.sh eval-01` on the Defender (BPF `not host 192.168.56.1`, D4), zero kernel drops required.
3. `run_scenario.py scenarios/eval-01.yaml` → benign + episodes, manifest written.
4. Stop capture (one Ctrl+C), extract → `eval-01.jsonl`.
5. `label.py eval-01.jsonl eval-01.manifest.jsonl → eval-01.labelled.jsonl`; check the histogram.
6. Store under `data/evaluation/` (gitignored; large) with the scenario, manifest and a short README; the PCAP is
   kept locally and its SHA-256 recorded, not committed.
7. **Mitigation is OFF during evaluation captures** (no `--mitigate`): evaluation measures *detection* (what each
   decision layer labels), and a block would cut an attack short and starve later windows of that episode. The 2B
   blocking latency is already measured (RQ2 baseline); evaluation does not re-block. This is stated explicitly.
8. Repeat for 2–3 scenarios with different seeds / episode orders, so each attack class has enough windows across
   independent runs and ordering is not a confound.

**R7 — the rule-baseline FPR / collateral measurement (`experiments/evaluation-rules-2d-<date>.md`).** Run the
**rule** detector over each labelled capture (`python -m ptyxiaki.detect.rules --records eval-01.labelled.jsonl --cooldown 0`, or `--pcap`), and
with the labels now present, report for the rule baseline: confusion matrix over the 7 classes, precision/recall/F1
per class, accuracy, and **FPR = benign windows that fired / all benign windows**, split by source (`.40` web/ssh
vs `.20` replies). This is the rule baseline's evaluation number that the LLM and hybrid will be compared against on
the **same** captures. If FPR > 0, the offending benign windows are listed (which rule, which feature values) so the
threshold question (D7) is decided on evidence.

**R8 — Parquet export (`scripts/eval/to_parquet.py` or a flag on the labeller).** `eval-01.labelled.jsonl` →
`eval-01.parquet`: one row per record, `features.*` flattened to columns, plus `src_ip`, `ts`, `window_end`,
`label`, `src_macs` (as a list). `pyarrow` is already a dependency. Round-trip test: Parquet read back equals the
JSONL. Parquet files are gitignored (derived, large).

**R9 — a measurement helper (`src/ptyxiaki/eval/metrics.py`).** Given a labelled JSONL and a decisions source
(either the rule detector's alerts, or later an LLM `decisions.jsonl`), compute the confusion matrix and
P/R/F1/accuracy/FPR with `scikit-learn` (already a dependency). One function, reused by the rule measurement here and
by Phase 3B for the LLM — so the metrics are computed identically for every decision layer. A detector produces an
alert only when it fires; a window with no alert is an implicit `BENIGN` prediction, which is how FPR and recall are
counted. Deterministic; unit-tested on a tiny hand-built set with known TP/FP/FN.

**R10 — tests.**

- Labeller: a record inside an episode window gets the type; outside gets BENIGN; boundary windows follow the
  documented majority-overlap rule; `.40` and `.20` always BENIGN; the two-attacker guard raises; histogram correct.
- Metrics (R9): known confusion matrix on a tiny fixture; FPR and per-class recall match hand calculation; a class
  with zero support does not crash (reported as undefined, not 0).
- Parquet: round-trip equals the JSONL; `label` and `src_macs` preserved.
- Scenario/orchestrator: dry-run mode (no packets) produces the manifest from the schedule and prints the commands;
  `lab_guard` refused when a target is off-segment or NAT is up.
- Regression: the rule detector over a labelled capture with no attack episodes produces zero alerts (pure benign
  FPR check in CI, on a tiny committed synthetic benign JSONL — not a real capture).

## Lab and acceptance (Phase 2D)

- A1. The `.40` VM exists, reaches the Victim's web and SSH over host-only, has no internet route during captures,
  snapshot `phase-2d-base` taken; its MAC is in the bindings file.
- A2. The benign generator runs for 15 min with zero errors and, on its own (no attacks), produces **zero alerts**
  from the rule detector (FPR = 0 on pure benign) — or, if not, the exact windows and the threshold decision are
  recorded (D7).
- A3. At least two mixed scenarios captured with zero kernel drops, labelled, histogram checked, stored under
  `data/evaluation/` with scenario + manifest + README + PCAP SHA-256.
- A4. The rule-baseline evaluation report (R7) is written: confusion matrix, P/R/F1, FPR by source. This is the
  number Phase 3B compares the LLM against.
- A5. All tests green, `ruff` clean, the rule detector output unchanged on the A5 replay set.

## What this unblocks

Phase 3A (LLM detector, spec ready) can be coded in parallel now — it needs only the calibration records, not these.
Phase 3B (LLM + Suricata evaluation, metrics) runs **on the 2D captures** with the R9 metrics, so the comparison
across rules / LLM / hybrid is on identical data. The 2D labelled set is also what the dashboard (Phase 4) replays.
