# Running the detector live on the Defender

Read `docs/safety-checklist.md` before you generate any traffic. Attack traffic
stays inside the host-only lab.

## Command

    cd ~/ptyxiaki
    sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 \
        --bpf "host 192.168.56.10 and host 192.168.56.20" \
        2> ~/captures/run_log.txt \
        | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done

After Ctrl+C:

    cat ~/captures/run_log.txt

The alerts (stdout) go through the timestamp loop, so each alert shows when it
came out. The logs and the closing summary (stderr) go to the file. Keep them
apart like this. Ctrl+C reaches every process in the pipeline, so it kills the
timestamp loop as well. The summary is written after Ctrl+C, and it would be
lost with nothing left to read it. With `2>&1` piped into the loop, the whole
summary is lost, including `capture_kernel_drops`.

`run_log.txt` starts with the effective capture buffer. With the default
`--rcvbuf-mb 16`, Linux reports 33554432 (32 MiB), which is twice the request.
The summary ends with `capture_kernel_packets` and `capture_kernel_drops`.
A run whose summary shows a `WARNING: kernel dropped N packets` line undercounts
the traffic. Do not use its numbers for evaluation.

## Pipe the output

Run under `sudo` and write straight to the terminal, and the alerts show up on
screen only when you press Ctrl+C. The timestamped piped output shows that they
were emitted on time. The likely cause is how sudo relays output through its
pty on Ubuntu 26.04. Nobody has confirmed the root cause. Always pipe stdout:
through the timestamp loop above, `| cat`, or `> alerts.jsonl`.

## Known limitation: a burst turns into delay

The larger buffer stops a burst from dropping packets. The packets now wait in
the kernel buffer while Python works through the backlog. In the acceptance run
on 2026-09-25, the alert for the burst window came out at `window_end + 0.74 s`,
against about 0.6 s for a quiet window. That is a latency cost, not a
correctness one. Record it in the thesis.

## Mitigation (Phase 2B)

One-time Victim setup: `docs/lab-setup.md`, section "Mitigation channel". The
run below needs a second terminal on the Defender for tcpdump, whose PCAP
feeds the RQ2 measurement.

**From Phase 2C.1 on, the target is port 2222:** `--mitigate ssh://kostas@192.168.56.20:2222`
(and the same `--target` for `status` / `flush`). The Victim runs a separate sshd there for the
agent only, so an SSH brute force against port 22 cannot slow the block channel; setup in
`docs/lab-setup.md`, "Phase 2C.1: Victim setup". The commands below still show port 22, as the
Phase 2B runs used it. The summary also prints `ssh_master_restarts`: how often the shared SSH
connection died and was re-opened.

Terminal 1, tcpdump:

    sudo tcpdump -i enp0s8 -w ~/captures/mitigate.pcap "host 192.168.56.10 and host 192.168.56.20"

Terminal 2, the detector with mitigation:

    cd ~/ptyxiaki
    sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 \
        --bpf "host 192.168.56.10 and host 192.168.56.20" \
        --mitigate ssh://kostas@192.168.56.20 --ssh-key ~/.ssh/ptyxiaki_fw \
        --mitigation-log ~/captures/mitigation.jsonl \
        2> ~/captures/run_log.txt > ~/captures/alerts.jsonl

- **`--ssh-key` is required under sudo.** `~` expands to `/home/kostas` before
  sudo runs, and the known_hosts next to the key is used. Without the flag,
  ssh would look in `/root/.ssh` and fail.
- **A failed `setup` stops the run.** The detector installs the table at start.
  If that fails, it exits 2 and writes `mitigation could not start` in
  `run_log.txt`.

During the attack, from a third shell on the Defender:

    .venv/bin/python -m ptyxiaki.mitigate status --target ssh://kostas@192.168.56.20 --ssh-key ~/.ssh/ptyxiaki_fw

The attacker's line in `blocklist` shows `expires` counting down and a
`counter packets N` that rises while the attack goes on.

After Ctrl+C in both terminals:

- **Check the summary** at the end of `run_log.txt`. It lists `blocks_applied`,
  `blocks_refreshed`, `blocks_refused`, `blocks_failed` and `block_retries`. A
  `WARNING: N blocks FAILED` line means some attackers were never blocked.
- **Run the RQ2 measurement:**

      .venv/bin/python -m ptyxiaki.mitigate.measure --pcap ~/captures/mitigate.pcap --log ~/captures/mitigation.jsonl

- **Lift every block** once you are done:

      .venv/bin/python -m ptyxiaki.mitigate flush --target ssh://kostas@192.168.56.20 --ssh-key ~/.ssh/ptyxiaki_fw

## IP-to-MAC check (Phase 2B.1)

Spec: `docs/specs/phase-2b1-ip-mac-check.md`. Before a block, the firewall
checks the alert's source MACs against an IP-to-MAC binding table. The table
is filled from three sources:

- a static file (`--mac-bindings`);
- ARP on the wire;
- quiet traffic: a window with exactly one MAC and no rule firing.

A forged source IP arrives with the attacker's own MAC. The firewall sees
the mismatch and refuses the block (`block_refused`, `error: ipmac_mismatch`),
so the innocent host is not blocked. The bound MAC is the static one, else the first
learned one. An alert with several MACs is blocked when the bound MAC is among them
(`verified`, `ipmac_multiple_seen: true`) and refused otherwise (`ipmac_multiple`). A
conflict (two MACs claimed the IP) is logged at WARNING and counted, but it never
refuses a block by itself; the event adds `ipmac_conflict_seen: true`.

Known limits, closed only by `--mac-bindings` for the hosts it lists, or by switch
port security / 802.1X outside this lab:

- **Per-packet MAC spoofing.** An attacker that forges its MAC on every packet and
  never sends from the bound MAC is refused (`ipmac_multiple`) or mismatched, so it
  is not blocked. The check only catches a forged IP sent from a real MAC.
- **Trust on first use.** The first learned binding is trusted. Whoever speaks first
  for an IP owns its binding.

Two options, added to the detector command above:

- **`--ipmac-policy {learn,strict,off}`** decides what happens to an address
  with no binding yet (the event says `ipmac: "unverified"`).
  - `learn` is the default. It blocks the address and logs a WARNING.
  - `strict` refuses the block.
  - `off` skips the whole check, for comparison runs.
- **`--mac-bindings PATH`** loads static bindings. Read each MAC with
  `ip link show enp0s8` on that VM. Static bindings win over learned ones:

      {"192.168.56.10": "08:00:27:xx:xx:xx", "192.168.56.20": "08:00:27:yy:yy:yy"}

  Under sudo, give the full path (`/home/kostas/...`). A bad file stops the
  run with exit 2.

**Verified needs earlier traffic.** A quiet window only proposes a binding; it
is committed when the same IP's next window is quiet too, so the partial first
window of a flood never teaches it. The Defender must see the attacker before
the attack starts: an ARP, or two quiet windows in a row. Start the detector
first. Then run `ping -c 6 192.168.56.20` on the Attacker a few seconds before
the attack (6 s spans at least two windows). The BPF filter above lets ARP through (`host` matches ARP too).

The summary adds `blocks_refused_ipmac`, `ipmac_unverified_blocks`,
`ipmac_bindings` and `ipmac_conflicts`. Every event in `--mitigation-log`
carries `src_macs` and `ipmac`:

- `verified`, `unverified`, `off`: the check passed, or policy allowed the block;
- `mismatch`, `multiple`: the block was refused;
- `null`: the never-block check refused first.

A mismatch event also carries `observed_mac` and `bound_mac`.

## LLM detector (Phase 3A)

Spec: `docs/specs/phase-3a-llm-detector.md`. `--detector llm` sends each record
to Ollama on the Windows host instead of running the rules. The records wait in
a bounded queue (`--llm-queue-size`, default 64) for one worker thread, so
capture never waits on the model; a full queue drops the new record and counts
it as `llm_queue_dropped`.

**Always run it with `--mac-bindings`.** With the rules, the IP-to-MAC table
also learns from quiet windows. With the LLM, a window teaches a binding only
when the model answered and called it BENIGN: a failed or transient call, a
dropped record and a whitelisted source never teach one. So learning from
quiet traffic is slower and less complete, and the static file is what keeps
the blocks `verified`. `--mac-bindings` takes effect only with `--mitigate`;
in Phase 3A that is `dry-run`.

`data/lab/mac-bindings.json` is not in the repository (only the example is), so
create it once on the Defender from `data/lab/mac-bindings.example.json` and
put in the real MAC of each of the four VMs (`ip link show enp0s8` on each).
The example's `.10`, `.30` and `.40` MACs are placeholders. A missing file
stops the run with exit 2.

    cp data/lab/mac-bindings.example.json data/lab/mac-bindings.json   # then edit the four MACs

    cd ~/ptyxiaki
    sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1" \
        --detector llm --llm-model gemma3:4b \
        --mitigate dry-run --mac-bindings /home/kostas/ptyxiaki/data/lab/mac-bindings.json \
        --mitigation-log ~/captures/mitigation_llm.jsonl \
        2> ~/captures/run_log_llm.txt > ~/captures/alerts_llm.jsonl

Replaying a PCAP works the same way (`--pcap ~/captures/NAME.pcap` instead of
`--iface` and `--bpf`), and also takes `--mac-bindings`. Add `--pcap-realtime`
to release the records at the pace of the capture: without it the whole PCAP
reaches the LLM queue at once, so the queue numbers say nothing about a live
run. The prompt is the frozen v2 by default (`--prompt-version`); an evaluation
input (`data/evaluation/`, `eval-*`) is refused with any other prompt.

- Keep `--bpf "not host 192.168.56.1"`: the Defender's own requests to
  Ollama (`192.168.56.1:11434`) cross `enp0s8`, and without the filter the
  detector would capture them.
- `--ollama-url` defaults to `http://192.168.56.1:11434`. On Windows, Ollama
  must listen on the host-only address only (`OLLAMA_HOST=192.168.56.1:11434`),
  never on 0.0.0.0: it has no authentication.
- The model is loaded at startup and the load time is logged. If Ollama cannot
  be reached, the detector exits with code 2.
- Live, a failed call is never retried: the record fails open as BENIGN and is
  counted (`llm_parse_failures`, or `llm_transient_errors` when Ollama is
  unreachable or answers 5xx).
- Only the whitelist (`.1`, `.30`) is never sent to the model. The protected
  Victim is sent, and its alerts pass through the same filter as rule alerts.
- The summary adds `llm_decisions`, `llm_queue_dropped`, `llm_skipped_filtered`,
  `llm_abandoned` (queued records dropped by a Ctrl+C) and the queue-wait and
  inference p50/p95 in ms.

## Evaluation captures (Phase 2D)

Spec: `docs/specs/phase-2d-mixed-traffic.md`. These captures hold benign traffic
(from the client `.40`) beside attacks (from `.10`), so each decision layer -
rules now, LLM and hybrid later - is measured on the **same** data with true
negatives and a false-positive rate. The calibration set set the thresholds, so
by the methodology rule it can never be the evaluation set.

**Mitigation is OFF for evaluation** (no `--mitigate`). Evaluation measures
*detection* (what each layer labels); a block would cut an attack short and
starve later windows of that episode. The 2B blocking latency is already the
RQ2 number. For the same reason `--mac-bindings` is not used here (it only takes
effect with `--mitigate`, spec A2).

One capture, end to end:

1. All four VMs up, **NAT off** on every VM, snapshots taken. The Defender's two
   traffic keys and the wrappers on `.10`/`.40` are in place (see
   `docs/lab-setup.md`, "Phase 2D").

   Before **each** capture, confirm no benign generator is left running on the
   client from an earlier (possibly interrupted) run - the orchestrator warns to
   do this on a Ctrl+C, because the client key is `restrict`ed and it cannot kill
   the remote `background.sh` for you:

       ssh kostas@192.168.56.40 pgrep -af background.sh

   Expect no output. If it lists a process, let it finish or `pkill -f
   background.sh` on the client first, so its traffic does not bleed into the next
   capture.
2. On the Defender, start the capture with the evaluation BPF (spec D4), so the
   client and all of the Victim's replies are recorded, and only the Windows
   host is dropped:

       ./capture.sh eval-01 --bpf "not host 192.168.56.1"

   Zero kernel drops required (the summary line reports them).
3. In another Defender terminal, run the orchestrator. It prints the capture
   command, waits for you to confirm the capture is running, starts the benign
   generator on `.40`, then fires each episode on `.10` and writes the manifest:

       python scripts/eval/run_scenario.py scenarios/eval-01.json eval-01 \
           --attacker-key ~/.ssh/ptyxiaki-traffic-attacker \
           --client-key ~/.ssh/ptyxiaki-traffic-client

   **The two `--*-key` options are required.** Without them ssh offers the
   default key, which is not in the destination's `authorized_keys`, so it
   falls back to a password login. That login gets a normal shell instead of
   the forced command, and the request fails with
   `ptyxiaki-traffic-agent: command not found`.

   The manifest (`eval-01.manifest.jsonl`) is written to the **current
   directory**, not next to the capture in `~/captures/`. Pass
   `--manifest ~/captures/eval-01.manifest.jsonl` to put it there, or move it
   before step 5.

   `--dry-run` prints the schedule and the exact remote commands and writes the
   manifest from the schedule, without sending a packet - use it to review a
   scenario first.
4. Stop the capture with **one** Ctrl+C; `capture.sh` extracts `eval-01.jsonl`.
5. Label it against the manifest and check the histogram:

       python scripts/eval/label.py eval-01.jsonl eval-01.manifest.jsonl -o eval-01.labelled.jsonl
       # add --parquet to also export eval-01.parquet (or: scripts/eval/to_parquet.py)

6. Store the capture under `data/evaluation/` (gitignored, large): the
   `eval-01.labelled.jsonl`, the scenario, the manifest, and a short README with
   the date, the Defender commit, the capture's kernel-drop count, the label
   histogram, and the PCAP's SHA-256 (`sha256sum eval-01.pcap`). The PCAP stays
   on the Defender and is **not** committed; its hash in the README is the record
   of it. Only `data/evaluation/README.md` is tracked (an exception in
   `.gitignore`); the JSONL, manifests and hashes stay local.
7. Repeat for `scenarios/eval-02.json` (different seed and episode order) so each
   attack class has enough windows across independent runs and ordering is not a
   confound.

The rule-baseline numbers (confusion matrix, per-class P/R/F1, FPR by source):

    python -m ptyxiaki.eval report eval-01.labelled.jsonl -o experiments/evaluation-rules-2d-<date>.md

This is the number Phase 3B compares the LLM and hybrid against, on the same
captures. If a benign window fired a rule (FPR > 0), the report lists it (which
rule, which feature values) so the threshold question is decided on evidence -
no threshold is changed in this phase (spec D7).
