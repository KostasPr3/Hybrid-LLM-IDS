# Phase 2C.1 spec: connection features and two new detection rules (HTTP flood, SSH brute force)

Status: approved with changes A1-A3 (2026-09-30), ready for implementation · Author: Claude Code, from the planning decisions of 2026-09-30 · Date: 2026-09-30
Branch: `phase-2c1-http-ssh` from `main` (`28903e8`).
Scope: the **defensive side**: extractor features, two rules, a 60 s per-source memory in the extractor, the Victim
setup (Apache, test user, a separate SSH channel for the agent), attack and benign-traffic scripts,
calibration, and live acceptance with the existing 2B blocking. Slowloris is Phase 2C.2 (own spec).
No change to `agent.py`, the sudoers rule or the SSH key.

Source alignment (`deep-research-report`, Stage 1 lab): the Victim runs an Apache web server; the attack suite
includes an HTTP flood and SSH brute force; every scenario needs a benign baseline period for false positives.

Decisions this spec implements (planning, 2026-09-30):

- D1. Apache on the Victim.
- D2. 2C.1 = HTTP flood + SSH brute force; 2C.2 = Slowloris.
- D3. A dedicated test user for the SSH attack.
- D4. New extractor features: new connections per port, and the number of HTTP requests.
- D5. SSH brute force is decided by a rule with memory beyond the 2 s window.
- D6. The Defender's blocking channel must not be affected by the attack.
- D7. Calibration includes normal web traffic, not only attacks.

Changes at approval (user, 2026-09-30):

- A1. No change to the rule contract. The 60 s memory lives in the **extractor**, which writes the
  per-port connection counts of the last 60 s into every record; `ssh_bruteforce` reads that feature and
  stays stateless. The Phase 3 LLM sees the same information as the rule.
- A2. A regression test over the committed lab captures: the new rules produce nothing on them, and the
  old alerts stay identical.
- A3. The agent sshd on 2222 uses `AllowUsers kostas@192.168.56.30`. The `ptyxtest` password stays in the
  wordlist at entry 200; the user exists until the end of Phase 4 and is deleted then.

Additions when implementation started (user, 2026-09-30):

- A4. A connection whose SYN is in one window and whose ACK is in the next counts as completed, with a
  test for it. The memory of half-open connections (SYN seen, ACK not yet) is bounded per IP and in total.
- A5. The calibration on the Defender also replays the Phase 2A.2 PCAPs through the new extractor. Above
  all, the SYN flood on port 80 must produce no `http_flood` and no `ssh_bruteforce` alert.

## 1. Why

The four current rules measure volume at L3/L4. Two things they cannot see:

- **Many complete connections to one service.** `conns_per_ip` counts distinct (dst_ip, dst_port) pairs, so
  any number of connections to port 80 reads as 1. `syn_count` also counts SYN-ACKs, so it does not say how
  many connections a source *opened*. An HTTP flood completes every handshake, so its SYN:ACK ratio is
  about 1 and `syn_flood` rightly stays silent.
- **Slow, persistent patterns.** A brute force tool opens a few SSH connections per second for tens of
  seconds. One 2 s window does not hold enough evidence; the decision needs a short, bounded memory per
  source. That memory goes into the features (A1), so every rule stays a pure function of one record.

And one new risk: the Defender sends its block commands to the Victim **over SSH on port 22**, the very
service an SSH brute force attacks. sshd's `MaxStartups` (default `10:30:100`) is global per daemon, so a
brute force that fills the unauthenticated-connection slots makes sshd drop new connections at random,
including the Defender's. The shared ControlMaster connection (2B) hides this while it lives, but if it
dies mid-attack, every block needs a fresh handshake through a saturated sshd.

## 2. Requirements

### R1: new per-window features

Added inside `features`, all additive. Old JSONL without them loads as `0` / `{}` (via `Rule.feature()`).

| Key | Type | Meaning |
|---|---|---|
| `new_conns` | int | connections this source **opened** in the window: distinct (dst_ip, dst_port, src_port) over TCP segments with SYN set and ACK clear. A retransmitted SYN has the same tuple, so it counts once. |
| `new_conns_per_port` | dict {str: int} | the same, split by destination port. JSON keys are strings (`"22"`, `"80"`). Only the **10 ports with the most new connections** are kept (ties: lower port first), so a 1000-port scan does not put 1000 keys into every record and into the Phase 3 prompt. `new_conns` stays the full total. |
| `http_requests` | int | HTTP request lines this source sent to an HTTP port (`HTTP_PORTS = {80}`, a module constant). Counted per TCP segment with a payload: one at the start of the payload, plus one after every `\r\n\r\n` inside it (pipelining), where a request line starts with `GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `PATCH` or `CONNECT`, a space, and a non-space byte. |
| `completed_conns_per_port` | dict {str: int} | connections this source opened **and completed** in the window, by destination port: a tuple from `new_conns` that the source then acknowledges (a segment with ACK set, SYN and RST clear, same tuple). The ACK may land in the next window: SYN tuples of the previous window are kept for one window, and a tuple is counted once. Same top-10 cap. A SYN flood or SYN scan completes nothing (the attacker's kernel answers the SYN-ACK with RST); a real client, a connect scan and a brute force tool complete every connection. |
| `recent_horizon_seconds` | float | the memory length used below, 60.0, so a record describes itself (as `window_seconds` does). |
| `recent_new_conns_per_port` | dict {str: int} | `new_conns_per_port` summed over this source's windows whose `window_end` is within the last `recent_horizon_seconds`, this window included. Same top-10 cap. |
| `recent_completed_conns_per_port` | dict {str: int} | the same for `completed_conns_per_port`. This is what `ssh_bruteforce` reads. |

**Extractor memory for the `recent_*` features (A1).** `WindowAggregator` keeps, per source IP, the
per-port counts of its recent windows:

- time is the window's own `window_end` (packet time), never the wall clock, so a PCAP replay gives the
  same records as the live run;
- on each seal, entries with `window_end <= current window_end - recent_horizon_seconds` are dropped;
- at most `horizon / window_seconds + 1` entries per IP, and at most **4096 IPs**, least recently
  updated evicted first; the first eviction in a run logs one WARNING, later ones are only counted
  (`recent_state_evictions`, printed in the summary on stderr);
- a source only gets a record for a window in which it sent packets (as today); its memory is still
  pruned by time when it next appears;
- `RECENT_HORIZON_SECONDS = 60.0` is a module constant and a `WindowAggregator` argument; no CLI flag.
- **Half-open connections (A4).** A pure SYN's tuple waits for the source's ACK until the end of the
  *next* window, then it is dropped. At most `MAX_PENDING_PER_SOURCE = 1024` tuples per IP and
  `MAX_PENDING_TOTAL = 16384` in total; a SYN beyond either cap still counts in `new_conns` but is not
  tracked, so it can never count as completed. The first overflow in a run logs one WARNING; the total
  (`pending_syn_dropped`) and `recent_state_evictions` are logged at the end of the run when nonzero.
  A SYN flood fills its own per-IP cap and nothing else; the total cap bounds a forged-source flood.
- One aggregator per run, so no memory leaks between runs. The first 60 s of any capture or live run
  undercount (the memory starts empty); a limitation to record.

Notes:

- `http_requests` reads plaintext only. HTTPS is out of scope; the Victim serves plain HTTP on port 80.
  A retransmitted segment is counted again (no TCP reassembly). Record both in the limitations.
- A request line split across two segments exactly at the method is missed. This is rare with real clients
  and with the lab tools; also a limitation.
- The extractor stays per (window, source IP). Across windows it keeps only the per-port counts above
  and the half-open SYN tuples below; the flow table (open-connection age, bytes per connection) arrives with
  Slowloris in 2C.2.
- Regenerate `tests/data/extractor_golden.json` deliberately, and update the docstring's record example.

### R2: `http_flood` rule

`detect/rules/http_flood.py`, stateless, `attack_type="HTTP_FLOOD"`, severity HIGH.

Fires on `http_requests / window_seconds >= min_http_rate`.

- It reads requests, not connections. A flood without keep-alive has one request per connection, and one
  with keep-alive has many per connection; the request count covers both. It also means a hping3 SYN flood
  on port 80 (no payload) never fires `http_flood`: that is `syn_flood`'s job.
- Placeholder: `min_http_rate = 50.0` requests/s. Calibrated per R7.
- Evidence: `http_requests`, `requests_per_second`, `new_conns` to port 80 (from `new_conns_per_port`),
  `requests_per_conn` (`http_requests / max(new_conns_80, 1)`), threshold, `window_seconds`.
- `check_config`: rate > 0, and `rate * window_seconds > 1` (one request must not fire it), like
  `ProtocolFloodRule`.

### R3: `ssh_bruteforce` rule, stateless (D5, A1)

`detect/rules/ssh_bruteforce.py`, `attack_type="SSH_BRUTEFORCE"`, severity HIGH. A pure function of one
record, like every other rule; the memory is in the feature (R1).

Fires on `recent_completed_conns_per_port[str(port)] >= min_attempts`.

Thresholds (placeholders, calibrated per R7):

| Key | Default | Meaning |
|---|---|---|
| `port` | 22 | the SSH port |
| `min_attempts` | 20 | completed connections to `port` within the record's horizon |

- **Completed connections only.** A hping3 SYN flood or a SYN scan on port 22 completes nothing, so it
  never reaches `min_attempts`; `syn_flood` and `port_scan` report those. A real SSH connection
  always completes its handshake before the first password.
- A record without the feature (old JSONL) reads as `{}` and does not fire.
- While the brute force goes on, every window stays above the threshold; the `AlertFilter` cooldown (30 s)
  removes the repeats. If a block is refused or fails, the next alert after the cooldown tries again
  (as in 2B).
- Evidence: `attempts_in_horizon` (the completed count), `new_conns_in_horizon` (from
  `recent_new_conns_per_port`), `horizon_seconds` (from `recent_horizon_seconds`), this window's
  completed connections to `port`, `min_attempts`, `port`.
- `check_config`: `min_attempts >= 2`, `1 <= port <= 65535`.
- One connection can carry up to `MaxAuthTries` password attempts (6 by default), and the Defender
  cannot see inside the encrypted session. The rule counts connections, not passwords: a limitation.

### R4: regression on the committed lab captures (A2)

The new features and rules must not change anything the four old rules do.

- **Inputs:** the committed lab captures: `data/calibration/*.jsonl` (baseline, port scan, SYN, UDP and
  ICMP flood), `tests/fixtures/*_lab.jsonl` (including the spread15 run), and
  `tests/fixtures/portscan_lab.pcap` through the new extractor.
- **Golden alerts:** before any code change on the branch, run the current detector over these inputs and
  commit the alerts as `tests/data/lab_alerts_golden.json` (a script next to `regenerate_golden.py`,
  same "regenerate deliberately" rule).
- **Test:** the full detector (all rules, the default `AlertFilter`) over the same inputs gives exactly the
  golden alerts, and no `http_flood` or `ssh_bruteforce` alert on any of them.
- The JSONL captures predate the new features, so on them the new rules read zeros; they prove that the
  old alerts are unchanged. The PCAP goes through the new extractor, so it is the input that proves the
  new features stay silent on a real scan.
- The rule contract in `base.py` is **not** changed (A1).

### R5: the blocking channel is independent of the attack (D6)

1. **A separate sshd for the agent on the Victim.** A second sshd instance, `ptyxiaki-agent-sshd.service`,
   with its own config `/etc/ssh/sshd_config_ptyxiaki`: `Port 2222`, `ListenAddress 192.168.56.20`,
   `AllowUsers kostas@192.168.56.30` (A3: only the agent user, and only from the Defender),
   `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AuthenticationMethods publickey`;
   its host keys may be the same files as the main sshd. It has its own
   `MaxStartups`, so a brute force against port 22 cannot fill its slots. The `authorized_keys` line
   (forced command, `from="192.168.56.30"`) is unchanged. The main sshd on port 22 stays the attack
   target with its defaults.
2. The Defender uses `--mitigate ssh://kostas@192.168.56.20:2222` (the port is already supported by
   `runner_from_target()`). `docs/running-live.md` and `docs/lab-setup.md` switch to it.
3. **ControlMaster health.** `SshRunner.run()` checks the master (`ssh -O check`) before a command. If the
   master is gone, it re-opens it once, logs a WARNING, and counts it (`ssh_master_restarts` in the
   summary). A failed re-open falls back to a direct connection, as today.
4. The `allow` set on the Victim already accepts .30 before the blocklist; no change.
5. Measured in acceptance (section 4): during each attack, `status` from the Defender every 1 s never
   fails, and its round trip is recorded.

### R6: Victim setup, test user and traffic scripts

**Victim (docs/lab-setup.md, new section "Phase 2C").** Install `apache2` while the NAT cable is plugged
in, then unplug it (safety checklist). Serve a small static test site committed in the repo under
`scripts/victim/site/` (an `index.html` with about 10 assets: CSS, JS, images), so a benign page load
looks like a browser's burst of requests. Apache access log stays on (ground truth for R8).

**Test user (D3).** `ptyxtest`, created only for the brute force:

- no sudo, shell `/usr/sbin/nologin`, so a guessed password gives no shell (authentication happens before
  the shell, so hydra still sees a success);
- password authentication on port 22 only for this user: `Match User ptyxtest` →
  `PasswordAuthentication yes`; for everyone else it stays as it is;
- its password stays in the committed wordlist `scripts/attacks/wordlists/ssh_small.txt` at **entry 200**
  (of about 250), so the acceptance can show that the block came **before** hydra reached it (A3). The
  password is a lab-only value, used nowhere else;
- never the agent user (`kostas`), never reachable on port 2222 (`AllowUsers kostas@192.168.56.30` there);
- **lifetime (A3):** the user stays until the end of Phase 4 (the LLM and hybrid evaluations reuse the
  brute force), then it is deleted (`sudo userdel -r ptyxtest` and the `Match User ptyxtest` block
  removed). `docs/lab-setup.md` records this with the removal commands.
- If the Victim's `sshd -V` is 9.8 or later, set `PerSourcePenalties no` on port 22 during lab runs and
  record it: otherwise sshd throttles the attacker itself and the measurement is no longer about the
  detector.

**Scripts (`scripts/attacks/`, all sourcing `common.sh` and calling `lab_guard`):**

| Script | Runs on | Tool | Purpose |
|---|---|---|---|
| `http_flood.sh` (+ `http_flood.py`) | Attacker | Python standard library | HTTP GET flood: `--rate` req/s, `--duration`, `--keepalive on/off`, `--workers`. Rate-limited and bounded like the other floods. |
| `ssh_bruteforce.sh` | Attacker | hydra | `-l ptyxtest -P wordlists/ssh_small.txt -t N -s 22`, bounded by the wordlist and `timeout`. |
| `benign_web.sh` | Attacker | curl | N simulated users: fetch the page plus its assets, think time 1-5 s, `--duration`. |
| `benign_ssh.sh` | Attacker | ssh | a few real logins with `ptyxtest`, including 3 wrong passwords then the right one; one `scp`. |

The benign scripts run on the Attacker because it is the only client in the lab until Phase 2D; the
captures are labelled by time and by script, not by host.

### R7: calibration (D7)

Captures go through `scripts/attacks/capture.sh` on the Defender, JSONL committed under
`data/calibration/` (as in 2A.2). Report: `experiments/calibration-2c1-<date>.md`.

| Run | Parameters | What it fixes |
|---|---|---|
| benign web, light | 2 users, 120 s | noise floor for `http_requests` |
| benign web, busy | 10 users, think time 0.5-2 s, 120 s | the highest benign request rate: `min_http_rate` must sit above it |
| benign SSH | `benign_ssh.sh` | the highest benign `recent_completed_conns_per_port["22"]` |
| HTTP flood | 20, 50, 200 req/s; keep-alive on and off; 30 s each | the lowest flood rate that must fire |
| SSH brute force | hydra `-t 1` and `-t 4`, 60 s each | attempts per horizon at the slowest and a normal pace |
| SYN flood on 80 and on 22 | existing `syn_flood.sh`, 20 s | `http_flood` and `ssh_bruteforce` stay silent |
| Phase 2A.2 PCAPs replayed (A5) | the six 2A.2 PCAPs on the Defender, through the new extractor | same old alerts as the 2A.2 report; no `http_flood` or `ssh_bruteforce`, above all on the SYN flood to port 80 |

Threshold method as in 2A.2: put the threshold between the highest benign value and the lowest attack
value, with the margin to each side stated in the report. Where no gap exists, say so and state which
error was preferred. The slowest attack that stays under the threshold (low-and-slow) goes into the
report as a known limitation, with its measured rate.

### R8: observability

- The alert summary and the mitigation log need no new fields: the new attack types flow through the
  existing path.
- Summary counter from R5: `ssh_master_restarts`.
- For the thesis: compare `http_requests` over the flood with the count of requests from .10 in the
  Victim's Apache access log for the same interval (a sanity check of the feature, reported in the
  calibration report).

## 3. Tests

- **Extractor, per window:** pure SYN vs SYN-ACK vs retransmitted SYN for `new_conns`; the top-10 cap and
  its tie order; `http_requests` for one request, pipelined requests, a non-HTTP payload on port 80, an
  HTTP-looking payload on another port, a segment without payload; `completed_conns_per_port` for a full
  handshake, a SYN answered by RST, and a handshake whose ACK lands in the next window (counted once,
  A4); a SYN whose ACK comes two windows later is not counted; the per-IP and total half-open caps.
- **Extractor memory:** the `recent_*` sums over several windows; a window drops out after 60 s of record
  time; the per-IP entry cap; the 4096-IP cap (eviction, one WARNING, the counter); packet time, not wall
  clock (the same PCAP shifted by a day gives the same features); two aggregators over the same packets
  give identical records; old JSONL loads with defaults; golden file regenerated.
- **`http_flood`:** fires at and above the rate, not below; `check_config`; a SYN flood PCAP on port 80
  does not fire it; the rule input comes from the real extractor (as the other rule tests do).
- **`ssh_bruteforce`:** fires at `min_attempts`, not below; a SYN flood on port 22 does not fire it (no
  completed connections); a record without the feature does not fire; `check_config`; input from the
  real extractor.
- **Regression (R4):** the golden alerts over the committed lab captures are unchanged, and no new-rule
  alert appears.
- **Runner:** master check, re-open once, fall back to a direct connection, `ssh_master_restarts` counted
  (subprocess mocked, as in `test_runner.py`).
- **End-to-end replay:** a test-built PCAP with a brute-force shape (short TCP sessions to 22 with ACKs
  and payload, every 0.5 s for 40 s) through the detector with `--mitigate dry-run` gives one block for
  the source, and a benign SSH shape (3 sessions in 60 s) gives none. The same for an HTTP flood and a
  benign page load.
- Extend `tests/test_pcap_cli_fresh.py` if a new CLI flag appears.
- Full suite green on Windows.

## 4. Acceptance (live, with the user)

1. Victim setup done per the new section of `docs/lab-setup.md`; from the Defender,
   `ssh -p 2222 -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status` works, and password logins on 2222 are
   refused.
2. Calibration captures of R7 recorded and the thresholds set; replay of them on the Defender gives the
   offline results.
3. Detector live with `--mitigate ssh://kostas@192.168.56.20:2222` and default policies:
   - **HTTP flood** at the calibration rate: block applied, `ipmac: "verified"`, attack-to-block time,
     and the Apache log shows no more requests from .10 after the block (as "0 Victim replies" in 2B);
   - **SSH brute force** with hydra `-t 4`: block applied **before** hydra reaches the password, time from
     the first attempt to the block, hydra reports no valid password;
   - **benign web (busy) and benign SSH** with mitigation on: 0 alerts, 0 blocks;
   - during both attacks, `status` every 1 s from the Defender: 0 failures, max round trip recorded;
   - once, kill the ControlMaster during the brute force: `ssh_master_restarts: 1`, the block still lands.
4. Record the numbers in `experiments/` (new report for 2C.1, same format as the 2B one). Ask the user for
   the measured numbers before merging.

## 5. Docs

- `docs/specs/phase-2c1-http-ssh.md` = this file.
- `docs/lab-setup.md`: Apache, the test site, `ptyxtest`, the second sshd on 2222. It states that
  `ptyxtest` stays until the end of Phase 4 and gives the commands that delete it then.
- `docs/running-live.md`: the new target port, and how to run the new scripts.
- `scripts/attacks/README.md`: the four new scripts in the table.
- `CLAUDE.md`: Progress entry for 2C.1; Roadmap splits item 3 into 2C.1 (this) and 2C.2 (Slowloris, flow
  table); repository structure lists the new rules and `scripts/victim/`.
- Thesis limitations (for the Cowork side): plaintext HTTP only; no TCP reassembly, so request-looking
  bytes inside a request body inflate `http_requests` (calibration sets the threshold above benign);
  connections, not passwords; the low-and-slow rate under the threshold; the first 60 s of a run
  undercount the `recent_*` features; the benign client is the Attacker VM until 2D.

## 7. Notes from the code review (2026-09-30)

Findings fixed in the follow-up commit:

- The per-port size cap could drop a monitored service port (22, 80) out of a record when ten other
  ports were busier, so `ssh_bruteforce` would read 0 on the very port under attack (e.g. a connect-scan
  plus a brute force from one source). `_top_ports` now always keeps `MONITORED_PORTS` when they carry a
  count. A `ssh_bruteforce` configured to a non-standard port is still a gap: `MONITORED_PORTS` lists the
  standard 22 and 80, matching the rule defaults; a non-default port must be added there too.
- A pure SYN retransmitted across a window boundary was counted as a new connection again. `new_conns`
  now skips a SYN whose tuple is still half-open (pending) from an earlier window; a genuine reconnect
  uses a fresh source port and still counts.

Left as trade-offs for the live session to decide (they touch the RQ2 attack-to-block path, not
correctness; blocks still land either way):

- `SshRunner` re-opens a dead ControlMaster once; if that re-open fails it degrades to a direct
  connection per block for the rest of the run rather than retrying every block. Avoids a reopen storm;
  costs latency during a sustained outage.
- `run()` does a local `ssh -O check` before each block. Cheap on a healthy socket, but it is an extra
  fork/exec on the measured path; a short liveness cache would remove it if the measurements show it
  matters.

## 6. Out of scope

- Slowloris and the per-flow table (2C.2).
- HTTPS, and any Apache-side defence (`mod_evasive`, `mod_reqtimeout` tuning): the thesis measures the
  network-level detector, not the web server.
- fail2ban or any log-based detection on the Victim.
- Blocking by MAC, or rate limiting instead of blocking.
