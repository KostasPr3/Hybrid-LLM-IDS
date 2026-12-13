# Phase 2B spec: mitigation - block the attacker on the Victim's firewall

Status: accepted (live acceptance passed 2026-09-28, `experiments/mitigation-acceptance-2026-09-28.md`) · Date: 2026-09-28
Branch: `phase-2b-mitigation` off `main` (d00b246).

## 1. What this phase is

A reactive IPS. The Defender (192.168.56.30) detects passively: it sniffs the host-only
segment in promiscuous mode and is not inline, so it cannot drop a packet itself. When the
detector emits an alert, Phase 2B asks a small firewall agent on the **Victim**
(192.168.56.20) over SSH to add the alert's source address to an nft blocklist. From then
on, the Victim's kernel drops that address's packets for a fixed time.

The attacker's packets still cross the wire after the block. The Defender keeps seeing them,
and the detector keeps alerting on them. What changes is that they no longer reach the
Victim's stack. That is what the measurement in section 6 checks.

## 2. Requirements

1. **Never block a protected or whitelisted host** (.20, .1, .30), even if an alert names it.
   The check is in the firewall code, not only in `AlertFilter`.
2. **The control channel is never cut:** the Victim's firewall always accepts the Defender.
3. **No silent failure:** a block that does not apply is reported explicitly, retried, and
   counted in the summary.
4. **One interface, two ways to enforce:** remote (SSH) and local. An agent on the Victim, or
   an inline box later, then becomes a configuration change.
5. **RQ2 measurement:** time from attack start to block, and confirmation that the traffic
   stops.

## 3. Decisions (approved 2026-09-27; point 5 revised 2026-09-28)

### 3.1 nftables named set, not a rule per IP, not ipset

The agent keeps its ruleset in its own table, `inet ptyxiaki`:

```
table inet ptyxiaki {
    set allow     { type ipv4_addr; elements = { 192.168.56.1, 192.168.56.20, 192.168.56.30 } }
    set blocklist { type ipv4_addr; size 4096; flags timeout; counter; }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @allow accept
        ip saddr @blocklist drop
    }
}
```

- The set gives one lookup per packet, whatever the number of blocks, and an atomic
  `add element` per block.
- The kernel expires each element on its own.
- Each element has its own drop counter. That counter is the evidence that the attack stops.
- The table is ours alone. It never edits ufw or any other table, and teardown is a single
  `delete table`.
- Ubuntu 24.04's iptables already runs on the nft backend. ipset would add a package and
  iptables glue for nothing.
- `priority filter - 10` runs before the default filter chains. A drop is final in any base
  chain, so another table cannot undo our drop. An `accept` here does not override a drop in
  another table either, and that is correct.

### 3.2 How long a block lasts, and how it is lifted

- **Default `--block-ttl 300` s.** The agent accepts 1 to 86400 s. The Victim's kernel keeps
  the timeout, so a block expires even if the Defender crashes. It fails open and leaves no
  stale blocks.
- **Manual removal:** `python -m ptyxiaki.mitigate unblock IP` removes one address, and
  `python -m ptyxiaki.mitigate flush` deletes the whole table.
- **`setup` recreates the table from scratch.** A new detector run therefore starts with an
  empty blocklist, the same state as its own `Firewall` object.

### 3.3 No double block

`Firewall` keeps a map from IP to expiry time. An alert for an address that is still blocked
does not add a second block. It **refreshes** the timeout, which is counted as
`blocks_refreshed`. Refreshes are the normal case, because the passive Defender keeps alerting
on the attacker's packets that are still on the wire. The AlertFilter cooldown (30 s per rule
and source) already limits how often that happens.

The agent's `block` command is the same for a new block and a refresh: `add` + `delete` +
`add` with the timeout, in one nft transaction. The first `add` makes the `delete` safe. An
nft set holds each address once, so even if the Python state were lost, no duplicate could
appear.

### 3.4 Victim access: a forced-command agent, not free nft (revised 2026-09-28)

The first draft gave the Defender `sudo nft` on the Victim, which means root over the whole
Victim firewall. It was replaced before implementation:

- **The agent program.** `/usr/local/bin/ptyxiaki-fw-agent` (`src/ptyxiaki/mitigate/agent.py`,
  standard library only) is installed root-owned, mode 0755.
- **The Defender's key is bound to it.** In the Victim's `authorized_keys`, the key is
  restricted to the agent as a forced command:

  ```
  restrict,from="192.168.56.30",command="/usr/local/bin/ptyxiaki-fw-agent" ssh-ed25519 AAAA... ptyxiaki-fw@defender
  ```

  The key works only from the Defender's address, only runs the agent, and gets no pty and
  no forwarding.
- **sudoers allows only the agent:**
  `kostas ALL=(root) NOPASSWD: /usr/local/bin/ptyxiaki-fw-agent`.
- **The accepted commands.** The agent accepts only these five, and exits 2 on anything else:

  | Command | Effect |
  |---|---|
  | `setup` | create the table from scratch |
  | `status` | print the table |
  | `flush` | delete the table |
  | `block IP TTL` | block IP for TTL seconds |
  | `unblock IP` | remove IP from the blocklist |

- **Validation.** It refuses anything that is not an ASCII dotted-quad IPv4 address inside
  `192.168.56.0/24`. It also refuses the network and broadcast addresses and the protected or
  whitelisted hosts, which are fixed in the agent, not supplied by the caller. A TTL must be
  a whole number of seconds from 1 to 86400. A command line may be at most 128 characters.
- **The agent writes all nft scripts itself,** and they touch only `inet ptyxiaki`.
- **Privilege, step by step:**
  1. The forced command runs as `kostas` and validates `SSH_ORIGINAL_COMMAND`.
  2. sudo drops that variable from the environment, so the agent re-executes itself as
     `sudo -n /usr/local/bin/ptyxiaki-fw-agent <canonical words>`. The fixed path matches the
     sudoers rule.
  3. The root instance validates again. `kostas` can call sudo directly with arguments of
     their choosing, so the root path cannot trust its caller.
- **Audit.** Every action and every refusal goes to syslog (the auth facility) and to stderr.

## 4. Design

| File | Role |
|---|---|
| `mitigate/agent.py` | The Victim-side agent: validation, nft scripts, the sudo re-exec, and the audit. It runs as a standalone script and is also importable (tests, `LocalRunner`). |
| `mitigate/runner.py` | The `Runner` protocol, `run(command_words) -> stdout`, with three implementations: `SshRunner` (sends the words over SSH to the forced command), `LocalRunner` (runs the agent on this machine) and `DryRunRunner`. `runner_from_target()` maps `--mitigate ssh://user@host[:port] \| local \| dry-run` to one of them. Every failure raises `MitigationError`; an agent refusal (exit 2) raises `MitigationRefused`. |
| `mitigate/firewall.py` | `Firewall`: the never-block guard (the first of two; the agent holds the second), the lab-network lock, IP-to-expiry state, retries, events and `stats`. |
| `mitigate/worker.py` | `MitigationWorker`: a thread with a queue, so SSH round trips and retries never stall capture or detection. `close()` drains the queue. |
| `mitigate/__main__.py` | Operator CLI: `setup`, `status`, `unblock IP`, `flush`. |
| `mitigate/measure.py` | Offline RQ2 measurement from a tcpdump PCAP and the mitigation log. |
| `detect/rules/__main__.py` | New options `--mitigate`, `--block-ttl`, `--ssh-key`, `--ssh-known-hosts`, `--agent` and `--mitigation-log`. Mitigation counters appear in the summary. Mitigation is **off** unless `--mitigate` is given. |

### SSH details

- **Command:** `ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes
  [-i KEY -o IdentitiesOnly=yes] [-o UserKnownHostsFile=FILE] user@host -- block 192.168.56.10 300`.
- **No stdin, no script:** each word is `shlex.quote`d, and the agent splits
  `SSH_ORIGINAL_COMMAND` with `shlex`, so the words arrive unchanged. No remote shell ever
  sees them.
- **Why `--ssh-key` and `--ssh-known-hosts`:** the detector runs under `sudo`, so a bare `ssh`
  would use `/root/.ssh`. The operator's own files have to be named explicitly.
- **One shared connection:** a single master connection (`ControlMaster=yes`,
  `ControlPersist`, `-N`) opens at start. Its socket is in a private `mkdtemp` directory
  (0700). Every call reuses it with `ControlMaster=no`, so a block costs one round trip
  instead of a handshake, and that time is part of RQ2. Because of `-N`, the master opens no
  session, so the forced command does not run for it.
- **If the master fails:** each call opens its own connection. That only costs latency, and a
  WARNING says so.
- **The target is parsed strictly:** a user or host that starts with `-`, or contains
  whitespace, is rejected, so it cannot be read as an ssh option.

### Never-block set (Defender side)

`never_block` is built from four parts:

- the fixed floor `DEFAULT_NEVER_BLOCK` = `DEFAULT_WHITELIST` ∪ `DEFAULT_PROTECTED_HOSTS` ∪
  `{CONTROL_HOST}` = {.1, .20, .30};
- the `--whitelist` addresses;
- the `--protected-hosts` addresses;
- the SSH target's host.

Command-line options can add to the set but never remove from it. `--whitelist ''` switches
off alert filtering, not the firewall guard.

`Firewall.block()` also refuses:

- anything that is not a valid IPv4 address;
- anything outside `192.168.56.0/24`;
- the network (.0) and broadcast (.255) addresses.

Every refusal is logged at WARNING and counted as `blocks_refused`.

The agent keeps its own copy of the floor as `agent.NEVER_BLOCK`. A test checks that the two
copies match.

### Failure handling

- **Retries:** up to three attempts, with waits of 0.5 s and 1 s between them.
- **Every failed attempt** is logged at ERROR and counted in `block_retries`.
- **An agent refusal is not retried,** because the same command would be refused again. It
  becomes `block_failed` at once, with the agent's reason in `error`.
- **A block that fails after its attempts,** or is refused, emits a `block_failed` event and
  counts in `blocks_failed`. The summary then prints `WARNING: N blocks FAILED - those
  attackers were not blocked`. The address is not marked as blocked, so the next alert for it
  tries again.
- **A failed `setup` at start makes the detector exit 2.** A detector that was asked to
  mitigate but runs without a working firewall would look exactly like one that is protecting
  the host.

### Mitigation log (`--mitigation-log`, JSONL, one event per line, flushed)

```
{"event": "block_applied|block_refreshed|block_refused|block_failed|unblocked",
 "ip", "rule", "attack_type", "window_start", "window_end",
 "t_alert", "t_applied", "attempts", "ttl", "error"}
```

- `t_alert` is the Defender's wall-clock time when the alert was handed to the worker.
- `t_applied` is the time after the agent returned success.

## 5. Security notes and limitations

- **What the Defender's key can do on the Victim.** It can do exactly the five agent
  commands, only from 192.168.56.30, and only on the `inet ptyxiaki` table. It cannot run
  arbitrary nft, change other firewall tables, or block the protected hosts. A compromised
  Defender can still:
  - block any other lab address for up to 24 h;
  - flush our table, which lifts every block.

  Both are within the agent's purpose.
- **The `kostas` account on the Victim can run the agent as root** (sudoers). The agent
  validates its own arguments as root, so this grants the same five commands and nothing
  more. The agent file must stay root-owned and not writable by `kostas`: a writable agent
  would be root for `kostas`.
- **Spoofed sources.** A spoofed source address can make us block an innocent lab host.
  Spoofing a protected or whitelisted address is refused, on both machines. A flood from random
  spoofed sources (`hping3 --rand-source`) cannot be stopped by blocking sources at all. The
  `size 4096` cap and the timeout bound the damage: once the set is full, further blocks fail
  and are reported. This is a known limit of reactive source-address blocking, and it belongs
  in the evaluation.
- **Host keys are checked strictly and BatchMode is on,** so an unknown host key fails the
  call instead of prompting.

## 6. RQ2 measurement

```
python -m ptyxiaki.mitigate.measure --pcap run.pcap --log mitigation.jsonl [--victim 192.168.56.20]
```

The tool prints one JSON line per `block_applied` event with these fields:

- `t_first`: the first packet from the attacker to the Victim, after any earlier block of the
  same address has expired;
- `detection_s = t_alert - t_first`;
- `mitigation_s = t_applied - t_alert`;
- `attack_to_block_s`, the sum of the two above;
- the attacker's packets and the Victim's replies, counted before and after `t_applied`.
  The "after" count runs until the block ends, and refreshes extend that end.

Both inputs come from the Defender's clock, so the VMs need no clock synchronisation.

"The traffic stops" is shown two independent ways:

1. `victim_replies_after` is about 0. A handful of replies can still be in flight at the
   moment the block lands.
2. The element's drop counter in `python -m ptyxiaki.mitigate status` rises.

## 7. Requirement traceability

| # | Requirement | Code | Tests |
|---|---|---|---|
| 1 | Never block a protected/whitelisted host, checked in firewall code | Defender: `firewall.py` `DEFAULT_NEVER_BLOCK`, `build_never_block()`, `Firewall.refusal_reason()`, the refusal branch of `Firewall.block()`; `detect/rules/__main__.py::start_mitigation()` adds the CLI lists on top of the floor. Victim: `agent.py` `NEVER_BLOCK`, `parse_ip()`, validated again in the root instance | `test_firewall.py::test_refuses_the_lab_hosts_even_with_an_empty_never_block_argument`, `::test_refuses_extra_never_block_hosts`, `::test_refuses_out_of_lab_invalid_and_injection_strings`; `test_agent.py::test_refuses_bad_or_protected_addresses`, `::test_the_root_instance_validates_again`, `::test_the_agent_and_the_defender_agree_on_the_never_block_set`; `test_mitigation_pipeline.py::test_detector_blocks_the_attacker_and_refuses_the_victim_even_with_filtering_off` |
| 2 | Control channel never cut | `firewall.py::CONTROL_HOST` in the floor; `agent.py` `NEVER_BLOCK` contains .30, and `setup_script()` checks `allow` before `blocklist`; the key is bound with `from="192.168.56.30"` | `test_agent.py::test_setup_accepts_the_allow_set_before_the_blocklist_drops`, `::test_refuses_bad_or_protected_addresses[192.168.56.30]`; `test_firewall.py::test_the_control_host_is_in_the_floor_whatever_the_caller_passes`; live: SSH from .30 to .20 works during a block (section 8) |
| 3 | No silent failure: report, retry, count | `Firewall._run_with_retries()`, the `block_failed` branch of `Firewall.block()`, `Firewall.stats`; `runner._run()` turns every failure into `MitigationError` / `MitigationRefused`; `MitigationWorker._loop()` counts crashes; the `print_summary()` warning; exit 2 on a failed setup; agent exit codes 1 and 2 plus the syslog audit | `test_firewall.py::test_a_flaky_runner_is_retried_and_the_retries_are_counted`, `::test_a_permanent_failure_is_reported_counted_and_retried_on_the_next_alert`, `::test_an_agent_refusal_is_reported_as_failed_and_not_retried`, `::test_a_failed_setup_raises`, `::test_a_broken_event_sink_does_not_stop_the_block`; `test_runner.py::test_failures_become_mitigation_errors`, `::test_an_agent_refusal_is_a_mitigation_refused`; `test_agent.py::test_an_nft_failure_exits_1`; `test_mitigation_pipeline.py::test_detector_summary_flags_failed_blocks`, `::test_detector_exits_2_when_mitigation_setup_fails`, `::test_worker_close_drains_every_queued_alert` |
| 4 | One interface, remote and local | `runner.py`: the `Runner` protocol, `SshRunner`, `LocalRunner`, `DryRunRunner`, `runner_from_target()`. Both real transports reach the same agent with the same command words | `test_runner.py::test_ssh_runner_sends_only_the_agent_command_words`, `::test_local_runner_runs_the_same_agent`, `::test_runner_from_target_picks_the_implementation`, `::test_parse_ssh_target_rejects_malformed_and_option_like_values`; `test_mitigation_pipeline.py::test_operator_cli_setup_status_unblock_flush_dry_run` |
| 5 | RQ2: attack-to-block time, traffic stops | `t_alert` stamped in `MitigationWorker.submit()`, `t_applied` in `Firewall.block()`, the `--mitigation-log` JSONL; `measure.py::measure()`; the per-element counters from `agent.setup_script()`, shown by `status` | `test_measure.py::test_measure_splits_attack_to_block_and_counts_traffic_around_the_block`, `::test_a_refresh_extends_the_after_window`, `::test_a_second_block_measures_from_after_the_first_expired`, `::test_cli_reads_a_pcap_and_a_mitigation_log`; `test_mitigation_pipeline.py::test_worker_stamps_t_alert_on_submit`; `test_firewall.py::test_block_applies_and_reports_times` |

What the agent must refuse is covered by `test_agent.py::test_refuses_unknown_commands_and_wrong_arity`,
`::test_refuses_bad_or_protected_addresses`, `::test_refuses_bad_ttls` and
`::test_refuses_hostile_ssh_command_lines`, which covers shell metacharacters, command
chaining, unbalanced quotes, over-long lines and a protected address.

## 8. Acceptance (live, Defender + Victim, with the user)

1. **Victim setup, once:** follow `docs/lab-setup.md` (install the agent, bind the key, add the
   sudoers rule).
2. **Check the agent from the Defender:**
   - `ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status` should say the table does not exist yet (exit 1).
   - `ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 'nft list ruleset'` and `ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 bash` must be
     refused (exit 2). The refusal must appear in `journalctl -t ptyxiaki-fw-agent` on the
     Victim.
   - Then run `python -m ptyxiaki.mitigate setup --target ssh://kostas@192.168.56.20 --ssh-key
     ~/.ssh/ptyxiaki_fw`, and then `status`.
3. **Run the attack:**
   - Start tcpdump on the Defender.
   - Start the detector with `--mitigate ssh://kostas@192.168.56.20 --mitigation-log ...`
     (`docs/running-live.md`).
   - Run `port_scan.sh`, then `syn_flood.sh`, from the Attacker.
4. **Check the block:**
   - `status` shows the attacker with a rising counter.
   - `ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 status` from the Defender still works during the block.
   - `measure.py` gives `attack_to_block_s` and `victim_replies_after` of about 0.
5. **Negative test:**
   - Run the detector with `--whitelist '' --protected-hosts ''` during `syn_flood.sh`. With
     filtering off, the Victim's own RST/ACK replies raise a `port_scan` alert naming .20 as
     the source. The Defender's guard must answer it with `block_refused`, and no .20 entry
     may appear in the set.
   - Also send `ssh -i ~/.ssh/ptyxiaki_fw kostas@192.168.56.20 block 192.168.56.20 300` by hand. The agent must
     refuse it (exit 2), which is the second guard.
   - `flush` must remove the table: `sudo nft list tables` on the Victim no longer shows
     `ptyxiaki`.
6. **Record the numbers** in `experiments/`, as with the calibration.
