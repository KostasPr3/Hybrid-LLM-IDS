# Mitigation live acceptance — 2026-09-28

Live acceptance of Phase 2B (spec `docs/specs/phase-2b-mitigation.md`, section
8): the detector on the Defender blocks the attacker on the Victim's firewall
through the forced-command agent. Result: **passed**. The Defender ran
`d0d412d`.

## Method

Victim setup as in `docs/lab-setup.md` ("Mitigation channel"). For each run,
tcpdump on the Defender captured the whole run while the detector ran live with
`--mitigate ssh://kostas@192.168.56.20 --mitigation-log ...`
(`docs/running-live.md`). The Attacker (192.168.56.10) ran `port_scan.sh` and
`syn_flood.sh` from `scripts/attacks/`. RQ2 numbers come from
`python -m ptyxiaki.mitigate.measure` over the PCAP and the mitigation log. Both
inputs use the Defender's clock. The drop counter was read with
`python -m ptyxiaki.mitigate status`.

## RQ2: attack-to-block time

| Run | `detection_s` | `mitigation_s` | `attack_to_block_s` |
|---|---|---|---|
| SYN flood | 2.529 | 0.433 | **2.963** |
| Port scan | 2.484 | 0.211 | **2.695** |

`detection_s` (first attack packet to alert) is almost all of the total. It is
bounded by the 2.0 s window plus the time the window takes to seal. The block
itself (`mitigation_s`, alert to rule applied over SSH) takes 0.2–0.45 s, and
the shared ControlMaster connection means that includes no SSH handshake.

## RQ2: the traffic stops

| Run | attacker pkts before / after | Victim replies before / after | nft drop counter |
|---|---|---|---|
| SYN flood | 2186 / 6785 | 2155 / **0** | 6816 pkts / 272640 B |
| Port scan | 1002 / 0 | 1001 / 0 | 0 |

- **SYN flood.** The Victim stopped answering at the block: **0 replies** after
  `t_applied`, against 2155 before. The attacker kept sending: the Defender
  captures passively, so it still sees the flood (6785 packets). On the Victim,
  the blocklist element's counter shows 6816 packets dropped. That agrees with
  the Defender's "after" count to within 31 packets (0.5 %), from two
  independent sources. 272640 B / 6816 = 40 B per packet, which is a bare
  IPv4 + TCP SYN from hping3.
- **Port scan.** nmap finished in about 2.5 s, before the block landed at
  2.695 s, so no traffic was left to stop. The counter stays at 0 and the
  "after" counts are 0 because the scan had ended, not because of the block.
  This run measures the latency only. The SYN flood run is the one that shows
  the block stopping traffic.

Captures: SYN flood 11130 packets, port scan 2007 packets, **0 kernel drops**
in both.

## Detector counters

| Run | alerts raised | fired | suppressed | blocks |
|---|---|---|---|---|
| SYN flood | 7 | 1 `SYN_FLOOD` | 4 cooldown, 2 protected host | requested 1, applied 1, refreshed 0, refused 0, failed 0 |
| Port scan | 1 | 1 `PORT_SCAN` | — | applied 1 |

The 2 protected-host suppressions are the Victim's reply traffic, which the
`AlertFilter` drops as designed (see the calibration report).

## Negative test: the never-block guard

- **Defender guard.** The detector ran with `--whitelist '' --protected-hosts ''`
  during `syn_flood.sh`, so nothing filtered the Victim's reply traffic.
  Result: 2 blocks requested, 1 applied (192.168.56.10) and **1 refused
  (192.168.56.20)**. No .20 entry appeared in the set.
- **Agent guard.** `block 192.168.56.20 300`, sent by hand over the key, was
  refused by the agent with `refused: ... is a protected or whitelisted host`,
  exit 2.

Requirement 1 therefore holds at both layers, as the spec requires.

## Channel checks

- `bash` and `nft list ruleset` sent over the key: refused with exit 2. The
  refusals are logged in `journalctl -t ptyxiaki-fw-agent` on the Victim.
- `status` from 192.168.56.30 worked during every block, so the control
  channel was never cut (requirement 2).
- A block expired on its own when its TTL ran out.
- `flush` removed the `inet ptyxiaki` table.

## Found and fixed during acceptance

`measure.py` opened `PcapReader` before any Scapy layer module was imported.
The reader resolves the link type when it opens the file, so a real tcpdump
capture (link type 1, Ethernet) was read as Raw packets. `t_first` came out
null and every count was 0. The fix is in `d0d412d`: `main()` imports
`scapy.layers.inet` first. A new test, `tests/test_pcap_cli_fresh.py`, runs
the PCAP CLIs in a fresh interpreter, where this bug is visible. The numbers
above were measured after the fix.

## Limitations for the thesis

- Detection dominates the time to block (about 2.5 s of about 3 s). A shorter
  window would reduce it but raise noise; the calibration used 2.0 s.
- A short attack can finish before the block, as the port scan did. Reactive
  blocking then protects only against the attacker's next attempt, until the
  TTL expires.
- Blocking works per source IP. A spoofed source can get an innocent lab host
  blocked, and a flood from random spoofed sources cannot be stopped this way
  (spec section 5).

## UDP flood, ICMP flood and TTL expiry (2026-09-29)

Addendum measured live on 2026-09-29 with the Defender on `main` `562fea0`,
same method as above. The Attacker ran `udp_flood.sh` and `icmp_flood.sh`
from `scripts/attacks/`. Screenshots are in
`docs/figures/lab/2026-09-29_phase2b_addendum/`.

### RQ2: attack-to-block time

| Run | `detection_s` | `mitigation_s` | `attack_to_block_s` |
|---|---|---|---|
| UDP flood | 1.733 | 0.853 | **2.586** |
| ICMP flood | 3.252 | 0.448 | **3.700** |

The ICMP flood took 3.25 s to detect because its first window was partial and
stayed under the threshold. The alert came at the next window.

### RQ2: the traffic stops

| Run | attacker pkts before / after | Victim replies before / after | nft element counter |
|---|---|---|---|
| UDP flood | 2265 / 9357 | 9 / **0** | 9538 pkts / 267064 B |
| ICMP flood | 2731 / 6083 | 2687 / **0** | 6127 pkts / 171556 B |

- **UDP flood.** The Victim sent only 9 replies before the block because the
  kernel rate-limits its ICMP port-unreachable messages. It sent 0 after.
  267064 B / 9538 = 28 B per packet: IPv4 + UDP header with no payload.
- **ICMP flood.** The Victim answered 2687 echo requests before the block and
  0 after. 171556 B / 6127 = 28 B per packet: IPv4 + ICMP header.
- **Counter above the PCAP.** The nft counter exceeds the PCAP "after" count
  by 181 packets (UDP) and 44 packets (ICMP). The element is live on the
  Victim before the Defender stamps `t_applied` on the SSH reply, so packets
  in that gap are dropped but counted as "before". `attack_to_block_s` is
  therefore an upper bound.

Captures: UDP flood 11635 packets, ICMP flood 11505 packets, **0 kernel
drops** in both.

### Detector counters

| Run | alerts raised | fired | suppressed | blocks |
|---|---|---|---|---|
| UDP flood | 6 | 1 `UDP_FLOOD` | 5 cooldown | applied 1, failed 0 |
| ICMP flood | 7 | 1 `ICMP_FLOOD` | 4 cooldown, 2 protected host | applied 1, failed 0 |

### TTL expiry

Five minutes after the UDP-flood block, `status` shows the blocklist set with
no elements, while the rule counter still reads 9538
(`06_ttl_expired_blocklist_empty.png`). The block expired on its own and
nothing else was removed.

### Summary of all four attacks

| Run | `detection_s` | `mitigation_s` | `attack_to_block_s` | Victim replies after block | nft drops |
|---|---|---|---|---|---|
| SYN flood (09-28) | 2.529 | 0.433 | 2.963 | 0 | 6816 |
| Port scan (09-28) | 2.484 | 0.211 | 2.695 | 0 (scan already over) | 0 |
| UDP flood (09-29) | 1.733 | 0.853 | 2.586 | 0 | 9538 |
| ICMP flood (09-29) | 3.252 | 0.448 | 3.700 | 0 | 6127 |

Measured range over the four attacks: `attack_to_block_s` **2.59–3.70 s**.
Detection is the larger part in every run (1.7–3.3 s); the block over SSH
takes 0.2–0.85 s. Every block applied, none failed, and all captures had 0
kernel drops.

## Phase 2B.1: IP-to-MAC check (2026-09-30)

Spec: `docs/specs/phase-2b1-ip-mac-check.md`. The Defender ran branch
`phase-2b1-ipmac` at `a5587de`, with the default policy (`--ipmac-policy learn`)
and no `--mac-bindings` file. The Attacker first ran `ping -c 6 192.168.56.20`, so
the Defender could learn its binding. Then it ran one SYN flood round, as in 2B.
Screenshots are in `docs/figures/lab/2026-09-30_phase2b1/`.

**Result: passed.** The block was applied, and the event carries
`"ipmac": "verified"` (`04_ipmac_verified.png`).

| Counter | Value |
|---|---|
| `alerts_raised` | 8 (1 fired `SYN_FLOOD`, 5 cooldown, 2 protected) |
| `blocks_requested` / `blocks_applied` | 1 / 1 |
| `blocks_refused` / `blocks_refused_ipmac` | 0 / 0 |
| `ipmac_unverified_blocks` | 0 |
| `blocks_failed` | 0 |
| `ipmac_bindings` | 2 (.10, .20) |
| `ipmac_conflicts` | 0 |
| nft element counter during the block | 7479 packets |
| tcpdump | 10713 packets, 0 kernel drops |

The two protected alerts are the Victim's reply traffic, dropped by
AlertFilter as in 2A.2.

The forged-source case was not tested with live forged traffic, as the spec
allows. The end-to-end replay tests in `tests/test_ipmac.py` cover it:

- A flood forging `.40` from another MAC is refused with `ipmac_mismatch`.
- An attacker cannot escape the block with a forged frame sent before the flood.
- An attacker cannot escape the block with one fake-MAC frame per window.
- The partial first window of a flood does not teach the binding.

Limitations for the thesis (spec section R3, "Known limits"):

- The check catches a forged IP sent from the attacker's real MAC. It does
  not catch an IP and MAC that are both forged. Per-packet MAC spoofing that
  never uses the bound MAC avoids the block of the attacker's own traffic.
- The first learned binding is trusted: whoever speaks first for an IP owns
  its binding.
- Both limits are closed only by static `--mac-bindings`, or by switch-level
  port security or 802.1X, outside this lab.
