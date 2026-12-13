# Threshold calibration — 2026-09-27

Calibration of the four rule-based detector thresholds against lab captures, and
two false positives the captures exposed. Closes open item 2 of the Phase 2A
pending list.

## Method

Traffic generated with `scripts/attacks/` inside the isolated lab (Attacker
192.168.56.10 → Victim 192.168.56.20), captured on the Defender with
`capture.sh` (tcpdump → extractor `--pcap`, the drop-free reference path).
Window = 2.0 s. The extractor emits one record per source IP per window, so each
run has an **attacker** record stream and a **victim** (reply) record stream.

Captures (in `data/calibration/`, committed): `baseline` (42 windows), `port_scan`
(4), `syn_flood` (12), `udp_flood` (12), `icmp_flood` (12). Later run:
`spread15` (`syn_flood.sh --spread 15`, committed as
`tests/fixtures/spread15_lab.jsonl`), see "Spec §11 boundary" below.

> Still wanted for the record: the per-file `tcpdump kernel drops` numbers
> `capture.sh` printed. They do not change the thresholds (calibration reads
> per-window values, not totals), but they belong in the thesis appendix.

## Per-window measurements

| Stream | metric | baseline (max) | attack (range over full windows) |
|---|---|---|---|
| attacker | `unique_ports` | 1 | port scan **131–869** |
| attacker | `syn_count` | 1 | SYN flood **648–1588** (ACK 0) |
| attacker | `syn/ack` ratio | ~1 | SYN flood **≥648** (ACK 0) |
| attacker | SYN per port | — | scan **1.00**; flood **648–1588** (1 port), **32.8–63.9** (15 ports) |
| attacker | `udp` rate | 0 | UDP flood **1257–1449 /s** |
| attacker | `icmp` rate | ~1 /s | ICMP flood **704–826 /s** |

Every attack signal is one to three orders of magnitude above the baseline
noise, so the separation is clean.

## Chosen thresholds

The four rules' placeholders held against the data and are kept, now
evidence-backed, except `syn_flood`'s port cap: the spread15 run showed it
leaves a gap, and it is replaced by a SYN-per-port threshold (see below).

| Rule | threshold | value | why |
|---|---|---|---|
| `port_scan` | `min_unique_ports` | 20 | baseline ≤1, scan ≥131 |
| `syn_flood` | `min_syn` | 200 | baseline ≤1, flood ≥648 |
| `syn_flood` | `min_syn_ack` | 5.0 | flood ratio ≥648 vs legit ~1:1 |
| `syn_flood` | `min_syn_per_port` | 5.0 | scan 1.00, flood ≥32.8 (replaces `max_unique_ports=10`) |
| `udp_flood` | `min_udp_rate` | 200 /s | baseline 0, flood ~1400 /s |
| `icmp_flood` | `min_icmp_rate` | 100 /s | baseline ~1 /s, flood ~700 /s |

Correct labels on the **attacker** stream, confirmed from the data:

- port scan → `PORT_SCAN` only (1.00 SYN per port < 5.0, so `syn_flood`
  declines).
- SYN flood → `SYN_FLOOD` only (ports 1 < 20, so `port_scan` declines).
- UDP / ICMP flood → their own rule only.

Detection latency: the first, partial window of each flood (UDP 99 /s, ICMP
61 /s) sits below the threshold, so the alert lands one window (~2 s) after the
flood ramps to full rate. Acceptable — lowering the thresholds to catch the ramp
window would erode the margin above baseline for no real gain.

## Findings: reply-traffic false positives

The captures show the detector flags the **Victim** — the protected host — when
it replies to a flood, because the extractor keys records by source IP and the
rules do not distinguish a request from a reply.

1. **`port_scan` fires on the Victim during a SYN flood.** hping3 randomises its
   source port, so the Victim's RST/ACK replies (the target port was closed)
   fan out across ~648–1589 distinct destination ports (the attacker's
   ephemeral ports). None of them carries SYN: the Victim's records show
   `syn_count = 0`, `ack_count` 648–1589, `syn_ack_ratio = 0`. That is
   `unique_ports ≥ 648 ≥ 20` → `PORT_SCAN` on 192.168.56.20. Real SYN-flood
   tools do randomise source ports, so this is not just a lab artefact.
   (nmap, by contrast, uses one source port, so the Victim's scan replies show
   `unique_ports = 1` and do **not** trip this — the FP is specific to the
   randomised-source-port flood.)

2. **`icmp_flood` fires on the Victim during an ICMP flood.** Echo replies match
   the requests one-for-one, so the Victim emits ~700–826 ICMP/s and crosses
   `min_icmp_rate` exactly like the attacker.

`udp_flood` did not show this: the Victim's port was closed, so it sent only a
few ICMP-unreachable packets, not a UDP reply stream.

### Resolution: a protected-host / home-net set (done on this branch)

`AlertFilter` now takes `protected_hosts` (default the Victim,
`192.168.56.20`). This is distinct from the whitelist: a whitelisted host is
one we must never *block* (a management address), while a protected host is one
we are *defending*, whose outbound is mostly the server answering.
CLI: `--protected-hosts` (comma-separated, `''` disables).

A `port_scan` or `icmp_flood` alert whose **source** is a protected host is
dropped as reply/reflection traffic. Those are the only two rules reply traffic
can trip, so they are the only ones suppressed (`REPLY_SHAPED_RULES` in
`filters.py`):

- `syn_flood` needs `min_syn` (200) SYN-flagged packets. The Victim's replies to
  a SYN flood carry none (`syn_count = 0` above), so they never reach it.
- `udp_flood` needs a UDP stream. A UDP flood is answered with ICMP
  unreachables, not UDP.

A `syn_flood` or `udp_flood` naming a protected host as the source is therefore
a real or spoofed attack, and it alerts as usual. Every protected-host drop is
logged at **WARNING**, like the whitelist, because the source address is
forgeable.

Tested against the real capture records (`tests/fixtures/syn_flood_lab.jsonl`,
`icmp_flood_lab.jsonl`, `tests/test_protected_hosts.py`): with no protection the
Victim is mislabelled (control), with the default protection no alert names the
Victim, and the attacker still fires. A further test relabels the attacker's
SYN-flood records with the Victim's address (`hping3 -a 192.168.56.20`) and
checks that `SYN_FLOOD` still fires with protection on.

**Why narrowed:** the first version dropped *every* alert from a protected host,
at INFO. A `/code-review` pointed out that an attacker spoofing the Victim's
address (`hping3 -S --flood -a 192.168.56.20`) would then vanish entirely. The
rule restriction and the WARNING level close that for SYN and UDP floods.

**Accepted tradeoffs** (for the thesis §7):

- A protected host that is itself compromised and used to scan or ICMP-flood is
  not alerted on. The detector watches traffic *at* the home net, not *from* it.
- An ICMP flood spoofed from a protected address is not alerted on either, only
  logged at WARNING. The extractor records no ICMP type, so an echo request
  cannot be told from an echo reply.

**Future work:** an `icmp_echo_reply_count` feature would let `icmp_flood` skip
replies without trusting the source address, and close the second tradeoff. It
changes the record shape (and the golden file), so it is left for later.
Considered but rejected for now: reusing the whitelist (wrong semantics) and a
`port_scan` refinement to count only SYN-flagged packets (a larger feature
change).

### Requirement for Phase 2B (mitigation)

The mitigation layer must **never block a protected or whitelisted host**, even
when an alert names it as the source. The source address is forgeable, so
blocking on it would let an attacker spoof the Victim or a management address
and make the firewall cut off the host it defends, or our own SSH session into
the Defender (self-inflicted denial of service). This must be checked in the
firewall code itself, not left to `AlertFilter`: a `syn_flood` or `udp_flood`
from a protected host now reaches the output on purpose.

## Spec §11 boundary: the port cap replaced by SYN per port

**Measurement.** `syn_flood.sh --spread 15` (hping3, Attacker → Victim ports
1..15). Attacker windows: 76 / 959 / 933 / 492 SYN, 0 ACK, 15 unique ports.
Victim windows: RST/ACK replies over 30–45 ports.

**Result under the port cap** (`max_unique_ports=10`): `alerts_fired` 0. The
attacker's full windows passed `min_syn` and `min_syn_ack` by a wide margin,
but 15 ports > 10, so `syn_flood` declined; 15 ports < 20, so `port_scan`
declined too. The flood was **missed**, exactly the gap spec §11 predicted.
The only candidate alerts were `port_scan` on the Victim's replies, dropped as
protected-host traffic.

**Change.** The flood/scan split now reads density, not breadth:
`syn_flood` requires `syn_count / max(unique_ports, 1) >= min_syn_per_port`,
and `max_unique_ports` is gone. A flood sends many SYNs to each port it hits;
a scan sends about one.

**Threshold: `min_syn_per_port = 5.0`.**

| capture | SYN per port (windows with ≥200 SYN) |
|---|---|
| port scan (`port_scan`, `portscan_lab.pcap`) | 1.00 in every window |
| SYN flood, 1 port | 648–1588 |
| SYN flood, 15 ports (`spread15`) | 32.8–63.9 |

- Scan side: 5 is five times the measured 1.00. nmap retransmits a SYN to a
  port that gives no answer, so a scan of a filtered host can exceed 1 per
  port; the margin absorbs a few retries.
- Flood side: 5 is 6.5 times below the lowest full flood window (32.8, the
  last window of the spread15 run, where the flood stopped). The 76-SYN ramp window
  (5.07 per port) never reaches the check: it is below `min_syn` (200).
- Together with `min_syn = 200`, a flood is labelled a SYN flood up to
  `syn_count / 5` ports: 40 ports at 200 SYN per window, 300 at the 1500 SYN
  the lab flood reached.

**Acceptance, rerun on every lab capture** (all five `data/calibration/*.jsonl`, the
three `tests/fixtures/*_lab.jsonl` and `portscan_lab.pcap` through the
extractor; engine + default filter, and engine + no filter):

- `spread15`: now three `SYN_FLOOD` candidates on the attacker (the 492 / 933 /
  959-SYN windows), one emitted after the cooldown. The Victim's `port_scan`
  candidates are still dropped as protected-host replies.
- Every other capture: identical candidates and identical emitted alerts
  before and after the change (diffed). The only change is to spread15.

**Replay on the Defender** (commit `7b98c8c`, the six original PCAPs through
the detector): SYN flood 6, UDP flood 5, ICMP flood 5, port scan 2, baseline
0, spread15 3 `SYN_FLOOD`, and no alert for the Victim (192.168.56.20). These
match the per-window candidate counts of the offline acceptance above.

Tests: `tests/test_spread15.py` over the real fixture, plus rule tests at 1,
10, 11, 15, 19, 20 and 40 ports (200 SYN) and just under the threshold
(41 ports, 4.9 per port).

**Remaining limits** (for the thesis §7):

- A SYN flood over `min_unique_ports` (20) or more ports now raises **both**
  `SYN_FLOOD` and `PORT_SCAN`. That is a double label, not a miss; §3.1 still
  forbids one rule suppressing another.
- A flood that randomises the destination port (about one SYN per port) looks
  like a scan: `port_scan` reports it, `syn_flood` does not. Mislabelled, not
  missed.
- Above `syn_count / 5` ports (e.g. >40 ports at 200 SYN) the same applies.

## Not yet tested

- **`min_syn_ack` against a busy legitimate server.** The lab has no heavy
  legitimate TCP service, so the false-positive resistance of the SYN:ACK ratio
  is asserted, not measured.
