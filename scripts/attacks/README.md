# Lab attack scripts

Traffic generators for **threshold calibration** of the rule-based detector.
They run **only** inside the isolated host-only VirtualBox lab of this thesis.
Read `docs/safety-checklist.md` first.

Every attack script sources `common.sh`, which refuses to run unless:

- the target is on the lab segment `192.168.56.0/24`, and
- `8.8.8.8` is unreachable (the NAT cable is unplugged, so there is no route
  off the lab).

## Which script runs where

| Script | Runs on | Tool | Purpose |
|--------|---------|------|---------|
| `port_scan.sh` | Attacker (192.168.56.10) | nmap | port scan |
| `syn_flood.sh` | Attacker | hping3 | SYN flood (and section 11 spread test) |
| `udp_flood.sh` | Attacker | hping3 | UDP flood |
| `icmp_flood.sh` | Attacker | hping3 | ICMP flood |
| `http_flood.sh` (+ `http_flood.py`) | Attacker | Python stdlib | HTTP GET flood (Phase 2C.1) |
| `ssh_bruteforce.sh` | Attacker | hydra | SSH brute force on `ptyxtest` (Phase 2C.1) |
| `benign_web.sh` | Attacker | curl | benign web: N simulated browsers (Phase 2C.1) |
| `benign_ssh.sh` | Attacker | ssh + sshpass | benign SSH: wrong then right logins, one scp (Phase 2C.1) |
| `baseline.sh` | Attacker | ping + curl | benign noise floor (30-60 s) |
| `capture.sh` | **Defender** (192.168.56.30) | tcpdump + extractor | record PCAP, extract per-window features |

The Phase 2C.1 scripts all source `common.sh` and call `lab_guard` like the
others. `http_flood.sh` and `benign_web.sh` need no root (plain TCP / curl);
`http_flood.sh` carries the same two stop bounds as the hping3 floods
(`--duration` plus a `--max-requests` ceiling of `rate*duration`), and
`http_flood.py` repeats the lab-segment target check on its own as defence in
depth. `ssh_bruteforce.sh` runs hydra only against the `ptyxtest` test account,
is bounded by the finite wordlist and a `timeout`, and refuses port 2222 (the
agent's block channel). `benign_ssh.sh` needs `sshpass` for the deliberately
wrong passwords.

**The lab wordlist** `wordlists/ssh_small.txt` has 250 entries, all synthetic.
Entry 200 is the `ptyxtest` lab password (`sed -n '200p' wordlists/ssh_small.txt`);
set the account to it in `docs/lab-setup.md` step 3. It is a lab-only value for
the isolated VM, used nowhere else. Entry 200 (not 1) so the live acceptance can
show the Defender's block landing before hydra reaches the valid password.

All floods are rate-limited (`--rate`) and bounded in time. The plain flood
modes carry two independent stop bounds - `--duration` (a `timeout`) and a hard
packet ceiling (`-c rate*duration`) - so a run can never race away and swamp the
host NIC. The `syn_flood.sh --spread` mode (section 11) instead bounds itself
with a wall-clock loop (`--duration`) plus a per-sweep `-c` cap, and breaks the
loop if `hping3` errors. `--rate` is capped at 1000000 so the inter-packet
interval never rounds down to `0` (no `-i u0` = uncontrolled max rate), and
`--duration` must be `>= 1` so neither the `timeout` nor the packet ceiling can
collapse to "unlimited". They send from the Attacker's real source IP (no
spoofing), so the detector's per-IP rules see one attacker, which is what they
are designed for. No `--flood` (uncontrolled max rate) is ever used:
calibration needs the per-window shape, not many minutes of traffic.

## Calibration procedure

For each attack, capture on the Defender while the attack runs on the Attacker:

```
# Defender terminal:
cd ~/ptyxiaki/scripts/attacks
./capture.sh syn_flood            # starts tcpdump; leave running

# Attacker terminal:
cd ~/ptyxiaki/scripts/attacks
sudo ./syn_flood.sh               # ~10 s, then returns

# Defender terminal: Ctrl+C the capture -> writes ~/captures/syn_flood.jsonl
```

Repeat for `udp_flood`, `icmp_flood`, and `port_scan`.

For the **baseline**, run it 30-60 s with real benign traffic so there are
enough windows to see where the noise sits:

```
# Defender:  ./capture.sh baseline
# Attacker:  ./baseline.sh --duration 40      # ping + a few HTTP fetches
# Defender:  Ctrl+C
```

Then hand the `~/captures/*.jsonl` files back to review, **together with the
`tcpdump kernel drops` number each run printed** (also saved in
`~/captures/<name>.tcpdump.txt`). The per-window feature values (`syn_count`,
`packet_rate`, `protocol_counts.udp`/`icmp`, `unique_ports`) show where to set
each rule's threshold - above the baseline noise, below the attack. A non-zero
kernel-drop count does not spoil this: per-window values still hold, only the
totals undercount.

## Phase 2C.1 calibration: capture order

Run the captures in this order (spec R7). Each is a `capture.sh NAME` on the
Defender while the matching script runs on the Attacker; benign first, so the
noise floor is fixed before the attacks it has to sit under. All JSONL go to
`data/calibration/` and the report to `experiments/calibration-2c1-<date>.md`.

| # | capture NAME | Attacker command | fixes |
|---|---|---|---|
| 1 | `benign_web_light` | `./benign_web.sh --users 2 --duration 120` | noise floor for `http_requests` |
| 2 | `benign_web_busy` | `./benign_web.sh --users 10 --think-min 0.5 --think-max 2 --duration 120` | highest benign request rate (`min_http_rate` sits above it) |
| 3 | `benign_ssh` | `./benign_ssh.sh` | highest benign `recent_completed_conns_per_port["22"]` |
| 4 | `http_flood_20` | `./http_flood.sh --rate 20 --duration 30 --keepalive on` | lowest flood rate that must fire |
| 5 | `http_flood_50` | `./http_flood.sh --rate 50 --duration 30 --keepalive off` | keep-alive off vs on |
| 6 | `http_flood_200` | `./http_flood.sh --rate 200 --duration 30 --keepalive on` | clear flood |
| 7 | `ssh_bruteforce_t1` | `./ssh_bruteforce.sh --tasks 1 --duration 60` | attempts/horizon, slowest pace |
| 8 | `ssh_bruteforce_t4` | `./ssh_bruteforce.sh --tasks 4 --duration 60` | attempts/horizon, normal pace |
| 9 | `syn_flood_80` | `sudo ./syn_flood.sh --port 80 --duration 20` | `http_flood`/`ssh_bruteforce` stay silent |
| 10 | `syn_flood_22` | `sudo ./syn_flood.sh --port 22 --duration 20` | `ssh_bruteforce` stays silent |

Then, before any new traffic, the A5 replay of the six Phase 2A.2 PCAPs through
the new extractor on the Defender (experiment-order step 3): same old alerts, no
`http_flood` or `ssh_bruteforce`. As with 2A.2, set each threshold between the
highest benign value and the lowest attack value, stating the margin on each
side; where there is no gap, say so and which error was preferred. Also compare
`http_requests` over a flood against the Victim's Apache access-log count for
the same interval (spec R8).

### Section 11 boundary

`syn_flood.sh --spread 15` floods a small, fixed set of ports (1..15) to test
the gap spec section 11 documented: under the old `max_unique_ports=10` cap, a
SYN flood over 11-19 ports was missed. `--spread 15` confirmed it, and
`syn_flood` now splits flood from scan by SYNs per port instead
(`min_syn_per_port`). Vary `--spread` to check the new boundary.
