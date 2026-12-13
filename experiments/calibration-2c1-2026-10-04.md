# Phase 2C.1 threshold calibration — 2026-10-04

Calibration of the two new rules, `http_flood` and `ssh_bruteforce`, from lab
captures on the Defender. Method as in the 2A.2 calibration
(`experiments/calibration-2026-09-27.md`): put each threshold between the
highest benign value and the lowest attack value that must fire, and state the
margin to each side. Where no gap exists, the slowest attack that stays under
the threshold is recorded as a low-and-slow limitation.

The capture order and commands are in `scripts/attacks/README.md`
("Phase 2C.1 calibration: capture order"). All values are per source IP .10.

## Method

Each run: `capture.sh NAME` on the Defender (tcpdump + the extractor, zero
capture drops) while the matching traffic script runs on the Attacker. The
extractor's 2 s windows give `http_requests` per window (reported as
requests/s) and `recent_completed_conns_per_port["22"]` (completed connections
to port 22 over the 60 s memory horizon). JSONL committed under
`data/calibration/`.

## HTTP: per-window measurements

`http_requests / window_seconds`, requests/s, over full windows:

| Run | script | requests/s |
|---|---|---|
| benign web, light | `benign_web.sh --users 2` | 16.5 |
| benign web, busy | `benign_web.sh --users 10 --think-min 0.5 --think-max 2` | 71 (legitimate) |
| HTTP flood, 20/s | `http_flood.sh --rate 20` | 20 |
| HTTP flood, 50/s | `http_flood.sh --rate 50` | 52 |
| HTTP flood, 200/s | `http_flood.sh --rate 200` | 84–200 |

The 10-user busy run is real browser-like traffic and reaches 71 req/s, higher
than the 20 and 50 req/s floods. Keep-alive on vs off did not change the
request rate (the rule counts requests, not connections), only how many
connections carried them.

## SSH: per-window measurements

`recent_completed_conns_per_port["22"]` over the 60 s horizon:

| Run | script | completed conns / 60 s |
|---|---|---|
| benign SSH | `benign_ssh.sh` | 5 |
| brute force, slow | `ssh_bruteforce.sh --tasks 1` | 5 |
| brute force, normal | `ssh_bruteforce.sh --tasks 4` | 13 |

## Chosen thresholds

| Rule | threshold | value | highest benign | lowest attack to fire | margin |
|---|---|---|---|---|---|
| `http_flood` | `min_http_rate` | **78** req/s | 71 (busy web) | 84 (200/s flood) | +7 over benign, −6 under attack |
| `ssh_bruteforce` | `min_attempts` | **9** conns/60 s | 5 (benign, slow brute) | 13 (normal brute) | +4 over benign, −4 under attack |

Decision (user, 2026-10-04, option A): set `min_http_rate` **above** the
legitimate busy web rate, for zero false positives, and accept the slower
floods as a blind spot. `ssh_bruteforce` lowered from the placeholder 20 so it
catches the normal-pace brute force (13) without firing on benign SSH or the
slow brute force (5).

## Low-and-slow limitations (motivation for Phase 3)

- **HTTP flood at 20 and 52 req/s stays below `min_http_rate` = 78.** Both are
  under the busy benign rate (71), so no rate threshold can separate them from
  legitimate traffic without false positives. Recorded as a known limitation.
- **SSH brute force at `hydra -t 1` reaches only 5 completed conns/60 s**, the
  same as benign SSH, so it stays under `min_attempts` = 9. The same blind
  spot: a brute force slow enough to look like a forgetful user.

Both are the intended motivation for the Phase 3 LLM, which sees the same
features plus context (request pattern, timing) a fixed threshold cannot use.

## Silence checks (the new rules must not fire on non-HTTP/SSH attacks)

| Run | expected | result |
|---|---|---|
| SYN flood on port 80 | `SYN_FLOOD`, no `HTTP_FLOOD` | passed: the SYN flood carries no HTTP payload, `http_requests` = 0 |
| SYN flood on port 22 | `SYN_FLOOD`, no `SSH_BRUTEFORCE` | passed: a SYN flood completes no connection (kernel RSTs the SYN-ACK), so `recent_completed_conns_per_port["22"]` stays 0 |

The half-open connection cap engaged during both SYN floods
(`pending_syn_dropped` ≈ 4600–5400): the over-cap SYNs were dropped from the
half-open table and never counted as completed, which is why `ssh_bruteforce`
stayed silent on the port 22 flood.

## A5: the six 2A.2 PCAPs replayed with the calibrated thresholds

Re-run after setting the thresholds (experiment-order step 3,
`experiments/mitigation-acceptance-2c1-2026-10-04.md`): the six captures give
the same old alerts (baseline 0, syn_flood 6, udp_flood 5, icmp_flood 5,
port_scan 2, spread15 3) and no `HTTP_FLOOD`/`SSH_BRUTEFORCE`. The new
thresholds change nothing there.

## Apache access-log cross-check (spec R8)

For a flood run, `http_requests` over the interval is compared with the count
of requests from .10 in the Victim's `/var/log/apache2/access.log` for the same
interval, as a sanity check of the feature. [To fill in from the lab access log.]
