# Phase 2C.1 live acceptance — 2026-10-04

> **Setup/A5 draft.** The live mitigation results (4 rounds, HTTP flood + SSH brute force)
> are in `experiments/mitigation-acceptance-2c1-2026-10-13.md`. This file keeps the A5 replay
> and the setup problems; R8 is closed below.

HTTP flood and SSH brute force detection, spec in `docs/specs/phase-2c1-http-ssh.md`.
The measurements are added as the experiment order in `docs/lab-setup.md` progresses.

## A5: the six Phase 2A.2 PCAPs replayed through the new extractor

Spec A5 and experiment-order step 3: replay the six committed 2A.2 captures on the Defender
through the Phase 2C.1 code, before any new traffic, to prove the new connection features and
rules leave the old alerts unchanged and stay silent themselves. Passed.

| capture | alerts | same as 2A.2? |
|---|---|---|
| baseline | 0 | yes |
| syn_flood | 6 `SYN_FLOOD` | yes |
| udp_flood | 5 `UDP_FLOOD` | yes |
| icmp_flood | 5 `ICMP_FLOOD` | yes |
| port_scan | 2 `PORT_SCAN` | yes |
| spread15 | 3 `SYN_FLOOD` | yes |

No `HTTP_FLOOD` or `SSH_BRUTEFORCE` on any of the six, including the SYN flood to port 80.
This matches the committed regression baseline `tests/data/lab_alerts_golden.json`.

## Problems found during setup

| # | Step | Problem | Cause | Fix |
|---|---|---|---|---|
| 1 | Victim setup, step 2 (test site) | Apache answered 403 for `/lab/` | The site files were copied from Windows with `scp -r` and kept modes 700/600, so `www-data` could not read them | `sudo chmod -R u=rwX,go=rX /var/www/html/lab` after the `chown`; added to `docs/lab-setup.md` |
| 2 | Victim setup, steps 4 and 6 (sshd config files) | The heredoc commands (`<<'CONF'`) did not finish when pasted | Pasting through the Windows cmd console put spaces in front of the closing `CONF`, so the shell never saw the end marker | Steps 4 and 6 rewritten as one-line `sudo sh -c 'printf "%s\n" ... > file'` commands, with a `tail`/`cat` check of the written file |

## R8 — http_requests vs Apache access.log (closed 2026-10-13)

Cross-check from the round-2 HTTP flood (see the 2026-10-13 report for the full run). In the
Victim's `access.log`, the last request from `.10` is at 22:55:14 and the block went in at
22:55:14.5; no request from `.10` after it. This confirms the `http_requests` feature matches
the real Apache requests, and that the mitigation actually stopped the attack at the network layer.
