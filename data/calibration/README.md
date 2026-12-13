# Calibration set

The feature records used to set the rule thresholds in Phase 2A.2. The report
that uses them is `experiments/calibration-2026-09-27.md`.

Each file is the JSONL output of `python -m ptyxiaki.features.extractor` for
one lab run on 2026-09-26 (2.0 s windows, one record per source IP per window).
The runs were made with the scripts in `scripts/attacks/`:

| File               | Windows | Run                                 |
|--------------------|---------|-------------------------------------|
| `baseline.jsonl`   | 42      | normal traffic, no attack           |
| `port_scan.jsonl`  | 4       | nmap SYN scan of 1000 ports         |
| `syn_flood.jsonl`  | 12      | hping3 SYN flood, one port          |
| `udp_flood.jsonl`  | 12      | hping3 UDP flood                    |
| `icmp_flood.jsonl` | 12      | hping3 ICMP flood                   |

The attacker is 192.168.56.10 and the Victim is 192.168.56.20. The Victim's
records are its reply traffic. They are kept because they caused the false
positives that the protected-host filter removes.

## Phase 2C.1 calibration set (`2c1/`)

The feature records used to set the `http_flood` and `ssh_bruteforce`
thresholds in Phase 2C.1. The report that uses them is
`experiments/calibration-2c1-2026-10-04.md`. This is also a **calibration**
set: the 2C.1 thresholds were tuned on it, so the same rule as above applies.
Results measured on it are not an unbiased estimate of detection quality.

Each file is the extractor JSONL for one lab run on 2026-10-04 (2.0 s windows,
one record per source IP per window), recorded with `capture.sh` on the
Defender. "Windows" counts distinct 2 s windows. Each window has one record for
the attacker .10 and one for the Victim .20.

| File                             | Windows | Run                                                          |
|----------------------------------|---------|--------------------------------------------------------------|
| `2c1/benign_web_light.jsonl`     | 50      | `benign_web.sh --users 2` (benign web, light)                |
| `2c1/benign_web_busy.jsonl`      | 61      | `benign_web.sh --users 10 --think-min 0.5 --think-max 2`     |
| `2c1/benign_ssh.jsonl`           | 10      | `benign_ssh.sh` (benign SSH logins)                          |
| `2c1/http_flood_20.jsonl`        | 16      | `http_flood.sh --rate 20`                                    |
| `2c1/http_flood_50.jsonl`        | 16      | `http_flood.sh --rate 50`                                    |
| `2c1/http_flood_200.jsonl`       | 16      | `http_flood.sh --rate 200`                                   |
| `2c1/ssh_bruteforce_t1.jsonl`    | 20      | `ssh_bruteforce.sh --tasks 1` (slow brute force)             |
| `2c1/ssh_bruteforce_t4.jsonl`    | 21      | `ssh_bruteforce.sh --tasks 4` (normal brute force)           |
| `2c1/syn_flood_22.jsonl`         | 11      | hping3 SYN flood on port 22 (silence check for `ssh_bruteforce`) |
| `2c1/syn_flood_80.jsonl`         | 12      | hping3 SYN flood on port 80 (silence check for `http_flood`) |

## Calibration vs. evaluation

This directory is the **calibration** set. The thresholds were tuned on it, so
results measured on it are not an unbiased estimate of detection quality.
Captures for evaluating the detectors (rule-based, LLM, hybrid) go in
`data/evaluation/`, and they must be recorded separately from this set.

Everything else under `data/` stays gitignored. This directory is committed
because it is small and the calibration report depends on it.
