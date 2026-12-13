# Evaluation set (Phase 2D)

Two mixed-traffic captures, recorded for evaluating the detectors (rule-based
now, LLM and hybrid in Phase 3B) on the same data. They are separate from the
calibration set in `data/calibration/`: no threshold was tuned on them, and no
threshold changes in Phase 2D (spec D7). The procedure is
`docs/running-live.md`, "Evaluation captures (Phase 2D)"; the spec is
`docs/specs/phase-2d-mixed-traffic.md`.

Both captures were recorded on the Defender with the code at commit `632ecfb`,
using `capture.sh <name> --bpf "not host 192.168.56.1"` (spec D4), and the
orchestrator `scripts/eval/run_scenario.py`. Mitigation was off. tcpdump
reported **0 kernel drops** for both captures.

| Capture   | Date (UTC)                    | Scenario                 | Seed     | Episode order                          |
|-----------|-------------------------------|--------------------------|----------|----------------------------------------|
| `eval-01` | 2026-10-17, 11:37:30-11:52:42 | `scenarios/eval-01.json` | 20261014 | PORT_SCAN, SYN, UDP, ICMP, HTTP, SSH   |
| `eval-02` | 2026-10-18, 00:10:16-00:25:18 | `scenarios/eval-02.json` | 20261028 | SSH, HTTP, ICMP, UDP, SYN, PORT_SCAN   |

The time range is the first and last window in the labelled file.

## Files

| File                       | What it is                                                             |
|----------------------------|------------------------------------------------------------------------|
| `eval-0N.manifest.jsonl`   | the orchestrator's manifest: one line per episode, measured times      |
| `eval-0N.labelled.jsonl`   | extractor windows (2.0 s, one record per source IP) with a `label`     |
| `eval-sha256.txt`          | SHA-256 of the two PCAPs                                               |

The PCAPs (`eval-01.pcap`, `eval-02.pcap`) are not in the repository. They stay
on the Defender under `~/captures/`. Their hashes are the record of them:

    a05fb5bbe3b298c53ff3106709cf62a1787702d7a911a719adca3dd447cf3a4a  eval-01.pcap
    90b89752d92b630d9619fdf2f194e04164d4be39a5c27fad3860f90f5b9e4ab0  eval-02.pcap

Check a copy with `sha256sum -c eval-sha256.txt` in the folder that holds it.

## Label histograms

Records per label and source, from the labelled files. The attacker is
192.168.56.10, the Victim 192.168.56.20 (its records are reply traffic), the
Defender 192.168.56.30 and the benign client 192.168.56.40.

### `eval-01.labelled.jsonl` (1021 records)

| Label          | .10 | .20 | .30 | .40 | Total |
|----------------|----:|----:|----:|----:|------:|
| BENIGN         |   2 | 451 |  45 | 453 |   951 |
| PORT_SCAN      |   3 |   0 |   0 |   0 |     3 |
| SYN_FLOOD      |  11 |   0 |   0 |   0 |    11 |
| UDP_FLOOD      |  11 |   0 |   0 |   0 |    11 |
| ICMP_FLOOD     |  11 |   0 |   0 |   0 |    11 |
| HTTP_FLOOD     |  16 |   0 |   0 |   0 |    16 |
| SSH_BRUTEFORCE |  18 |   0 |   0 |   0 |    18 |

### `eval-02.labelled.jsonl` (1015 records)

| Label          | .10 | .20 | .30 | .40 | Total |
|----------------|----:|----:|----:|----:|------:|
| BENIGN         |   1 | 451 |  42 | 452 |   946 |
| PORT_SCAN      |   2 |   0 |   0 |   0 |     2 |
| SYN_FLOOD      |  11 |   0 |   0 |   0 |    11 |
| UDP_FLOOD      |  11 |   0 |   0 |   0 |    11 |
| ICMP_FLOOD     |  11 |   0 |   0 |   0 |    11 |
| HTTP_FLOOD     |  16 |   0 |   0 |   0 |    16 |
| SSH_BRUTEFORCE |  18 |   0 |   0 |   0 |    18 |

## Rule-baseline reports

- `experiments/evaluation-rules-2d-eval01.md`
- `experiments/evaluation-rules-2d-eval02.md`

Made with `python -m ptyxiaki.eval report <name>.labelled.jsonl -o ...`. The
benign windows that fired a rule are all from the attacker .10 and fall within
3 s after the end of its SSH_BRUTEFORCE episode (eval-01: 11:50:32 and 11:50:34
against `t_end` 11:50:31; eval-02: 00:13:18 against `t_end` 00:13:17). No window
of the benign client .40 fired in either capture.

## Phase 4A: `eval-03` (test set)

The held-out capture of Phase 4A (spec `docs/specs/phase-4a-hybrid.md`, H10/H11).
Its scenario is `scenarios/eval-03.json`, in three parts (S, M, K), and it was
captured after the pre-registration tag `prereg-eval-03`. The technical check
and the run log are in `experiments/hybrid/eval-03-note.md`.

- Date (UTC): 2026-10-31, 16:26:00-16:41:32 (first window to last `window_end`).
- Defender commit `76cfc91` (`prereg-eval-03-1-g76cfc91`), same `capture.sh`
  call as eval-01/02. Mitigation off. **0 kernel drops** (545,117 packets).
- Parts (manifest, UTC): S 16:26:00-16:30:50, M 16:30:50-16:38:25,
  K 16:38:25-16:41:00.
- PCAP SHA-256 (also in `eval-sha256.txt`):

      e4afba6bce8eb47a7634087debf0d844f65bcd58fcf61ef873146c2098a69f12  eval-03.pcap

Files: `eval-03.jsonl` (extractor output), `eval-03.manifest.jsonl` (part
lines and episodes), `eval-03.labelled.jsonl` (with `label` and `part`), and
`eval-03.parquet`. The Parquet has no `part` column; T7 reads the part from
the labelled JSONL.

### `eval-03.labelled.jsonl` (1125 records)

| Label          | .10 | .20 | .30 | .40 | Total |
|----------------|----:|----:|----:|----:|------:|
| BENIGN         |   8 | 455 |  58 | 456 |   977 |
| PORT_SCAN      |   2 |   0 |   0 |   0 |     2 |
| SYN_FLOOD      |  10 |   0 |   0 |   0 |    10 |
| UDP_FLOOD      |  11 |   0 |   0 |   0 |    11 |
| ICMP_FLOOD     |  10 |   0 |   0 |   0 |    10 |
| HTTP_FLOOD     |  57 |   0 |   0 |   0 |    57 |
| SSH_BRUTEFORCE |  58 |   0 |   0 |   0 |    58 |

Per part (only the non-zero labels):

| Part  | Records | BENIGN (.10/.20/.30/.40)  | Attack windows of .10 |
|-------|--------:|---------------------------|-----------------------|
| S     |     403 | 337 (6/145/41/145)        | PORT_SCAN 2, SYN_FLOOD 10, UDP_FLOOD 11, ICMP_FLOOD 10, HTTP_FLOOD 15, SSH_BRUTEFORCE 18 |
| M     |     550 | 468 (2/227/12/227)        | HTTP_FLOOD 42, SSH_BRUTEFORCE 40 |
| K     |     160 | 160 (0/78/4/78)           | none |
| none  |      12 | 12 (0/5/1/6)              | none |

The 12 records with no part are windows from 16:41:00 to 16:41:30, after the
end of part K.

## Phase 5D: `eval-04` (realistic benign traffic)

The capture of Phase 5D (spec `docs/specs/phase-5d-realistic-benign.md`, N9),
recorded after the pre-registration tag `prereg-eval-04`. Its scenario is
`scenarios/eval-04.json`: 1,800 s of benign traffic from the pool
192.168.56.41-.51 on the client VM (`scripts/benign/realistic.sh`, seed
20261124, `f2_users` 8, DNS burst 2-5), with the attack part A from .10. The
runbook is `experiments/eval04/a4-runbook.md`; the technical check and the
deviations are in `experiments/eval04/eval-04-note.md`.

- Date (UTC): 2026-11-29, 19:43:20-20:13:24 (first window to last `window_end`).
- Same `capture.sh` call as eval-01/02/03. Mitigation off. **0 kernel drops**
  (2,288,275 packets).
- Parts (manifest, UTC): N 19:43:21-19:48:21, F1 -19:50:21, N2 -19:51:21,
  F2 -19:52:21, N3 -19:54:21, B1 -19:55:21, N4 -19:57:21, B2 -19:58:21,
  N5 -20:03:21, A -20:12:21, N6 -20:13:21.
- PCAP SHA-256 (also in `eval-sha256.txt`; the PCAP is on the Defender in
  `~/captures/` and in `E:\ptyxiaki-data\eval04\`):

      7ea88ec8d465baf34c0c8b78f359a60aab7e5d1712dba230062b8ed9096509df  eval-04.pcap

Files: `eval-04.jsonl` (extractor output), `eval-04.manifest.jsonl` (part
lines and episodes), `eval-04.labelled.jsonl` (with `label` and `part`), and
`eval-04.parquet` (no `part` column, as for eval-03). Made with
`python -m ptyxiaki.eval label eval-04.jsonl eval-04.manifest.jsonl -o eval-04.labelled.jsonl --parquet eval-04.parquet`.

### `eval-04.labelled.jsonl` (10,394 records)

The pool addresses: .41, .42, .47 busy browsing; .43 crawler; .44, .46, .48
light browsing; .45 API poller; .49 the F2 proxy; .50 the backup source; .51
monitoring. Every pool address also sends DNS and NTP.

| Label          | .10 | .20 | .30 | .40 | .41 | .42 | .43 | .44 | .45 | .46 | .47 | .48 | .49 | .50 | .51 |  Total |
|----------------|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|----:|-------:|
| BENIGN         |   5 | 901 |  51 |  12 | 899 | 899 | 900 | 767 | 901 | 878 | 887 | 893 | 821 | 577 | 900 | 10,291 |
| PORT_SCAN      |   2 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |      2 |
| SYN_FLOOD      |  11 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |     11 |
| UDP_FLOOD      |  11 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |     11 |
| ICMP_FLOOD     |  11 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |     11 |
| HTTP_FLOOD     |  27 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |     27 |
| SSH_BRUTEFORCE |  41 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |   0 |     41 |
| Total          | 108 | 901 |  51 |  12 | 899 | 899 | 900 | 767 | 901 | 878 | 887 | 893 | 821 | 577 | 900 | 10,394 |

Per part (every pool record is BENIGN; attack labels only in part A):

| Part | Records | BENIGN | Attack windows of .10 |
|------|--------:|-------:|-----------------------|
| N    |   1,694 |  1,694 | none |
| F1   |     703 |    703 | none |
| N2   |     347 |    347 | none |
| F2   |     309 |    309 | none |
| N3   |     679 |    679 | none |
| B1   |     353 |    353 | none |
| N4   |     674 |    674 | none |
| B2   |     348 |    348 | none |
| N5   |   1,709 |  1,709 | none |
| A    |   3,213 |  3,110 | PORT_SCAN 2, SYN_FLOOD 11, HTTP_FLOOD 27, UDP_FLOOD 11, ICMP_FLOOD 11, SSH_BRUTEFORCE 41 |
| N6   |     342 |    342 | none |
| none |      23 |     23 | none |

The 23 records with no part are the windows 20:13:20 and 20:13:22, after the
end of N6. The 5 BENIGN windows of .10 are the windows that start at or after
an episode's `t_end` (majority-overlap rule, as in eval-01/02/03); one of them,
20:03:34, holds 1,016 packets of the third port scan.

## What is committed

Only this README is committed (an exception in `.gitignore`). The labelled
JSONL, the manifests and the hash file stay local and gitignored like the rest
of `data/`, as the spec says. This README is the provenance record that the
reports in `experiments/` point to.
