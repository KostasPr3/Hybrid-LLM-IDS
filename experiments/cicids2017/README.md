# CIC-IDS2017 data (Phase 5C)

Provenance of the public-dataset inputs (spec `docs/specs/phase-5c-cicids2017.md`, C2). The PCAPs and
every derived file stay on the data drive, never in the repository; this README is the record of them,
as `data/evaluation/README.md` is for eval-01/02/03.

## Source

CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick,
https://www.unb.ca/cic/datasets/ids-2017.html (page read 2026-11-20). Full-packet captures of
Monday 3 July to Friday 7 July 2017. Phase 5C uses Monday, Tuesday, Wednesday and Friday (C1).

## PCAPs

Downloaded by the user to `E:\cicdis\` with the dataset's `.md5` files. The MD5 of all four files was
checked on 2026-11-20 (`md5sum -c`, all `OK`). The files are pcapng (Ethernet).

| File | Bytes | MD5 (published) | SHA-256 |
|---|---:|---|---|
| `Monday-WorkingHours.pcap` | 10,822,507,416 | `8525733283c2c5f98891a0dca036e7c7` | `f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972` |
| `Tuesday-WorkingHours.pcap` | 11,048,283,608 | `2d976fec5b8b3676c1c4152a9195bba7` | `080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57` |
| `Wednesday-workingHours.pcap` | 13,420,789,612 | `a8c9cd0ea22e3df6acc1c5972f38f0bf` | `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186` |
| `Friday-WorkingHours.pcap` | 8,839,309,056 | `7366c552425956e610bd69f57feb7e7a` | `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` |

The SHA-256 is computed by the A2 scan (`python -m ptyxiaki.eval cicids-a2 scan`) in the same pass that
reads the packets (`ground-truth.json`, `a2-data.md`).

## Derived files (on `E:\ptyxiaki-data\cicids2017\`)

| Path | What | Made by |
|---|---|---|
| `features/<day>.jsonl` | extractor records, 2 s windows (C4) | `python -m ptyxiaki.features.extractor --pcap <PCAP>` (unchanged extractor) |
| `logs/<day>.extract.log`, `.start`, `.end` | extractor stderr and wall-clock start/end (UTC) | the same run |
| `scan/<day>.scan.json.gz` | SHA-256, packet counts, per-second attack-side table | `cicids-a2 scan --day <day>` |
| `labelled/<day>.labelled.jsonl` | records with `label` | `cicids-a2 label --day <day>` (`label.label_for_record`, unchanged) |
| `labelled/<day>.label-stats.json` | histogram, SHA-256 of features and labelled files | the same run |

## Committed here

- `manifests/<day>.manifest.jsonl`: the ground truth (C5), one line per attack, or per run of the port
  scan. Extra keys `name` and `run` are for the reader; the labeller reads only `attack_type`, `src_ip`,
  `t_start`, `t_end`.
- `ground-truth.json`: the measured offset, the per-attack measurement, the port-scan runs, the DDoS
  LOIT check and the per-PCAP counts (`cicids-a2 truth`).
- `a2-data.md`: the A2 note (`cicids-a2 report`).
- `a2-options.md`: the numbers of both versions of the open decisions (a) SSH-Patator end, (b) Botnet
  C&C, (c) port-scan split, and the proposed C8 cut-offs (`python -m ptyxiaki.eval.cicids2017_a2_options`,
  read-only; relabels in memory with the unchanged labeller).

## Extraction runs (A2, 2026-11-21)

The four extractions ran from scratch on 2026-11-21, at most two at a time, as background processes
(runner scripts on the data drive, `runner\`; extractor unchanged since `f3dd24c`). All four ended with
`exit 0`, and each last record is within 5 s of the end of its PCAP. Earlier runs of 2026-11-20 were
stopped and are kept, marked do-not-use, in `partial-2026-11-20\`.

| Day | Start (UTC) | End (UTC) | Records | Peak working set (MB) |
|---|---|---|---:|---:|
| Monday | 2026-11-21T21:10:37Z | 2026-11-21T22:19:13Z | 438,790 | 144.4 |
| Tuesday | 2026-11-21T22:19:13Z | 2026-11-21T23:26:08Z | 398,298 | 148.5 |
| Wednesday | 2026-11-21T20:10:30Z | 2026-11-21T21:31:16Z | 408,542 | 147.9 |
| Friday | 2026-11-21T20:10:52Z | 2026-11-21T21:10:37Z | 359,556 | 146.0 |

The Friday extractor log has a warning: the half-open connection memory filled at SYNs from 172.16.0.1
(`pending_syn_dropped=90188`). SYNs over the cap are not tracked and cannot count as completed, so the
completed-connection features of the 172.16.0.1 windows during the port scan and the DDoS are lower bounds.
The other three days have no warning. The SHA-256 of each features and labelled file is in `a2-data.md`.

## Amendment and A3 (2026-11-22)

| Path (on `E:\ptyxiaki-data\cicids2017\`) | What | Made by |
|---|---|---|
| `scan/<day>.fw443.json.gz` | internal clients of the firewall's HTTPS (172.16.0.1:443), for the NAT rule | `cicids2017_amend fw443 --day <day>` |
| `labelled-amended/<day>.labelled.jsonl` | records with `label` and `part` from the amended manifests | `cicids2017_amend label --day <day>` |
| `labelled-amended/<day>.label-stats.json` | histogram (label, part, source group), SHA-256 of input, output, manifest | the same run |
| `models-r/rf.pkl`, `xgb.pkl`, `models.json` | the condition-R models, fitted on the calibration part without the C6-empty attack windows (amendment (b)) | `cicids2017_calibrate train` (`runner\train.ps1`) |
| `models-r-superseded-2026-11-22/` | the first loadable training, C6-empty attack windows included; superseded by amendment (b), kept with its `runner/` logs and `SUPERSEDED.txt` | - |
| `models-r-unloadable-2026-11-22/` | the first training, unusable (pickled as `__main__.PaddedModel`); DO-NOT-USE | - |

Committed here: `manifests-amended/<day>.manifest.jsonl` (+ `build-report.json`), `calibration-data.json` (the
rule metrics of the calibration part), `calibration.md` (the A3 report) and `local.rules` (condition R).
