# Hybrid LLM IDS/IPS - calibrated rules, LLMs and a human in the loop

Can a large language model make an intrusion prevention system better, or just noisier?
This repository is the code, data provenance and evaluation of my undergraduate thesis,
which answers that question in an isolated 4-VM lab: a detector that summarises network
traffic in 2-second windows, decides with **calibrated rules, local LLMs (gemma3), a cloud
LLM (Gemini), classic ML (Random Forest, XGBoost) or a hybrid of rules + LLM**, and blocks
the attacker on the victim's `nftables` firewall — with a SOC-style console where a human
approves every block that rests on the model alone.

![SOC console: live overview of a run](docs/figures/readme/soc-overview.png)

<sub>The SOC console (Streamlit) replaying a live run: per-host timeline, alert queue, LLM queue health, MTTD and time-to-block. The UI is in Greek.</sub>

## Results at a glance

Blind test **eval-03** (1,125 labelled windows, 148 attack windows; criteria pre-registered
in git before the capture). Binary attack-vs-benign, 95% Wilson intervals in the
[full summary](experiments/evaluation-5a-ml-summary.md).

| Detector | Recall | False-positive rate | F1 |
|---|---|---|---|
| Calibrated rules | 52.7% | 0.3% | 0.68 |
| Rules with lowered thresholds | 91.9% | 40.3% | 0.40 |
| gemma3:4b alone (local) | 96.6% | 64.4% | 0.31 |
| Gemini alone (cloud) | 93.2% | 7.4% | 0.77 |
| **Hybrid: rules + gemma3:4b** | **91.9%** | **19.5%** | 0.57 |
| **Hybrid: rules + Gemini** | **91.9%** | **6.8%** | 0.78 |
| Random Forest | 79.7% | 1.3% | 0.85 |
| XGBoost | 83.8% | 1.4% | 0.87 |
| Suricata, ET Open | 10.1% | 10.4% | 0.11 |
| Suricata, ET Open + tuned local rules | 52.7% | 10.8% | 0.47 |

What the numbers say:

- **Rules are precise but blind below their thresholds.** They missed almost half of the
  attacks once the attacker slowed down. Lowering the thresholds catches them, at a 40%
  false-positive rate.
- **An LLM alone is a poor classifier** (gemma3:4b flagged 64% of benign windows), but as a
  second opinion on the *grey zone* just below the thresholds it lifts recall from 52.7% to
  91.9% while keeping false positives far below simple threshold-lowering.
- **Classic ML trained on the same lab is the strongest single detector here** (XGBoost
  F1 0.87). The LLM's added value is a readable reason for each alert and help in the grey
  zone, not raw accuracy.
- **Automation needs a human.** Live, automatic blocking on the small model's decisions cut
  a legitimate client off for 88% of the time. With human approval in the console, false
  blocks dropped to zero, at a cost of 11–27 s before real attacks were blocked. The hybrid
  decided live with an LLM queueing delay under 4 s.
- **Knowing the network beats the choice of detector.** On the public **CIC-IDS2017** dataset,
  the lab-trained models collapsed without recalibration (Random Forest flagged 21% of benign
  windows). After recalibrating on CIC-IDS2017's own calibration split, the rules + gemma3
  hybrid made 25 false alarms in 468,406 benign windows (recall 78.4%), XGBoost reached 93.8%
  recall at 0.4% FPR, and Suricata ET Open caught 3%.
  [Summary](experiments/evaluation-5c-cicids2017-summary.md).

## How it works

```mermaid
flowchart LR
    P[Packets on the<br/>Defender NIC] --> C[Scapy capture]
    C --> F[Per-source features<br/>in 2-s windows]
    F --> R{Calibrated rules}
    R -- clear attack --> S
    R -- clearly benign --> N[No action]
    R -- grey zone --> L[LLM<br/>gemma3 local / Gemini cloud]
    L -- attack --> H[Human approval<br/>in the SOC console]
    L -- benign --> N
    H -- approved --> S[Safety checks<br/>IP–MAC binding,<br/>protected hosts]
    S --> B[nftables block on the Victim<br/>over a locked-down SSH channel, TTL]
```

- **Capture & features** — Scapy on the Defender, a tuned receive buffer (zero kernel drops
  at 1,000-port scans), per-source counters such as packet rate, SYN/ACK ratio, unique ports,
  new connections per port and HTTP requests.
- **Detection** — six rule detectors (port scan; SYN, UDP, ICMP and HTTP flood; SSH brute
  force) calibrated on labelled captures; an LLM detector with a structured JSON output and a
  versioned prompt; a router that sends only windows inside per-feature *zones* to the LLM.
- **Mitigation** — the Defender blocks the source on the Victim's `nftables` over SSH. The
  Defender's key can run only a forced-command agent that touches nothing but its own
  `inet ptyxiaki` table. Every block has a TTL, is checked against the IP–MAC binding
  (anti-spoofing), and protected hosts are refused on both machines.
- **SOC console** — Streamlit, scrypt-hashed password stored outside the repo, lockout, an
  audit log, approve / reject for model-only decisions, and the model's reasoning shown as
  untrusted text.

![Approval card: a model-only HTTP-flood alert waiting for the operator](docs/figures/readme/approval-card.png)

## The lab

| Host | Role |
|---|---|
| `192.168.56.10` | Attacker (Kali): nmap, hping3, hydra, HTTP flood |
| `192.168.56.20` | Victim: Apache, SSH, `nftables` |
| `192.168.56.30` | Defender: capture, detection, mitigation |
| `192.168.56.40` | Benign client (eval-04: eleven benign addresses) |
| `192.168.56.1` | Host: Ollama for the local models |

VirtualBox host-only network with no route to the internet. Build guide:
[`docs/lab-setup.md`](docs/lab-setup.md); checklist before any attack:
[`docs/safety-checklist.md`](docs/safety-checklist.md).

## Evaluation method

- **eval-01 / eval-02** — two independent labelled captures of mixed traffic (development).
- **eval-03** — blind test; criteria, models and thresholds frozen under a git tag before the capture.
- **eval-04** — 30-minute stress test with realistic benign traffic aimed at the hybrid's weak spots.
- **CIC-IDS2017** — public dataset, frozen lab configuration vs recalibrated, hash-checked freeze list.
- Wilson 95% intervals everywhere; frozen models and inputs are pinned by SHA-256 in each summary.
- Explainability of the LLM's reasons rated on a blind rating sheet
  ([`docs/specs/e6-rating-guide.md`](docs/specs/e6-rating-guide.md)).

Every phase has a written spec in [`docs/specs/`](docs/specs/) and a result report in
[`experiments/`](experiments/). The commit hashes and pre-registration tags cited in those
reports refer to the full development history, which is kept in a private repository and is
available on request.

## Repository layout

```
src/ptyxiaki/
  capture/     Scapy sniffer with a sized receive buffer
  features/    per-source 2-s window features
  detect/
    rules/     calibrated rule detectors
    llm/       LLM detector, prompts, Ollama and Gemini backends
    hybrid/    zone router, live and offline hybrid
  mitigate/    nftables agent over SSH, IP–MAC check, approval queue
  eval/        labelling, metrics, comparisons, ML baseline, CIC-IDS2017
  dashboard/   Streamlit SOC console
scripts/       attack, benign-traffic and evaluation scripts (lab only)
scenarios/     scenario manifests of the labelled captures
experiments/   result reports, frozen models, predictions
docs/          lab setup, live runbook, specs, figures
tests/         pytest suite, ~1,600 tests (no network access needed)
```

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e ".[dashboard]"
cp .env.example .env                 # GEMINI_API_KEY only for the cloud model

pytest                               # runs anywhere: packets are built in memory

# offline detection on a capture
python -m ptyxiaki.detect.rules --pcap capture.pcap

# the SOC console
streamlit run src/ptyxiaki/dashboard/app.py
```

Live capture and blocking need root and the lab VMs: see
[`docs/running-live.md`](docs/running-live.md).

## Tech stack

Python · Scapy · nftables · OpenSSH · Ollama (gemma3) · Google Gemini · scikit-learn ·
XGBoost · Suricata · pandas / Parquet · Streamlit · pytest · VirtualBox · Kali Linux

## Safety and ethics

All attack traffic was generated only inside the isolated lab, on machines I own. The
attack scripts refuse any target outside `192.168.56.0/24` and refuse to run while the VM
can still reach the internet. Do not point them at networks you do not own.

## About

Undergraduate thesis, 2026 (written in Greek). Author: **Konstantinos (Kostas) Paroutsas** —
[LinkedIn](https://www.linkedin.com/in/konstantinos-paroutsas-3a9466369/) ·
[GitHub](https://github.com/KostasPr3).
