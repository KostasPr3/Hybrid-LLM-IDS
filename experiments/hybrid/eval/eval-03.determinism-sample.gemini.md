# Gemini determinism sample (spec H13 amendment, 2026-10-28): eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl

- Hybrid run: `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.predictions.jsonl` `2f03c4e8f75c`
- Sample: `experiments/hybrid/eval/eval-03.hybrid.gemini.gemini-3.8-flash.determinism-sample.predictions.jsonl` `39724717e84d`, 50 CONFIRM / ESCALATE windows, seed 20261030

| windows | same label | same attack / BENIGN |
|---|---|---|
| 50 | 49/50 (98.0%) | 49/50 (98.0%) |

Windows with another label (1):

| ts | window_end | src_ip | hybrid run | sample |
|---|---|---|---|---|
| 2026-10-31T16:39:44Z | 2026-10-31T16:39:46Z | 192.168.56.40 | HTTP_FLOOD | BENIGN |
