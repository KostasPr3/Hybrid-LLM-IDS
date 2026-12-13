# Determinism check (spec H7): eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl

- Hybrid run: `experiments/hybrid/eval/eval-03.hybrid.ollama.gemma3-4b.predictions.jsonl` `4d891e12b4d1`
- Synthesis from the LLM-only run: `experiments/llm/eval/eval-03.ollama.gemma3-4b.predictions.jsonl` `a4599795a95d`
- Input: `data/evaluation/eval-03.labelled.jsonl` `fdb261da0851`, 1125 records

| detector | route | windows | same label | same attack / BENIGN |
|---|---|---|---|---|
| hybrid gemma3:4b | CLEAR_BENIGN | 145 | 145/145 (100.0%) | 145/145 (100.0%) |
| hybrid gemma3:4b | ESCALATE | 449 | 449/449 (100.0%) | 449/449 (100.0%) |
| hybrid gemma3:4b | CONFIRM | 25 | 25/25 (100.0%) | 25/25 (100.0%) |
| hybrid gemma3:4b | CLEAR_ATTACK | 506 | 506/506 (100.0%) | 506/506 (100.0%) |
| hybrid gemma3:4b | CONFIRM + ESCALATE | 474 | 474/474 (100.0%) | 474/474 (100.0%) |
| hybrid gemma3:4b | all windows | 1125 | 1125/1125 (100.0%) | 1125/1125 (100.0%) |

Windows with another label (0; first 0):

| ts | window_end | src_ip | route | hybrid run | synthesis |
|---|---|---|---|---|---|
