#!/bin/bash
# Phase 3B offline LLM runs (spec E1): eval-01 then eval-02, for each model in turn.
# Run it in its own terminal, outside Claude Code, from anywhere in the repo:
#
#   bash scripts/eval/run_llm_eval.sh ollama gemma3:4b gemma3:1b
#   bash scripts/eval/run_llm_eval.sh gemini gemini-3.8-flash -- --thinking lowest --rpm 30
#
# Arguments after `--` go to `python -m ptyxiaki.detect.llm offline` unchanged.
# Output: experiments/llm/eval/eval-0N.<backend>.<model>.predictions.jsonl.
# Logs and a progress line per attempt: experiments/llm/eval/logs/.
#
# Resume (spec E2): after every attempt the script counts the file with
# llm_run_stats.py and reruns the same command while transient rows remain
# (up to 6 attempts, 30 s apart); a rerun only retries the rows not yet decided.
# Exit 2 (configuration / refused input) and exit 3 (BackendStop: no credit,
# 429 after retries, refused key) stop the script: fix the cause, then rerun
# the same command and it resumes.
#
# The Ollama runs of 2026-10-20 used the first form (gemma3:4b, then gemma3:1b).
set -u

if [ $# -lt 2 ]; then
  echo "usage: $0 BACKEND MODEL [MODEL...] [-- OFFLINE_ARGS...]" >&2
  exit 1
fi
backend=$1; shift
models=()
while [ $# -gt 0 ] && [ "$1" != "--" ]; do models+=("$1"); shift; done
[ $# -gt 0 ] && shift
extra=("$@")

cd "$(dirname "$0")/../.." || exit 1
PY=${PY:-.venv/Scripts/python.exe}
[ -x "$PY" ] || PY=.venv/bin/python
LOGS=experiments/llm/eval/logs
mkdir -p "$LOGS"
progress="$LOGS/progress.txt"

for model in "${models[@]}"; do
  tag=$(echo "$model" | sed 's/[^A-Za-z0-9._-]\{1,\}/-/g')
  for ev in 01 02; do
    out="experiments/llm/eval/eval-$ev.$backend.$tag.predictions.jsonl"
    log="$LOGS/eval-$ev.$tag.log"
    echo "=== $model eval-$ev START $(date '+%F %T')" | tee -a "$progress"
    for attempt in 1 2 3 4 5 6; do
      "$PY" -m ptyxiaki.detect.llm offline --backend "$backend" --model "$model" "${extra[@]}" \
        -o "$out" "data/evaluation/eval-$ev.parquet" >>"$log" 2>&1
      rc=$?
      st=$("$PY" scripts/eval/llm_run_stats.py "$out" 2>>"$log")
      echo "  attempt $attempt rc=$rc $st $(date '+%F %T')" | tee -a "$progress"
      if [ $rc -eq 2 ] || [ $rc -eq 3 ]; then
        echo "  STOP rc=$rc (see $log); rerun the same command to resume" | tee -a "$progress"
        exit $rc
      fi
      if [ $rc -eq 0 ] && echo "$st" | grep -q '"transient_error": 0'; then break; fi
      sleep 30
    done
    echo "=== $model eval-$ev END $(date '+%F %T')" | tee -a "$progress"
  done
done
echo "ALL DONE $(date '+%F %T')" | tee -a "$progress"
