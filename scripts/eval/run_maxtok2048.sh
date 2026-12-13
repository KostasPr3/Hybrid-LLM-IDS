#!/bin/bash
# Phase 3B post-hoc sensitivity analysis: a deviation from spec E8, approved 2026-10-21.
# The 161 Gemini rows that failed with finishReason MAX_TOKENS at max_output_tokens 512 are re-run
# once with 2048; prompt, thinking (low), temperature 0 and seed 42 stay the same. The headline
# tables stay those of the original run (spec E8, "Deviation from E8").
# Run it in its own terminal, outside Claude Code, with GEMINI_API_KEY set:
#
#   bash scripts/eval/run_maxtok2048.sh
#
# Input: data/evaluation/maxtok2048-eval-0N.jsonl (scripts/eval/make_maxtok_subset.py).
# Output: experiments/llm/eval/eval-0N.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl.
# Progress goes to its own log, not progress.txt, so the wall-clock of the original run in T5 stays.
#
# Resume as in run_llm_eval.sh: reruns while transient rows remain (up to 6 attempts, 30 s apart);
# exit 2 or 3 (e.g. HTTP 402, no credit) stops it: fix the cause and rerun, it resumes.
set -u

cd "$(dirname "$0")/../.." || exit 1
PY=${PY:-.venv/Scripts/python.exe}
[ -x "$PY" ] || PY=.venv/bin/python
LOGS=experiments/llm/eval/logs
mkdir -p "$LOGS"
progress="$LOGS/maxtok2048-progress.txt"

for ev in 01 02; do
  input="data/evaluation/maxtok2048-eval-$ev.jsonl"
  out="experiments/llm/eval/eval-$ev.gemini.gemini-3.8-flash.maxtok2048.predictions.jsonl"
  log="$LOGS/eval-$ev.gemini-3.8-flash.maxtok2048.log"
  [ -f "$input" ] || { echo "$input not found: run scripts/eval/make_maxtok_subset.py first" >&2; exit 1; }
  echo "=== maxtok2048 eval-$ev START $(date '+%F %T')" | tee -a "$progress"
  for attempt in 1 2 3 4 5 6; do
    "$PY" -m ptyxiaki.detect.llm offline --backend gemini --model gemini-3.8-flash \
      --thinking lowest --rpm 30 --max-output-tokens 2048 -o "$out" "$input" >>"$log" 2>&1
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
  echo "=== maxtok2048 eval-$ev END $(date '+%F %T')" | tee -a "$progress"
done
echo "ALL DONE $(date '+%F %T')" | tee -a "$progress"
