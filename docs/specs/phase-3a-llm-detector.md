# Phase 3A — LLM detector (Ollama live + offline, Gemini offline)

Status: **v2 APPROVED by the user 2026-10-18 (22:23); amended 2026-10-18 after the first implementation
(D4, D8, D10, D12, D13 and the section "Amendments and approved implementation choices" at the end);
amended again 2026-10-19 after the A3/A5 smoke tests (D4, D8, D13 and the section "Amendments of 2026-10-19").
**A6 done 2026-10-19: prompt v2 is frozen, `prompt_hash` `ecb3d765b246…` (section "Frozen prompt (A6)").** v1 (2026-10-14) was lost with an old session's
outputs folder; v2 rebuilds it from the decisions recorded in the project notes (D1–D8) and adds
D9–D14 and the episode metrics. After approval it moves to `docs/specs/phase-3a-llm-detector.md`.

- **Branch:** `phase-3a-llm` from main **`866dfd8`** (Phase 2D merge). Not from `da9b9fa`.
- **Scope of 3A:** the LLM detector, its backends, the offline runner, the live path, and the
  evaluation tooling that 3B needs (episode metrics, filter parity). **3A acceptance = pipeline,
  latency and smoke tests on calibration data only.** P/R/F1/FPR of the LLM on eval-01/02 are
  Phase 3B, run once, after the prompt is frozen.
- **Out of scope:** hybrid (Phase 4), Suricata (3B), dashboard, fine-tuning, prompt-injection tests
  (extension).

## Decisions

| ID | Decision |
|----|----------|
| D1 | The LLM sees **the same record the rules see** (extractor window, 2.0 s, one per `src_ip`): the `features` object only. It never sees rule outputs, rule thresholds or rule names. Keeps RQ1 independent. |
| D2 | **No thresholds and no IP addresses in the prompt.** `src_ip`, `src_macs`, `ts`, `window_end` and `label` are stripped before rendering. Port numbers stay (they are features: 22, 80). |
| D3 | Closed label set of 7: `BENIGN`, `PORT_SCAN`, `SYN_FLOOD`, `UDP_FLOOD`, `ICMP_FLOOD`, `HTTP_FLOOD`, `SSH_BRUTEFORCE` = `eval.metrics.CLASSES`. Anything else is a parse failure. |
| D4 | Output is **forced JSON** `{"label", "confidence" (0–1), "reason" (one sentence, ≤ ~15 words / 120 chars, citing fields)}` with schema validation; all three fields required in the forced schema; `num_predict` 64 (a truncated answer = parse failure, counted). Approved 2026-10-18: generation time dominates latency once the prompt prefix is cached. Any failure (timeout, HTTP error, invalid JSON, unknown label) → **fail-open**: decision `BENIGN`, `parse_ok=false`, counted. A failure never blocks. **Amended 2026-10-18:** a `reason` longer than 120 characters is not a parse failure: it is cut to 120 and the row carries `reason_truncated=true`. A transient backend failure offline is handled by D12, not by fail-open. **Amended 2026-10-19:** Ollama `num_predict` is 96: in the A3 smoke one gemma3:4b answer of 50 used all 64 tokens (`done_reason: length`). |
| D5 | The `src_ip` of an alert comes from the record, never from the model's text. |
| D6 | One backend interface. **Ollama: live + offline. Gemini: offline only, run from Windows** (the lab stays without internet). |
| D7 | Live: the sniffer thread never waits on the LLM. Records go to a **bounded queue** (default 64) consumed by one worker; when full, the new record is dropped and `llm_queue_dropped` is incremented. Queue wait and inference time are measured per decision. |
| D8 | Determinism: `temperature 0`, fixed `seed` (where the backend supports it), and a `prompt_hash` (SHA-256 of the rendered system prompt + few-shot block) stored with every decision. Few-shot examples come **only from `data/calibration/`**; the loader refuses any path under `data/evaluation/` (resolved path check). **Amended 2026-10-18:** only the calibration sets written by the current extractor are used, `2c1/` and `2a2-reextract/`. The original 2A.2 records lack the 2C.1 connection features, so the five 2A.2 PCAPs are extracted again on the Defender into `data/calibration/2a2-reextract/` (instructions and provenance in its README); PORT_SCAN, UDP_FLOOD and ICMP_FLOOD examples, and the calibration smoke test, come from there. Every rendered record must carry every feature (a missing one is rejected), and the prompt no longer says that older records may lack fields. Until the re-extract is committed, the unit tests run on a stand-in and the tests on the real re-extract are skipped ("re-extract pending"); the `prompt_hash` cannot be frozen before it is committed. **Amended 2026-10-19 (prompt v2):** v2 has **two BENIGN examples**, one from `2c1/benign_web_light.jsonl` and one from `2c1/benign_web_busy.jsonl`, so 8 examples in all. The second is drawn with the same rule and seed as the others, after the one-per-label draws, so those stay the same as in v1 (`fewshot.EXTRA_FEWSHOT_SOURCES`); it carries a full answer like every example. The selection is in the header of `prompts/v2.txt`. v1 keeps one example per label and its `prompt_hash`. |
| D9 | **Offline input = `data/evaluation/eval-0N.parquet`** (canonical; the JSONL is also accepted). The loader checks the row count (eval-01: 1021, eval-02: 1015) and that the key set `(ts, window_end, src_ip)` equals the labelled JSONL. The `label` column is used only by the scorer, never by the prompt builder (test). |
| D10 | **Same protected-host filter as the rules.** LLM decisions are turned into alerts and pass through the same `AlertFilter` with the same arguments as `eval.rule_baseline.run_rules`: whitelist `{192.168.56.1, 192.168.56.30}`, protected hosts `{192.168.56.20}`, `cooldown 0`, `min_confidence 0.5` — imported from `detect/rules/filters.py`, not copied. A test asserts both paths build the filter from the same constants. Headline metrics are filtered; unfiltered numbers are reported next to them. **Approved 2026-10-18, amended the same day: only the whitelist check runs BEFORE the LLM call.** Records from whitelisted sources (`192.168.56.1`, `192.168.56.30`) are not sent (45 of 1021 in eval-01, 42 of 1015 in eval-02: the Defender); they get `label_pred=BENIGN`, `skipped_filtered=true` in the predictions file, which is exactly what the filter does with any alert on them. **Records of the protected host `192.168.56.20` are sent** (451 per capture), and the resulting alerts go through the same `AlertFilter` as the rule alerts, which drops only the reply-shaped ones (`port_scan`, `icmp_flood`) from a protected host. So an LLM SYN_FLOOD on a Victim window passes or is cut exactly as a rule `syn_flood` alert would be (test: `test_protected_host_llm_predictions_are_filtered_exactly_like_rule_alerts`, and the live CLI test compares the rule and LLM alerts on the same records). The LLM alert's `rule` field is the class name in lower case, so the reply-shaped check applies to it. Unfiltered numbers for the LLM are not available for the whitelisted sources; the report says so. |
| D11 | **Episode metrics** (time to first detection) for every detector, computed by one shared function (below). |
| D12 | Every offline run writes `experiments/llm/<capture>.<backend>.<model>.predictions.jsonl`, one line per record: key, `label_pred`, `confidence`, `reason`, `parse_ok`, `latency_ms`, `prompt_hash`, `model`, backend options, SHA-256 of the raw response. Runs are **resumable** (keys already present are skipped) and a header line records the input file's SHA-256 and the code commit. **Amended 2026-10-18:** a 5xx answer, a timeout or a network error that persists after the backend's retries (Ollama 2, Gemini 5, exponential backoff) is written as a `transient_error=true` row with `label_pred` and `parse_ok` null. It is not a fail-open BENIGN: it is not scored, it does not count as done, and the next run of the same command retries it and appends a new row; the latest row of a key counts. `python -m ptyxiaki.eval report --predictions` prints how many keys are still transient and marks the run incomplete while any are. A model answer that does not parse stays a fail-open BENIGN row (D4). **Amended 2026-10-19:** an Ollama HTTP 200 answer without `eval_count` or `done_reason` is `incomplete_response` and is handled like a 5xx (retried, then a `transient_error` row): it is Ollama failing, not the model answering (see amendment 20). The resume check compares input SHA-256, `prompt_hash`, backend, model and the Gemini thinking mode. Live has no resume: the live runner does not retry (a late decision is worth less than the next window), and a transient failure fails open as BENIGN, counted as `llm_transient_errors`. |
| D13 | Gemini: key only from the environment variable `GEMINI_API_KEY` (never an argument, never in the repo, never logged — test greps the log). Model ID is a required CLI argument and is recorded. Client-side rate limit (`--rpm`) and backoff on HTTP 429/503. **Model: `gemini-3.8-flash`** (stable name, not `-preview`/`-latest`; the response's `modelVersion` is recorded per call). Billing: prepay project (free tier unavailable on this account, HTTP 402 when credits are 0); $5 bought 2026-10-18, auto-reload off; paid-tier data is not used by Google for training. ~~Estimated cost of one full eval-01+02 run ≈ $0.7–2.~~ **Cost measured 2026-10-19** (amendment 22): ≈ **$3.8** with prompt v1 and ≈ **$4.2** with v2 for the 1949 records sent, at the introductory prices; the implicit cache did not hit. **Thinking is on by default** (smoke 2026-10-18: "Say hi" → 5 output + **280 thought tokens**, 3.39 s round trip from Windows): the client sets the lowest thinking setting the model accepts (`generationConfig.thinkingConfig`; the accepted value is checked in the smoke test and recorded; **amended 2026-10-18:** it tries `thinkingLevel: minimal`, then `low`, then `thinkingBudget: 0`, and if the API rejects all of them the run **stops with an error** (exit 2) — it never falls back to the model's default thinking on its own. The default thinking is used only with an explicit `--thinking default`, which writes to a separate `…thinking-default.predictions.jsonl`, for the optional ablation below), and logs `promptTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount` and latency per call, so RQ3 cost is measured, not estimated. ~~**Optional (3B, only if time/budget allow):** one extra Gemini run on eval-01 with the model's default thinking, same frozen prompt, reported separately as an ablation (accuracy on hard windows vs latency/cost).~~ **Amended 2026-10-19: the default-thinking ablation is future work, not part of 3B** (amendment 21); `--thinking default` stays in the code. The headline Gemini numbers stay lowest-thinking for a fair comparison with Gemma. A 402/429 stops the run cleanly (resumable, D12). The prompt carries no IPs (D2). |
| D14 | Ollama runs on **Windows (host 192.168.56.1), RX 580 via Vulkan (`OLLAMA_VULKAN=1`)**, models `gemma3:4b` and `gemma3:1b`; fallback: CPU with `1b`. Bound **only to the host-only address** (`OLLAMA_HOST=192.168.56.1:11434`), Windows Firewall inbound rule for TCP 11434 from `192.168.56.0/24` only. Ollama has no authentication, so it must never listen on 0.0.0.0. The evaluation BPF (`not host 192.168.56.1`) already keeps this traffic out of captures, and .1 is whitelisted. `keep_alive` keeps the model loaded; the first (load) call is timed and reported separately. **Measured 2026-10-18 (Ollama 0.40.6, gemma3:4b): `100% GPU`, 2.9 GB VRAM, cold load 40.6 s, generation ≈ 22.8 tokens/s; default context is 4096 tokens and default keep-alive ≈ 5 min. Probe with a ~1545-token prompt (`Claude outputs/llm-probe/probe_prompt.txt`, calibration examples only): 4b cold 16.4 s (prompt 131 tok/s) / warm with cached prefix 4.6 s (59 output tokens at 13.5 tok/s); 1b cold 14.5 s (prompt 260 tok/s) / warm 0.42 s (12 tokens, 36.5 tok/s). Host-only adapter on Windows = "Ethernet 2", 192.168.56.1.** So the client sets `keep_alive` explicitly (e.g. `30m`) and `options.num_ctx` explicitly (default 8192); the prompt builder counts the rendered prompt and refuses to send one that would exceed `num_ctx` (no silent truncation). |

## Episode metrics (D11) — `src/ptyxiaki/eval/episodes.py`

Input: the manifest (`eval-0N.manifest.jsonl`: `attack_type`, `src_ip`, `t_start`, `t_end`), the
labelled records, and the **filtered** predictions of one detector (rules or LLM).

For each episode *e* (attack type *A*, source *S*):

- `windows`: records with `src_ip == S` and `label == A` (the labels already come from the manifest).
- `first_detect`: the smallest `window_end` among those windows whose filtered prediction is *A*
  (a decision can only exist once its window has closed).
- **`ttd_s = first_detect − t_start`** in traffic time (seconds). No such window → `missed=true`,
  `ttd_s=null`.
- `windows_before_first`: how many labelled windows of the episode came before it.
- `recall_e`: detected windows / `len(windows)`.
- `tail_fp`: windows of *S* labelled `BENIGN` with `ts` in `(t_end, t_end + 60 s]` that were
  predicted as an attack (the "memory tail" of the 2D finding).

Report: one row per episode + per attack type the median `ttd_s`, misses and summed `tail_fp`.
Offline TTD is in traffic time. In live runs, end-to-end time = `ttd_s` + queue wait + inference;
that is reported separately in 3B and is never mixed into `ttd_s`.

`python -m ptyxiaki.eval report` gains an "Episodes" table, so the **rule baseline gets the same
numbers now**. Regression check: on eval-01/02 the rules' SSH_BRUTEFORCE `ttd_s` must come out
≈ 34–35 s with 3 tail FPs in total (the 2D finding). This is the main RQ1 comparison point: does
the LLM catch the first SSH windows (Hydra completes in bursts of 4–5 every ~20 s) and avoid the tail?

## Prompt

- Versioned file `src/ptyxiaki/detect/llm/prompts/v1.txt`: role, task, the 7 labels with a
  one-line meaning each, a glossary of every feature field (what it counts, over which horizon;
  `recent_*` = last 60 s), and the output schema. **No numeric thresholds.**
- Few-shot: one example per label from `data/calibration/` (fixed seed, selection listed in the
  prompt file's header), rendered exactly like the query record, **each with a full answer
  (label, confidence, reason)** — the 2026-10-18 probe showed gemma3:1b copying the example format
  (label only) instead of the instruction.
- Order: fixed part first (instructions, glossary, examples), the query record last, so Ollama's
  prompt cache reuses the prefix (probe: 1544 of 1545 tokens cached).
- Record rendering: compact JSON of `features`, keys sorted. Before rendering, the features are
  validated against a schema (numbers, and dicts with digit-only port keys); anything else is
  rejected. This also removes the string channel a prompt injection would need.
- Prompt iteration happens **only on calibration data**. The `prompt_hash` used for 3B is written
  into the spec/README before the first eval run (pre-registration). Done: section "Frozen prompt (A6)".

## Code layout

- `src/ptyxiaki/detect/llm/` (replaces the `llm.py` stub): `prompt.py`, `schema.py`, `fewshot.py`,
  `backends/ollama.py` (`/api/chat`, `format` = JSON schema, `options.temperature/seed`),
  `backends/gemini.py` (REST `generateContent`, `responseMimeType: application/json` +
  `responseSchema`), `detector.py` (decision → alert, D5/D10), `worker.py` (D7), `__main__.py`.
- CLI: `python -m ptyxiaki.detect.llm offline <parquet|jsonl> --backend ollama|gemini --model … [--ollama-url] [--rpm] [--limit] -o …`
  and `smoke --backend … --model … --n 50` (calibration records).
- Live: `--detector llm` (and `rules`, default) in the existing live runner; mitigation dry-run in 3A.
- HTTP via the standard library or a dependency already in `requirements.txt`; no vendor SDK.
- Backends are mocked in tests; no test needs a network.

## Acceptance (3A)

| # | Check |
|---|-------|
| A1 | Unit tests: prompt has no IP, label, timestamp or threshold (D2); schema validation and fail-open (D4); few-shot loader refuses `data/evaluation` (D8); Parquet/JSONL loader checks (D9); filter parity (D10); `episodes.py` on synthetic data; key never logged (D13). All 526 existing tests still pass. |
| A2 | Rule baseline episode table on eval-01/02 reproduces the 2D finding (SSH `ttd_s` ≈ 34–35 s, 3 tail FPs). **Done 2026-10-18:** SSH_BRUTEFORCE `ttd_s` 35.0 s (eval-01) / 34.0 s (eval-02), 3 tail FPs in total; checked after `cc592fd` and again after `a09fb65`. |
| A3 | Ollama smoke on Windows: `gemma3:4b` and `gemma3:1b`, `ollama ps` shows GPU; 50 calibration records each: load time, latency p50/p95, `parse_ok` rate (target ≥ 0.95; if lower, iterate the prompt on calibration only). |
| A4 | Defender → `http://192.168.56.1:11434` reachable with NAT disconnected; nothing listens on other addresses (`netstat -ano | findstr 11434`). Live replay of one calibration PCAP with `--detector llm`, dry-run: summary shows decisions, `llm_queue_dropped`, queue wait. **Amended 2026-10-19:** the replay uses `--pcap-realtime` and `--prompt-version v2` (amendments 24, 25). |
| A5 | Gemini smoke from Windows: 20 calibration records, key from env, rate limit respected, predictions file written. |
| A6 | `prompt_hash` frozen and recorded; then 3B may run eval-01/02. **Done 2026-10-19:** v2, `ecb3d765b246…` (section "Frozen prompt (A6)"). |

Then: /code-review + /security-review → findings shown to the user before fixes → merge.

## Amendments and approved implementation choices (2026-10-18)

After the first implementation (commits `cc592fd`, `8b60067`) the user reviewed the list of deviations.

Changed on request (folded into the decisions above): #2 the 2A.2 re-extract for few-shot (D8), #6 stop
when no thinking setting is accepted (D13), #7 `transient_error` rows (D12), #10 whitelist-only pre-filter
(D10), #16 truncate a long `reason` (D4), and #15: live runs with `--detector llm` always use
`--mac-bindings` (`docs/running-live.md`).

Approved as implemented:

| # | Choice |
|---|--------|
| 1 | Floats are rounded to 3 decimals when a record is rendered (query and examples alike). |
| 3 | Few-shot selection: the middle half of the attacker's windows of each run, by time, one chosen with seed 20261018; no threshold is used. The selection is written in the header of `prompts/v1.txt` and checked by a test. |
| 4 | `prompt_hash` covers the system prompt (examples included) and the user template. |
| 5 | Gemini `maxOutputTokens` defaults to 512, because thought tokens may count against it; `MAX_TOKENS` is still a parse failure. |
| 8 | Gemini `responseSchema` uses `maxLength`, `minimum`, `propertyOrdering`; to be confirmed by the A5 smoke test. |
| 9 | The prompt size check uses the UTF-8 byte count + 64 as an upper bound on tokens (no tokenizer). |
| 11 | An LLM alert's `rule` is the class in lower case (`syn_flood`), `evidence.detector = "llm"`. |
| 12 | Episode windows must also overlap `[t_start, t_end]`, so two same-type episodes of one source do not mix. |
| 13 | Extra tooling: `detect/llm/offline.py`, `report --predictions` with an unfiltered line, `run` lines in the predictions file. |
| 14 | In file names a model's `:` becomes `-` (`gemma3:4b` -> `gemma3-4b`). |

## Amendments of 2026-10-19 (after the A3/A5 smoke tests)

Decided by the user after the first A3 (Ollama) and A5 (Gemini) smoke runs on 2026-10-19.

| # | Change |
|---|--------|
| 17 | Ollama warm-up sends the same `options` as every call (`num_ctx`, `num_predict`, `temperature`, `seed`). Without them the model was loaded once by the warm-up and again by the first call, with the requested `num_ctx`: +25.5 s for gemma3:4b, +10.6 s for gemma3:1b in A3. |
| 18 | Gemini warm-up sends one small probe request, so the thinking setting is settled before the predictions header is written. In A5 the header recorded the first candidate (`thinkingLevel: minimal`) while every row recorded the accepted one (`low`). The CLI now warms up every backend before it writes the header. |
| 19 | Ollama `num_predict` 64 -> 96 (D4). |

## Amendments of 2026-10-19 (prompt v2, final checks, A6)

| # | Change |
|---|--------|
| 20 | Ollama: an HTTP 200 answer without `eval_count` or `done_reason` is `incomplete_response`, retried like a 5xx and then a `transient_error` row (D12); live it fails open as `llm_transient_errors`. Older rows with these counts null are read as transient (`offline.is_transient`). Cause, from Ollama's `server.log`: in the gemma3:1b final check the runner raised `Unexpected empty grammar stack after accepting piece: <unused41> (47)` 262 times, each right after a context-checkpoint restore, and sent an empty answer; 49 of 50 rows of `final.B` had been scored as fail-open BENIGN. Two resumes decided them (commit `2d6f614`, `experiments/llm/prompt-iterations.md`). |
| 21 | D13: the Gemini run with the model's default thinking (ablation) is **future work**, not part of 3B. |
| 22 | D13 cost, from the A5 smoke (20 records, prompt v1, `thinkingLevel: low`): `promptTokenCount` median 2370, `candidatesTokenCount` median 44, `thoughtsTokenCount` 0, and **`cachedContentTokenCount` 0 in 20/20 rows**: the implicit cache never hit at 6 RPM, so every prompt token is billed at the full input price. At $0.75 / $3.75 / $0.075 per 1M input / output / cached tokens (introductory until 2026-12-31; they double on 2027-01-01): $0.00194 per record, **$3.79 for the 1949 records of eval-01+02** that are sent (1021 − 45 + 1015 − 42). The v2 prompt is about 13% longer (Ollama `prompt_eval_count` median 2688 against 2382), which gives ≈ **$4.2**. Lower bound if the whole prompt were a cache hit: $0.67 (v1). The $5 prepaid credit covers one run; a second (e.g. the ablation) would not. |
| 23 | D8: prompt v2 has two BENIGN few-shot examples (`benign_web_light`, `benign_web_busy`). |
| 24 | The default prompt of every CLI (`offline`, `smoke`, live `--detector llm`) is the frozen **v2** (`DEFAULT_PROMPT_VERSION`). Before this, the live runner always built v1 and had no option to change it. The live runner now takes `--prompt-version`, and its start-up log says `prompt v2 ecb3d765b246`. |
| 25 | `--pcap-realtime` (live runner, only with `--pcap`, default off): each record is released when as much wall time has passed since the start as traffic time since the first window opened, i.e. at its `window_end`. Without it a PCAP is read as fast as possible, every record reaches the LLM queue at once, and `llm_queue_dropped` / queue wait say nothing about a live run. Live, a record comes out when its window is sealed, a little after `window_end`; the replay leaves that delay out. Rule replays are unchanged. |
| 26 | **Freeze guard.** `offline` and the live runner (`--pcap`, `--records FILE`) refuse to run, exit 2, before any model call, when the input is an evaluation input and the `prompt_hash` is not the frozen `ecb3d765…` (`prompt.FROZEN_PROMPT_HASH`). An evaluation input is a path under `data/evaluation/` or a file named `eval-*` (the evaluation PCAPs stay in `~/captures/` on the Defender). `smoke` reads calibration records only and already refuses `data/evaluation/` (D8). A live `--iface` capture has no file to check. Tests: `test_an_evaluation_input_needs_the_frozen_prompt`, `test_offline_cli_refuses_an_evaluation_input_with_an_unfrozen_prompt`, `test_live_cli_refuses_an_evaluation_input_with_an_unfrozen_prompt`. |
| 27 | **Fixes from the code review of 2026-10-19** (`866dfd8..a2bd124`), each with a test that failed before the fix. (1) A Ctrl+C during the end-of-input LLM drain abandons the queued records, and the mitigation teardown (worker, runner and its ssh ControlMaster, mitigation log) and the summary always run. (2) A record dropped on a full LLM queue is passed, in submission order, to `observe_record(record, alerted=True)`, as a5587de did for the rules. (3) An exception in the detector fails the record open, is counted as `llm_worker_errors`, and `close()` cannot hang. (4) An `http.client` failure (IncompleteRead, BadStatusLine, ...) is a transport error: retried, then transient (D12), never a scored BENIGN. (5) HTTP 401/403/404, from Gemini or Ollama, stops the run (`BackendRefused`, a `BackendStop`) without writing a row; resumable; at start-up (the Gemini probe) it is a configuration error, exit 2. (6) `report --predictions` exits 2 unless the predictions belong to the labelled capture: same capture name, header `input_sha256` equal to the labelled file's or to the input file's next to it, and every prediction key among the capture's records; `no row yet` counts records without a key. (7) A resume also compares the answer-shaping options `num_ctx`, `num_predict`, `max_output_tokens`, `seed`, `temperature`, `thinking` (D12); a difference exits 2. (8) A last line cut by a killed run is dropped with a warning on resume and its record is decided again. (9) The offline summary keeps its counters when a run stops early. (10) `--pcap-realtime` reads timestamps with `parse_iso`; a record it cannot place is released at once. **Second review** (`a2bd124..deb2f54`), again each with a test that failed before: the resume compares Gemini's accepted `thinking_config` (not `thinking` twice); a Gemini HTTP 400 that names a key error (`API_KEY_INVALID`, "API key not valid/expired") stops the run like 401/403, any other 400 stays a per-record failure, and one helper (`backends.refusal`) maps both backends' errors; a resume checks the header and options before it touches the file, so a refused file stays as it was; a file holding only a cut header starts again; `report` reads a run whose last line is cut (warning, reported as incomplete); live, a refused backend is counted as `llm_backend_refused`, the queue is abandoned, and the runner stops with its summary and exit 3. |

## Frozen prompt (A6)

Frozen on 2026-10-19, before any LLM run on eval-01/02 (pre-registration). Phase 3B runs every
LLM backend with exactly this prompt; a predictions file with another `prompt_hash` is not a 3B result.

| Field | Value |
|---|---|
| prompt version | `v2` (`src/ptyxiaki/detect/llm/prompts/v2.txt`, `--prompt-version v2`) |
| `prompt_hash` | `ecb3d765b24626c5f18737cb13fd3b2560b03f6608b513e521c9eb5761de1be1` |
| text | prompt v2 round 1, commit `edb0542`; restored as the final v2 in `731a5c9` after rounds 2 and 3 were worse |
| few-shot | 8 examples from `data/calibration/` (2 BENIGN, one per attack class), listed in the header of `v2.txt`, seed 20261018 |
| tuned on | sample A (`experiments/llm/samples/smoke-A.txt`), gemma3:4b, three rounds |
| checked once on | sample B (`experiments/llm/samples/smoke-B.txt`): gemma3:4b 25/50 heuristic-correct, 8/24 Victim FPs after the D10 filter, 4/12 benign .10 FPs, 12/14 attack windows, `parse_ok` 50/50, warm p50 4.1 s |
| per-round numbers | `experiments/llm/prompt-iterations.md` |

Any change to `v2.txt`, to the few-shot selection or to the record rendering changes the hash and
voids the freeze. A new prompt would be v3, with its own iteration on calibration data and its own
freeze, recorded here before it touches eval-01/02.

## Known issues (left open at the merge, 2026-10-19)

The third `/code-review` (`deb2f54..a65d3d3`) found only minor issues. By the user's decision they are
recorded here instead of being fixed before the merge. None changes a decision or a score of a finished
run. Items 2 and 3 matter only if their condition starts in the middle of a Phase 3B Gemini run.

| # | Issue | Why it is minor / what to do if it bites |
|---|---|---|
| K1 | `smoke_report.report()` reads the file a second time with `read_jsonl`, which still fails on a last line cut by a killed run (`read_predictions` tolerates it). | Calibration tooling only. Resume the run first, which drops the cut line, then run the report. |
| K2 | Live, only `BackendRefused` stops the LLM worker. Another `BackendStop` / `BackendConfigError` fails each record open, is counted as `llm_parse_failures`, and the runner goes on. | Live runs use Ollama only, and the Ollama backend raises no other `BackendStop`; Gemini (402/429, thinking) is offline only, where a `BackendStop` stops the run. |
| K3 | A Gemini HTTP 400 that refuses every call for a reason other than the key (`FAILED_PRECONDITION`: location not supported, billing off) is a per-record failure, written as a scored fail-open BENIGN row. | If it holds from the start, the warm-up probe fails and the run exits 2 before any row. If it starts mid-run, the summary shows the `http_400` errors: delete those rows' run (or use a new `-o`) and rerun. |
| K4 | Live, a refused backend is noticed when the next record arrives, so an `--iface` run with no traffic after the refusal does not stop at once. | The lab always has background traffic; Ctrl+C still tears down cleanly (amendment 27). |
| K5 | Offline, after a mid-run `BackendRefused` (e.g. a key that expired), the CLI says "rerun the same command to resume", but the rerun fails at the probe with exit 2 until the key is fixed. | Fix the key, then rerun: the resume works. The message should say so. |
| K6 | `thinking_config` in the resume check is compared against headers written before the warm-up probe existed (the A5 Gemini smoke file says `minimal`, its rows `low`), so such a file cannot be resumed. | Only the v1 A5 smoke file has this, and its `prompt_hash` (v1) already refuses a resume under v2. |
| K7 | `offline.PredictionsLines` is a second JSONL parser beside `eval.jsonlio.read_jsonl`; they differ on a cut last line. | Cleanup: give `read_jsonl` a tolerate-cut-last-line option and use it in both. |
| K8 | The Gemini key-error markers (`API_KEY_INVALID`, ...) live in the shared `backends.refusal()` and are applied to Ollama's 400s too. | Ollama has no key; a 400 with that text would only come from a proxy. Cleanup: let each backend pass its own markers. |
| K9 | The `BackendRefused` and `backends` module docstrings list only 401/403/404, not the 400 key error. | Documentation only; amendment 27 has the full rule. |
| K10 | `PredictionsLines.needs_newline` is set before the loop and overwritten inside it. | Readability only. |
