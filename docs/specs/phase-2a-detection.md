# Phase 2A spec: rule-based detection (baseline)

Status: ready for implementation · Author: planning session (Cowork) · Date: 2026-09-24
Implements: Phase 2, part A. Part B (mitigation) gets its own spec later.

## 0. Scope and ground rules

**In scope**
1. Extractor: live-path flush (`add` / `tick` / `flush`), two raw counters added to features.
2. Rule engine: `src/ptyxiaki/detect/rules/` package (contract, auto-discovery, engine, alert filters).
3. Four baseline rules: port scan, SYN flood, UDP flood, ICMP flood.
4. A pytest suite under `tests/`, including one end-to-end test driven by a real lab PCAP.

**Out of scope (do not start):** mitigation/firewall (Phase 2B), LLM, hybrid, dashboard,
SSH brute-force and Slowloris rules (they need features we don't extract yet, see §7).

**Ground rules**
- Branch: `phase-2a-detection` off `main`. Small commits, one per numbered step in §8.
- Don't change the JSONL output of the existing `extractor --pcap` CLI, except by
  **adding** the two new feature keys (§1.3). A regression test locks this in.
- Python ≥ 3.10, stdlib + scapy only. The only new dependency is `pytest` (dev).
- The user is learning from this code: prefer clear over clever, docstrings that say *why*.

---

## 1. Extractor changes (`src/ptyxiaki/features/extractor.py`)

### 1.1 `WindowAggregator` class, with the add / tick / flush pattern

Move the windowing state out of the `extract_windows()` generator into a class:

```python
class WindowAggregator:
    def __init__(self, window_seconds: float = DEFAULT_WINDOW_SECONDS,
                 idle_grace: float = 0.5): ...
    def add(self, pkt: Packet) -> list[dict]:   # records sealed by this packet (usually [])
    def tick(self, now: float) -> list[dict]:   # seal the current window if it has expired
    def flush(self) -> list[dict]:              # seal whatever is open (shutdown / end of pcap)
```

- `add`: same semantics as today. A packet from a later window seals the current one,
  and a late/out-of-order packet folds into the current window.
- `tick(now)`: if a window is open and `now >= current_start + window_seconds + idle_grace`,
  seal it and reset to "no open window". If nothing is open, return `[]`.
  `idle_grace` gives slightly late packets a chance to land before the window closes.
- `flush()`: seal the open window if there is one. Calling it twice is safe (second call returns `[]`).
- **Clock:** `now` must use the **same clock as `pkt.time`** (epoch seconds). The live caller
  passes `time.time()`. We deliberately do *not* use a monotonic clock: window keys come from
  packet timestamps so PCAP replay is reproducible, and mixing clocks would break that. A system
  clock jump during a live run could mis-time one window. Write this down as a known
  limitation in the class docstring.
- A sealed window never produces a record for a `src_ip` with zero packets (same as today).

`extract_windows(packets, window_seconds)` stays as a thin wrapper
(`for p in packets: yield from agg.add(p)`, then `yield from agg.flush()`), so PCAP
behaviour is byte-identical.

### 1.2 Live path: let the capture loop "tick"

`capture/sniffer.py::capture_packets()` already polls its queue every 0.2 s. Add a keyword
argument `idle_yield: bool = False`. When it's `True`, yield `None` on each empty poll
instead of `continue`. The default stays `False`, so existing callers don't change.

New helper in the extractor, used by the live CLI path and later by the pipeline:

```python
def extract_windows_live(packets_or_none: Iterable[Packet | None],
                         window_seconds: float = ..., idle_grace: float = 0.5) -> Iterator[dict]:
    # packet -> agg.add(p); None -> agg.tick(time.time()); on exit (incl. Ctrl+C) -> agg.flush()
```

The extractor CLI `--iface` path switches to `capture_packets(..., idle_yield=True)` +
`extract_windows_live`. The `--pcap` path keeps `extract_windows`.

Remove the Phase 2 TODO from the docstring once this lands. Replace it with a one-line
note that the live path is flushed by `tick()`.

### 1.3 Two raw counters added to `features`

Add `"syn_count"` and `"ack_count"` (ints) next to `packet_count`. Reason: `syn_ack_ratio`
uses `_safe_ratio`, which returns the **numerator** when `ack_count == 0`. A value of 40.0
can therefore mean "40 SYN, 0 ACK" or "400 SYN, 10 ACK", and rules can't tell these apart. Keep
`syn_ack_ratio` as it is for backward compatibility, and document the quirk in `_safe_ratio`'s docstring.

### 1.4 Document the out-of-order fold as a TODO

In `add()`, where a late packet is folded, write a `# TODO(limitation):` comment. It must say
that a late packet is counted in the current window instead of reopening the closed one. Call this
a deliberate simplicity trade-off that is negligible at 2 s windows, and a candidate for the thesis
limitations section.

---

## 2. Rule contract (`detect/rules/base.py`)

`detect/rules.py` (currently a TODO stub) becomes a **package** `detect/rules/`
(delete the stub file, since a module and a package can't share a name).

```python
class Severity(str, Enum): LOW = "low"; MEDIUM = "medium"; HIGH = "high"

@dataclass(frozen=True)
class RuleResult:
    fired: bool
    confidence: float = 0.0          # 0..1
    attack_type: str | None = None   # "PORT_SCAN" | "SYN_FLOOD" | "UDP_FLOOD" | "ICMP_FLOOD"
    evidence: dict = field(default_factory=dict)   # JSON-serializable ONLY
    description: str = ""            # human-readable, one sentence

NOT_FIRED = RuleResult(fired=False)

class Rule(ABC):
    name: ClassVar[str]              # unique, snake_case, e.g. "port_scan"
    severity: ClassVar[Severity]
    enabled: ClassVar[bool] = True

    def __init__(self, thresholds: dict | None = None): ...   # override defaults per rule
    @abstractmethod
    def evaluate(self, record: dict) -> RuleResult: ...       # record = one extractor record
    def check_config(self, window_seconds: float) -> list[str]: return []  # §3.3
```

**The contract** goes in the `Rule` docstring, word for word. The engine enforces it:
1. `evaluate` **never raises**. It catches internally and returns `NOT_FIRED`.
2. `evaluate` finishes in **< 50 ms**.
3. `evidence` contains only JSON types: `dict`, `list`, `str`, `int`, `float`, `bool`, `None`.
   No `set` values: use a sorted `list`.

`evidence` is for machines (the future LLM prompt, the dashboard): the numbers behind the decision.
`description` is for a human. Keep them separate.

Confidence helper (shared, in `base.py`):
`scaled_confidence(value, threshold) = min(1.0, 0.5 + 0.5 * (value / threshold - 1))`. That gives
0.5 exactly at the threshold and 1.0 at twice the threshold. Only call it when `value >= threshold`.

---

## 3. Engine (`detect/rules/engine.py`)

### 3.1 Auto-discovery, with loud failure

`load_rules(thresholds_config: dict | None) -> list[Rule]`:
- `pkgutil.iter_modules` over the `ptyxiaki.detect.rules` package. Skip `base`, `engine`, `filters`
  and any name starting with `_`.
- Import each module. **If an import fails, raise `RuleLoadError`** that names the module and
  chains the original exception. Don't just log it: a rule that silently disappears is worse
  than a crash at startup.
- Collect concrete `Rule` subclasses with `enabled = True`. **Duplicate `name` → `RuleLoadError`.**
- Sort by `name` so evaluation order is deterministic. No rule may depend on another rule.
- `thresholds_config` is `{rule_name: {key: value}}`, passed into each rule's constructor.
  An unknown rule name or an unknown key → `RuleLoadError` (a typo must not become a silent default).

### 3.2 Evaluation, enforcing the contract

`RuleEngine.evaluate(record) -> list[Alert]` (candidate alerts, before filtering):
- For each rule: wrap `evaluate` in the engine's **own** `try/except Exception`, and time it with
  `time.perf_counter()`.
  - Exception → log it with `logging.exception`, increment `stats["rule_errors"]`, continue.
  - Over 50 ms → `logging.warning` with the rule name and duration, increment `stats["rule_slow"]`
    (the result is still used).
- Fired results become `Alert` objects:

```python
@dataclass(frozen=True)
class Alert:
    ts: str; window_end: str; src_ip: str          # copied from the record
    rule: str; attack_type: str; severity: str
    confidence: float; evidence: dict; description: str
    def to_json(self) -> str: ...                  # one line, used by the CLI
```

### 3.3 Startup feasibility check

`RuleEngine.__init__(rules, window_seconds)` calls `check_config(window_seconds)` on every rule
and raises `ConfigError` listing **all** problems at once. Each rule checks its own thresholds
for impossibility, for example:
- the port-scan port threshold must be `1 ≤ t ≤ 65535`;
- a per-window count threshold must be ≥ 1;
- a rate threshold (packets/s) times `window_seconds` must be ≥ 1 packet, otherwise any single
  packet would fire the rule.

This is the lesson from the related-work analysis: a cap and a threshold that can't both hold
must fail at startup, not silently never fire. We have no caps today. The check must still be
there so that adding one later forces the question.

### 3.4 Alert filters (`detect/rules/filters.py`)

`AlertFilter(min_confidence=0.3, whitelist=frozenset(...), cooldown_seconds=30.0)`.
`AlertFilter.apply(alerts) -> list[Alert]` runs these checks **in this order** and counts each outcome:

| Order | Check | Counter |
|---|---|---|
| 1 | `src_ip` in whitelist → drop | `alerts_whitelisted` |
| 2 | `confidence < min_confidence` → drop | `alerts_suppressed` |
| 3 | same `(rule, src_ip)` alerted less than `cooldown_seconds` ago → drop | `alerts_cooldown` |
| 4 | otherwise → emit, record the cooldown timestamp | `alerts_fired` |

- **Cooldown time is window time** (parse the alert's `window_end`), not wall-clock, so a PCAP
  replay gives the same result as the live run.
- Default whitelist: `192.168.56.1` (Windows host, SSH management) and `192.168.56.30` (the Defender
  itself). Configurable via the CLI.
- Memory bound: when the cooldown dict exceeds 1000 entries, delete entries older than
  `cooldown_seconds` (relative to the newest window time seen).
- `stats` is a plain `dict[str, int]` merged with the engine's stats for the summary.

### 3.5 CLI: `python -m ptyxiaki.detect.rules`

Put this in `detect/rules/__main__.py`. Choose exactly one input source:
- `--pcap FILE`: in-process `extract_windows`;
- `--iface IFACE [--bpf ...]`: in-process live path (§1.2);
- `--records FILE|-`: read extractor JSONL (`-` = stdin), so `extractor ... | python -m ptyxiaki.detect.rules --records -` works.

Other flags: `--window-seconds`, `--min-confidence`, `--cooldown`, `--whitelist IP[,IP...]`,
`--thresholds FILE.json` (the §3.1 format).
- Alerts go to **stdout** as JSONL, one per line.
- Logs and the final summary go to **stderr**: counts of records seen, every stats counter, and
  alerts per `attack_type`. The summary prints on normal exit and on Ctrl+C.

---

## 4. The four baseline rules

One module per rule under `detect/rules/`. Threshold defaults are **placeholders to be calibrated**
against lab captures in Phase 2 evaluation. Put a comment next to each default saying so, and don't
tune them against the test fixture.

| Module / `name` | Severity | Fires when (all per record = one `src_ip` in one window) | Defaults |
|---|---|---|---|
| `port_scan` | MEDIUM | `unique_ports >= min_unique_ports` | `min_unique_ports=20` |
| `syn_flood` | HIGH | `syn_count >= min_syn` **and** `syn_count / max(ack_count,1) >= min_syn_ack` **and** `syn_count / max(unique_ports,1) >= min_syn_per_port` (§11) | `min_syn=200`, `min_syn_ack=5.0`, `min_syn_per_port=5.0` |
| `udp_flood` | HIGH | `protocol_counts.udp / window_seconds >= min_udp_rate` | `min_udp_rate=200.0` |
| `icmp_flood` | MEDIUM | `protocol_counts.icmp / window_seconds >= min_icmp_rate` | `min_icmp_rate=100.0` |

Notes:
- Compute rates from counts ÷ the window length. The window length comes from the
  record (`window_end - ts`), not from a global, so a rule stays correct if `--window-seconds` changes.
- `port_scan` vs `syn_flood` overlap: a fast SYN scan can trip both. ~~That's fine. Both alerts go
  out, and the dual label is discussed in evaluation.~~ Superseded by §11: `syn_flood` now requires
  several SYNs per port, so a scan gets one label. Still don't add cross-rule suppression (see §3.1:
  no rule may depend on another).
- Confidence = `scaled_confidence` of the primary metric (unique ports / syn count / rate).
- Evidence: the metric values used plus the thresholds, e.g.
  `{"unique_ports": 57, "threshold": 20, "window_seconds": 2.0}`.
- Description example: `"57 distinct destination ports from 192.168.56.10 in 2.0 s (threshold 20)"`.

---

## 5. Tests (`tests/`)

Add `pytest>=8` to a new `requirements-dev.txt` and add a `[tool.pytest.ini_options]` section
(`testpaths = ["tests"]`) to `pyproject.toml`.

### 5.1 The principle behind these tests

**Rule tests build their input records by running packets through the real extractor, never with
hand-written feature dicts.** If the extractor's output shape changes, rule tests must break.
Provide `tests/helpers.py` with small builders that create Scapy packet **objects in memory**
(nothing is ever sent) with explicit `pkt.time`, then pass them through `WindowAggregator`, e.g.
`records_for(packets, window_seconds=2.0) -> list[dict]`.

### 5.2 Test list

`tests/test_extractor.py`
- window boundary: packets at t=0.1 and t=2.1 → two records;
- `tick` before expiry+grace → `[]`; after → the record; `tick` with nothing open → `[]`;
- `flush` returns the open window; a second `flush` → `[]`;
- late packet (t=1.9 arriving after t=2.1) folds into the current window (documents the limitation);
- new `syn_count` / `ack_count` values are correct; the `_safe_ratio` quirk is pinned by a test;
- **regression:** `extract_windows` output on a fixed in-memory packet list equals a stored expected
  JSON (`tests/data/extractor_golden.json`), apart from the two new keys.

`tests/test_rules.py`, one pair per rule: fires just above the threshold, doesn't fire just below.
Plus:
- every rule's evidence passes `json.dumps` (parametrized over all loaded rules);
- `check_config` rejects an impossible threshold (e.g. `min_unique_ports=0` and `70000`).

`tests/test_engine.py`
- a rule that raises doesn't crash `evaluate`, and `rule_errors` goes up (register a test-only
  rule class directly in the engine; don't put broken modules into the package);
- a rule that sleeps 60 ms logs a warning (`caplog`), and `rule_slow` goes up;
- discovery finds exactly the four rules; an unknown name/key in thresholds config → `RuleLoadError`;
- import failure is loud: monkeypatch `importlib.import_module` to raise → `RuleLoadError`.

`tests/test_filters.py`: each of the four outcomes in §3.4, in order, with counters; cooldown
expires after `cooldown_seconds` of *window time*; the dict is pruned past 1000 entries.

`tests/test_e2e.py`
- PCAP → `extract_windows` → engine → filter; asserts that **at least one `PORT_SCAN` alert with
  `src_ip == "192.168.56.10"`** comes out, and that every emitted alert's `src_ip` is a
  real source IP in the capture;
- fixture path: `tests/fixtures/portscan_lab.pcap`. **If it's missing, `pytest.skip` with a message
  pointing to §6.** Don't fake it with a synthetic PCAP: the point is a real capture.

`.gitignore` currently ignores `*.pcap`. Add the exception `!tests/fixtures/*.pcap`, and keep the
fixture small (a few hundred KB at most).

---

## 6. The PCAP fixture (a manual lab step for the user, not Claude Code)

The user records a short capture on the Defender (`enp0s8`) during a port scan run in the lab,
following `docs/safety-checklist.md` in full (NAT cable disconnected on every VM, `ping 8.8.8.8`
fails, target is a lab IP). The capture is trimmed to the scan and saved as
`tests/fixtures/portscan_lab.pcap`. The planning session will guide this step separately. Claude
Code only has to make the E2E test skip cleanly until the file exists.

---

## 7. Known limitations to record (in docstrings; they later go into the thesis)

- SSH brute force and Slowloris aren't detectable with the current features: we'd need per-destination-port
  connection counts and connection duration. Deferred on purpose.
- Rules are per `(window, src_ip)`, so an attack spread over many source IPs slips under
  per-IP thresholds.
- Placeholder thresholds: the numbers in §4 aren't calibrated yet.
- Late packets fold into the current window (§1.4); the live window clock uses wall time (§1.1).
- Live capture under a burst (added by Phase 2A.1): the 16 MiB receive buffer turns packet loss
  into delay. The first window of a nmap burst alerted at `window_end + 0.74 s`, backlog drain time.

---

## 8. Implementation order (one commit each; run `pytest` before every commit)

1. `pytest` scaffolding + `tests/helpers.py` + the extractor golden regression test (against **current** code).
2. `WindowAggregator` refactor; `extract_windows` becomes a wrapper; the golden test must still pass.
3. `tick` / `flush` + `idle_yield` in the sniffer + `extract_windows_live` + the live CLI path + extractor tests.
4. `syn_count` / `ack_count` + the `_safe_ratio` docstring + the out-of-order TODO (update the golden file).
5. `detect/rules/` package: `base.py` + `engine.py` (discovery, contract enforcement, feasibility) + engine tests.
6. `filters.py` + filter tests.
7. The four rules + rule tests.
8. `__main__.py` CLI + E2E test (skipping) + `.gitignore` exception.
9. Update `CLAUDE.md` (Progress, structure: `detect/rules/` is now a package, how to run tests).

## 9. Done when

- `pytest` is green; the E2E test is skipped with a clear message (until the fixture exists).
- `python -m ptyxiaki.features.extractor --pcap X` output is unchanged except for the two new keys.
- On the Defender: `sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1"`
  runs, prints its summary on Ctrl+C, and a window is sealed about 2.5 s after traffic stops
  (visible by running the extractor live and watching the last record appear without new traffic).
- Branch pushed. **Don't merge to `main`** until the user has done the learning exercise and the
  E2E test passes with the real fixture.

---

## 10. Amendments after the code and security reviews (2026-09-24)

Implementation happened as specified above; `/code-review` and `/security-review`
then found fifteen and two findings respectively, and fixing them changed three
decisions this spec had made. Recorded here so the spec and the code agree.

**Three feature keys, not two (changes §1.3 and the §0 ground rule).** Rules were
re-deriving the window length by subtracting `ts` from `window_end`, but `_iso()`
rounds both to whole seconds: with `--window-seconds 0.5` the subtraction gave
0.0 and every rate rule silently stopped firing, and with 1.5 it gave 1.0 and
every rate came out 50% too high. The aggregator knows the exact float, so
records now also carry `features.window_seconds`. `record_window_seconds()` keeps
the timestamp subtraction only as a fallback for records written before this
existed. The golden test still locks the rest of the shape.

**The CLI refuses a fractional `--window-seconds`.** Whole-second timestamps mean
two 0.5 s windows would share a `ts`, and any consumer reading those timestamps
back would merge them. The library still accepts any float; only the CLI insists
on a whole number of seconds.

**`--min-confidence` defaults to 0.5, not 0.3 (changes §3.5).** `scaled_confidence`
returns 0.5 at the threshold and rules only fire at or above it, so every alert
scores in [0.5, 1.0] and a floor of 0.3 could never suppress anything.

**A sealed window is never reopened (extends §1.4).** After `tick()` sealed a
window, a packet that still belonged to it reopened the window and produced a
second record with the same `ts`, `window_end` and `src_ip` - a duplicate in the
dataset whenever live capture delay exceeded `idle_grace`. Late packets now fold
forward into the next window, which is the trade-off §1.4 already documents.

**The cooldown is directional, and whitelisted alerts are logged (changes §3.4).**
The security review showed that one record claiming a window in the year 9999
wrote that time into the cooldown table and silenced that `(rule, src_ip)` for
the rest of the run, because *any* alert that was not newer counted as "inside
the cooldown". Suppression now applies only to alerts newer than the stored one;
an older one is emitted, counted as `alerts_out_of_order`, and resets the stored
time. Separately, a whitelisted alert is now logged at WARNING instead of
vanishing, because the source address it matches on is trivially forged
(`hping3 -a`) - the whitelist suppresses the alert, not the knowledge of it.
`MAX_COOLDOWN_ENTRIES` is now a real cap: oldest entries are evicted once it is
reached, since nothing expires during a flood from thousands of sources.

**Ingest validation (new).** `RuleEngine.evaluate` checks `ts`, `window_end` and
`src_ip` once and skips a record that cannot identify itself (counted as
`records_invalid`); before that, one truncated JSONL line raised `KeyError` and
killed the run. `AlertFilter` tolerates an unparsable `window_end` the same way
(`alerts_undated`). Also add to §7's limitations list: an attacker who spoofs a
whitelisted source address is not alerted on.

---

## 11. Amendment after the lab capture (2026-09-25)

**`syn_flood` caps the number of destination ports (changes §4).** The lab fixture
`tests/fixtures/portscan_lab.pcap` (a port scan from 192.168.56.10 against
192.168.56.20: 2005 packets over 5.4 s) puts 1000 SYN, 0 ACK and 1000 distinct
destination ports into one 2 s window. With the §4 placeholders (200 SYN, ratio 5),
that window tripped both `port_scan` and `syn_flood`. §4 had accepted this as a
dual label, but the data shows a cleaner split. A flood hits one port, or a few;
a scan hits hundreds. So `syn_flood` now also requires
`unique_ports <= max_unique_ports` (default 10, a placeholder like the rest).

This keeps the §3.1 rule. `syn_flood` reads one more feature of the same record
and does not look at any other rule or its output. On the fixture the detector
now raises `PORT_SCAN` only, and the E2E test asserts that no `SYN_FLOOD` alert
appears.

A limitation for §7: a SYN flood spread across more than `max_unique_ports`
ports, or one that randomizes the destination port, is no longer labelled a SYN
flood. If it touches at least `min_unique_ports` ports, `port_scan` still reports
it, so it is mislabelled, not missed. The calibration step should check this
case.

**Update (2026-09-27, calibration).** The check was run (`syn_flood.sh --spread
15`, `tests/fixtures/spread15_lab.jsonl`): the flood over 15 ports raised no
alert at all. The port cap is therefore replaced. `syn_flood` now requires
`syn_count / max(unique_ports, 1) >= min_syn_per_port` (default 5.0; the lab
scans measure 1.0 SYN per port, the floods 32.8 or more). A flood over 11-19
ports is now a SYN flood. A flood over 20+ ports raises both `SYN_FLOOD` and
`PORT_SCAN`, and one that randomises the destination port is still labelled
a scan. Evidence and threshold choice: `experiments/calibration-2026-09-27.md`.
