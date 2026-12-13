"""Phase 4A T8: the live hybrid in A7 (spec "Μετρικές και πίνακες", T8).

    python -m ptyxiaki.eval t8 --hybrid-log H.jsonl --mitigation-log M.jsonl --manifest MAN.jsonl \
        [--run-log RUN.txt] [-o T8.md]

Written after the tag `prereg-eval-03` and before A7 runs (spec run list step
11: "the T8 code is written after the tag"). The inputs are three files of one
live run on the Defender. All their times come from the Defender's clock, so
no clock sync between machines is needed:

- the hybrid's `--hybrid-log`: one line per CONFIRM / ESCALATE record, with its
  `outcome` (`decided`, `coalesced`, `dropped`, `abandoned`), the queue wait,
  and `logged_at` (`time.time()` when the fate was known);
- the `--mitigation-log`: one event per alert that reached the firewall, with
  `t_alert` (the alert handed to mitigation) and `t_applied`;
- the orchestrator's manifest: the episodes with their measured `t_start` /
  `t_end` (whole seconds, so every time below is ±1 s).

T8 holds:

- **Queue wait p50 / p95 of the escalations only** (ESCALATE lines with
  outcome `decided`), nearest rank as in the live summary. CONFIRM is shown
  on its own line, for comparison, and is not part of the T8 number.
- **dropped / coalesced / abandoned**, per route and per source.
- **Attack -> first decision and -> block, per episode.** The first decision
  is the first alert of the episode's source that reached the firewall at or
  after `t_start` (`t_alert`), up to 60 s after `t_end` (the tail of 3A D11),
  and never past the next episode of the same source. It is credited to the
  LLM when a `decided` hybrid-log line of the same source and window gave an
  attack answer that H1b kept, and to the rules otherwise. The block is the
  first `block_applied` or `block_refreshed` of the source in the same span
  (`t_applied`); `block_refreshed` counts, because a block can still be in
  force from an earlier alert.
- **Wrong blocks:** every `block_applied` / `block_refreshed` of an address
  that is the source of no episode (the client .40, the Victim), per address.
  Refusals (`block_refused`, e.g. the never-block guard on the Victim) are
  listed apart: they are not blocks. The attacker's blocks outside every
  episode span are listed too.

With `--run-log` (the detector's stderr), the counts of the hybrid log are
checked against the summary the detector printed at the end of the run.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.label import Episode, load_manifest
from ptyxiaki.eval.timeutil import to_iso

TAIL_S = 60.0
BLOCK_EVENTS = ("block_applied", "block_refreshed")
OUTCOMES = ("decided", "coalesced", "dropped", "abandoned")
ROUTES = ("ESCALATE", "CONFIRM")
#: hybrid-log count -> the detector summary key it must equal (`--run-log`).
SUMMARY_KEYS = {"decided": "llm_decisions", "coalesced": "hybrid_coalesced", "dropped": "llm_queue_dropped",
                "abandoned": "llm_abandoned"}


class T8Error(ValueError):
    """An input T8 cannot read."""


def read_lines(path: str | Path) -> list[dict]:
    lines = []
    with open(path, encoding="utf-8") as handle:
        for number, text in enumerate(handle, start=1):
            text = text.strip()
            if not text:
                continue
            try:
                line = json.loads(text)
            except json.JSONDecodeError as exc:
                raise T8Error(f"{path} line {number}: not JSON: {exc}") from exc
            if not isinstance(line, dict):
                raise T8Error(f"{path} line {number}: not a JSON object")
            lines.append(line)
    return lines


def read_run_summary(path: str | Path) -> dict[str, float]:
    """The `key: number` lines after `--- detection summary ---` in the detector's stderr."""
    summary: dict[str, float] = {}
    inside = False
    for text in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if text.strip().startswith("--- detection summary"):
            inside, summary = True, {}
            continue
        if not inside or ":" not in text:
            continue
        key, _, value = text.partition(":")
        try:
            summary[key.strip()] = float(value.strip())
        except ValueError:
            continue
    if not inside:
        raise T8Error(f"{path}: no '--- detection summary ---' (did the detector stop with Ctrl+C?)")
    return summary


def percentile(values: Sequence[float], q: float) -> float | None:
    from ptyxiaki.detect.llm.worker import percentile as nearest_rank

    return nearest_rank(list(values), q)


def _seconds(value: float | None) -> str:
    return "–" if value is None else f"{value:.1f}"


def _ms(value: float | None) -> str:
    return "–" if value is None else f"{value:.0f}"


@dataclass(frozen=True)
class EpisodeTiming:
    episode: Episode
    span_end: float
    first_alert: dict | None  # the mitigation event of the first alert
    decided_by: str | None  # "LLM" or "rules"
    first_block: dict | None
    first_llm_attack: dict | None  # the first hybrid-log line that gave a kept attack answer

    @property
    def decision_s(self) -> float | None:
        return None if self.first_alert is None else float(self.first_alert["t_alert"]) - self.episode.t_start

    @property
    def block_s(self) -> float | None:
        return None if self.first_block is None else float(self.first_block["t_applied"]) - self.episode.t_start

    @property
    def llm_decision_s(self) -> float | None:
        if self.first_llm_attack is None:
            return None
        return float(self.first_llm_attack["logged_at"]) - self.episode.t_start


def _kept_attack(line: dict) -> bool:
    return (line.get("outcome") == "decided" and line.get("label_pred") not in (None, BENIGN)
            and not line.get("rejected_inconsistent") and line.get("parse_ok") is not False)


def episode_spans(episodes: Sequence[Episode]) -> list[float]:
    """The end of each episode's span: `t_end` + 60 s, cut at the next episode of the same source."""
    ends = []
    for episode in episodes:
        later = [e.t_start for e in episodes if e.src_ip == episode.src_ip and e.t_start > episode.t_start]
        ends.append(min([episode.t_end + TAIL_S, *later]))
    return ends


def episode_timings(episodes: Sequence[Episode], hybrid: Sequence[dict], events: Sequence[dict]) -> list[EpisodeTiming]:
    llm_windows = {(line.get("src_ip"), line.get("window_end")) for line in hybrid if _kept_attack(line)}
    alerts = sorted((e for e in events if e.get("t_alert") is not None), key=lambda e: float(e["t_alert"]))
    blocks = sorted((e for e in events if e.get("event") in BLOCK_EVENTS and e.get("t_applied") is not None),
                    key=lambda e: float(e["t_applied"]))
    attacks = sorted((line for line in hybrid if _kept_attack(line) and line.get("logged_at") is not None),
                     key=lambda line: float(line["logged_at"]))
    timings = []
    for episode, end in zip(episodes, episode_spans(episodes)):
        def inside(t: float, start: float = episode.t_start, stop: float = end) -> bool:
            return start <= t <= stop

        alert = next((e for e in alerts if e.get("ip") == episode.src_ip and inside(float(e["t_alert"]))), None)
        by = None
        if alert is not None:
            by = "LLM" if (alert.get("ip"), alert.get("window_end")) in llm_windows else "rules"
        block = next((e for e in blocks if e.get("ip") == episode.src_ip and inside(float(e["t_applied"]))), None)
        llm = next((x for x in attacks if x.get("src_ip") == episode.src_ip and inside(float(x["logged_at"]))), None)
        timings.append(EpisodeTiming(episode, end, alert, by, block, llm))
    return timings


@dataclass
class WrongBlocks:
    ip: str
    applied: int = 0
    refreshed: int = 0
    first: float | None = None
    attack_types: Counter = field(default_factory=Counter)

    def add(self, event: dict) -> None:
        if event["event"] == "block_applied":
            self.applied += 1
        else:
            self.refreshed += 1
        t = float(event["t_applied"])
        self.first = t if self.first is None else min(self.first, t)
        self.attack_types[str(event.get("attack_type"))] += 1


def wrong_blocks(episodes: Sequence[Episode], events: Sequence[dict]) -> dict[str, WrongBlocks]:
    attackers = {e.src_ip for e in episodes}
    found: dict[str, WrongBlocks] = {}
    for event in events:
        if event.get("event") in BLOCK_EVENTS and event.get("ip") not in attackers:
            found.setdefault(str(event["ip"]), WrongBlocks(str(event["ip"]))).add(event)
    return dict(sorted(found.items()))


def attacker_blocks_outside(episodes: Sequence[Episode], events: Sequence[dict]) -> list[dict]:
    spans = list(zip(episodes, episode_spans(episodes)))
    out = []
    for event in events:
        if event.get("event") not in BLOCK_EVENTS or event.get("t_applied") is None:
            continue
        mine = [(e, end) for e, end in spans if e.src_ip == event.get("ip")]
        if mine and not any(e.t_start <= float(event["t_applied"]) <= end for e, end in mine):
            out.append(event)
    return out


@dataclass
class T8:
    episodes: list[Episode]
    hybrid: list[dict]
    events: list[dict]
    summary: dict[str, float] | None = None
    names: tuple[str, str, str, str | None] = ("", "", "", None)  # hybrid log, mitigation log, manifest, run log


def build(hybrid_log: str | Path, mitigation_log: str | Path, manifest: str | Path,
          run_log: str | Path | None = None) -> T8:
    episodes = load_manifest(str(manifest))
    if not episodes:
        raise T8Error(f"{manifest}: no episodes")
    hybrid = read_lines(hybrid_log)
    unknown = sorted({str(line.get("outcome")) for line in hybrid} - set(OUTCOMES))
    if unknown:
        raise T8Error(f"{hybrid_log}: unknown outcome(s) {', '.join(unknown)}; is it a --hybrid-log?")
    events = read_lines(mitigation_log)
    summary = read_run_summary(run_log) if run_log else None
    return T8(episodes, hybrid, events, summary,
              (str(hybrid_log), str(mitigation_log), str(manifest), None if run_log is None else str(run_log)))


# --- render --------------------------------------------------------------------------------------

def _queue_lines(t8: T8) -> list[str]:
    lines = ["| route | decided | queue wait p50 ms | queue wait p95 ms | max ms | backend latency p50 ms | "
             "p95 ms |", "|---|---|---|---|---|---|---|"]
    for route in ROUTES:
        decided = [x for x in t8.hybrid if x.get("route") == route and x.get("outcome") == "decided"]
        waits = [float(x["queue_wait_ms"]) for x in decided if x.get("queue_wait_ms") is not None]
        latency = [float(x["latency_ms"]) for x in decided if x.get("latency_ms") is not None]
        label = route + (" (T8)" if route == "ESCALATE" else " (for comparison, not T8)")
        lines.append(f"| {label} | {len(decided)} | {_ms(percentile(waits, 50))} | {_ms(percentile(waits, 95))} | "
                     f"{_ms(max(waits) if waits else None)} | {_ms(percentile(latency, 50))} | "
                     f"{_ms(percentile(latency, 95))} |")
    return lines


def _outcome_lines(t8: T8) -> list[str]:
    sources = sorted({str(x.get("src_ip")) for x in t8.hybrid})
    lines = ["| route | source | " + " | ".join(OUTCOMES) + " | lines |", "|---|---|" + "---|" * (len(OUTCOMES) + 1)]
    for route in ROUTES:
        for source in [*sources, "all"]:
            group = [x for x in t8.hybrid if x.get("route") == route and (source == "all" or x.get("src_ip") == source)]
            if not group and source != "all":
                continue
            counts = Counter(x.get("outcome") for x in group)
            lines.append(f"| {route} | {source} | " + " | ".join(str(counts[o]) for o in OUTCOMES)
                         + f" | {len(group)} |")
    counts = Counter(x.get("outcome") for x in t8.hybrid)
    lines.append("| all | all | " + " | ".join(str(counts[o]) for o in OUTCOMES) + f" | {len(t8.hybrid)} |")
    rejected = sum(1 for x in t8.hybrid if x.get("outcome") == "decided" and x.get("rejected_inconsistent"))
    lines += ["", f"Decided answers that H1b rejected (`rejected_inconsistent`): {rejected}."]
    if t8.summary is not None:
        lines += ["", "Check against the detector summary (`--run-log`):", "",
                  "| hybrid log | count | summary key | summary | same |", "|---|---|---|---|---|"]
        for outcome, key in SUMMARY_KEYS.items():
            value = t8.summary.get(key)
            same = "–" if value is None else ("yes" if value == counts[outcome] else "**no**")
            shown = "missing" if value is None else f"{value:g}"
            lines.append(f"| {outcome} | {counts[outcome]} | `{key}` | {shown} | {same} |")
        for key in ("llm_queue_wait_p50_ms", "llm_queue_wait_p95_ms"):
            if key in t8.summary:
                lines.append(f"| (all routes) | | `{key}` | {t8.summary[key]:g} | – |")
    return lines


def _episode_lines(t8: T8) -> list[str]:
    lines = ["| episode | t_start (manifest) | span end | first decision: s after t_start | by | its window_end | "
             "first kept LLM attack answer: s | block: s after t_start | event | ipmac | mitigation s (block − alert) |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for t in episode_timings(t8.episodes, t8.hybrid, t8.events):
        e = t.episode
        block = t.first_block
        mitigation = None
        if block is not None and block.get("t_alert") is not None:
            mitigation = float(block["t_applied"]) - float(block["t_alert"])
        lines.append(
            f"| {e.attack_type} {e.src_ip} | {to_iso(e.t_start)} | {to_iso(t.span_end)} | {_seconds(t.decision_s)} | "
            f"{t.decided_by or 'none'} | {'–' if t.first_alert is None else t.first_alert.get('window_end')} | "
            f"{_seconds(t.llm_decision_s)} | {_seconds(t.block_s)} | "
            f"{'none' if block is None else block['event']} | {'–' if block is None else block.get('ipmac')} | "
            f"{'–' if mitigation is None else f'{mitigation:.3f}'} |")
    return lines


def _wrong_lines(t8: T8) -> list[str]:
    wrong = wrong_blocks(t8.episodes, t8.events)
    lines = ["| address | block_applied | block_refreshed | first block (UTC) | as class |", "|---|---|---|---|---|"]
    for ip, w in wrong.items():
        classes = ", ".join(f"{name} {count}" for name, count in w.attack_types.most_common())
        lines.append(f"| {ip} | {w.applied} | {w.refreshed} | {to_iso(w.first)} | {classes} |")
    if not wrong:
        lines.append("| none | 0 | 0 | – | – |")
    refused = Counter((str(e.get("ip")), str(e.get("error"))) for e in t8.events if e.get("event") == "block_refused")
    lines += ["", "Refused blocks (not blocks; `block_refused`):", "", "| address | reason | events |", "|---|---|---|"]
    lines += [f"| {ip} | {reason} | {n} |" for (ip, reason), n in sorted(refused.items())] or ["| none | – | 0 |"]
    failed = Counter(str(e.get("ip")) for e in t8.events if e.get("event") in ("block_failed", "block_abandoned"))
    if failed:
        lines += ["", "Failed or abandoned blocks: " + ", ".join(f"{ip} {n}" for ip, n in sorted(failed.items())) + "."]
    outside = attacker_blocks_outside(t8.episodes, t8.events)
    lines += ["", f"Blocks of an attacker outside every episode span: {len(outside)}."]
    lines += [f"- {e.get('ip')} {e['event']} at {to_iso(float(e['t_applied']))} ({e.get('attack_type')})" for e in outside]
    return lines


def render(t8: T8) -> str:
    hybrid, mitigation, manifest, run = t8.names
    return "\n".join([
        "# T8 — live hybrid (spec 4A, A7)",
        "",
        f"Inputs: hybrid log `{hybrid}` ({len(t8.hybrid)} lines), mitigation log `{mitigation}` ({len(t8.events)} "
        f"events), manifest `{manifest}` ({len(t8.episodes)} episodes)"
        + (f", run log `{run}`." if run else "."),
        "",
        "All times are the Defender's clock; the manifest has whole seconds, so every time is ±1 s.",
        "",
        "## Queue wait (decided lines of the hybrid log)",
        "",
        *_queue_lines(t8),
        "",
        "## Outcomes: dropped, coalesced, abandoned",
        "",
        *_outcome_lines(t8),
        "",
        "## Attack → first decision → block, per episode",
        "",
        "First decision = the first alert of the episode's source at the firewall (`t_alert`) in "
        "[t_start, span end]; span end = `t_end` + 60 s, cut at the next episode of the same source. "
        "`by` = LLM when a decided hybrid-log line of that source and window gave an attack answer H1b kept. "
        "Block = the first `block_applied` / `block_refreshed` of the source in the same span (`t_applied`).",
        "",
        *_episode_lines(t8),
        "",
        "## Wrong blocks",
        "",
        "Blocks (`block_applied` / `block_refreshed`) of an address that is the source of no episode.",
        "",
        *_wrong_lines(t8),
    ]).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.eval t8", description=__doc__.split("\n\n")[0])
    add_arguments(parser)
    return run(parser.parse_args(argv))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hybrid-log", required=True, help="the detector's --hybrid-log")
    parser.add_argument("--mitigation-log", required=True, help="the detector's --mitigation-log")
    parser.add_argument("--manifest", required=True, help="the orchestrator's manifest (measured times)")
    parser.add_argument("--run-log", help="the detector's stderr, to check the counts against its summary")
    parser.add_argument("-o", "--out", help="write the Markdown here (default: stdout)")


def run(args: argparse.Namespace) -> int:
    from ptyxiaki.eval.label import LabelError

    try:
        t8 = build(args.hybrid_log, args.mitigation_log, args.manifest, args.run_log)
        text = render(t8)
    except (T8Error, LabelError, OSError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote T8 -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
