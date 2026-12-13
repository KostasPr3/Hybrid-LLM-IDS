"""CLI for the rule-based detector: `python -m ptyxiaki.detect.rules`.

Reads one of three sources - a PCAP, a live interface, or extractor JSONL on
stdin - and writes one alert per line to stdout. Logs and the closing summary
go to stderr, so `... | jq` and `... > alerts.jsonl` both stay clean:

    python -m ptyxiaki.detect.rules --pcap data/portscan.pcap
    sudo .venv/bin/python -m ptyxiaki.detect.rules --iface enp0s8 --bpf "not host 192.168.56.1"
    python -m ptyxiaki.features.extractor --pcap x.pcap | python -m ptyxiaki.detect.rules --records -

With `--mitigate`, every emitted alert is also handed to the Phase 2B
firewall, which blocks its source on the enforcing host (see
ptyxiaki.mitigate). Mitigation events go to stderr and, with
`--mitigation-log`, one JSON line each to that file. Before a block, the
alert's source MACs are checked against the IP-to-MAC bindings (Phase 2B.1):
`--mac-bindings` loads static ones, and the run learns more from ARP and
from quiet traffic; `--ipmac-policy` says what to do with an address that
cannot be verified.

With `--detector llm` (Phase 3A), the same records go to the LLM detector
instead of the rules: a bounded queue feeds one worker thread that asks Ollama
(`--llm-model`, `--ollama-url`), so capture never waits on the model. The
alerts pass through the same filter and mitigation path; the summary adds the
decision counts, `llm_queue_dropped` and the queue-wait / inference
percentiles. Gemini is offline only and has no live option. The prompt is the
frozen v2 by default (`--prompt-version`); an evaluation PCAP or records file
(`data/evaluation/`, `eval-*`) is refused with any other prompt.

With `--detector hybrid` (Phase 4A, spec H6), the rules decide first and
the LLM sees only the doubtful windows. The router (`detect/hybrid`, frozen
zones from `--zones`) sends each record to CLEAR_ATTACK / CLEAR_BENIGN, whose
rule decision goes out at once, or to CONFIRM / ESCALATE, which go to the LLM
queue with one waiting record per source (the newest wins). The Victim and
the whitelisted hosts never go to the LLM (H3). The summary adds
`routed_{clear_attack,confirm,escalate,clear_benign}` and `hybrid_coalesced`
to the rule and `llm_*` counters; the queue-wait percentiles are then of the
windows sent to the LLM only. An evaluation input is refused unless both the
prompt and the zone file are the frozen ones. A window in a zone never
teaches an IP-to-MAC binding, so `--mitigate` with the hybrid needs
`--mac-bindings` (exit 2 without). `--hybrid-log` appends one JSON line per
CONFIRM / ESCALATE record when its fate is known: decided (class,
confidence, queue wait, latency), coalesced (and by which newer record),
dropped or abandoned. A CONFIRM keeps the rule's alert (counted as
`hybrid_confirm_fallback`) when the full queue refuses it, when it comes
after a refused backend, or when its answer fails open; no fallback from the
start of the shutdown (`hybrid.live`). A refused backend stops the LLM-only
detector; the hybrid instead goes on with the rules and the mitigation,
warns, and exits 3 at the end (spec amendment of 2026-11-02).

`--pcap-realtime` replays a PCAP at the pace of its own timestamps: each
record is released when as much wall time has passed since the start as
traffic time since the first window opened (its `window_end`). Without it a
PCAP is read as fast as possible, so every record reaches the LLM queue at
once and the queue numbers mean nothing for a live run.
"""

import argparse
import json
import logging
import math
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator

from ptyxiaki.capture.sniffer import MAX_RCVBUF_MB, CaptureStats, capture_summary_lines
from ptyxiaki.detect.rules.live_outputs import RecordsLog, StatsFile, counters
from ptyxiaki.mitigate.approval import (
    ApprovalMitigationWorker,
    ApprovalQueue,
    ConsoleDir,
    ConsoleDirError,
    ConsoleServer,
    LockedSink,
)
from ptyxiaki.detect.llm.__main__ import add_ollama_arguments
from ptyxiaki.detect.llm.worker import DEFAULT_QUEUE_SIZE
from ptyxiaki.detect.rules.base import ConfigError, RuleLoadError, parse_iso
from ptyxiaki.detect.rules.engine import RuleEngine, load_rules
from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS, DEFAULT_WHITELIST, AlertFilter
from ptyxiaki.mitigate.__main__ import add_target_arguments
from ptyxiaki.mitigate.agent import MAX_TTL_SECONDS
from ptyxiaki.mitigate.firewall import DEFAULT_TTL_SECONDS, Firewall, build_never_block
from ptyxiaki.mitigate.ipmac import DEFAULT_IPMAC_POLICY, IPMAC_POLICIES, IpMacBindings, load_static_bindings
from ptyxiaki.mitigate.runner import MitigationError, parse_ssh_target, runner_from_target
from ptyxiaki.mitigate.safedir import SafeDirError
from ptyxiaki.mitigate.worker import MitigationWorker
from ptyxiaki.features.extractor import (
    DEFAULT_WINDOW_SECONDS,
    ArpSink,
    extract_windows,
    extract_windows_live,
)

logger = logging.getLogger("ptyxiaki.detect.rules")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m ptyxiaki.detect.rules",
        description="Run the rule-based baseline detector and print one JSON alert per line.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", help="read packets from this PCAP file")
    source.add_argument("--iface", help="capture live on this interface, e.g. enp0s8 (needs root)")
    source.add_argument("--records", help="read extractor JSON Lines from this file ('-' = stdin)")
    parser.add_argument(
        "--pcap-realtime",
        action="store_true",
        help="with --pcap: release each record at its window_end, paced like the capture, not as fast as possible",
    )

    parser.add_argument("--bpf", dest="bpf_filter", default=None, help="live capture only: BPF filter")
    parser.add_argument(
        "--rcvbuf-mb",
        type=int,
        default=16,
        help="live capture only: capture socket receive buffer in MiB; Scapy's default drops most of a burst (default: 16)",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        help=(
            "window size, a whole number of seconds; must match the records when using "
            f"--records (default: {DEFAULT_WINDOW_SECONDS:.0f})"
        ),
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.5,
        help=(
            "drop alerts below this confidence; rules score 0.5 at their threshold and 1.0 at "
            "twice it, so anything at or below 0.5 keeps every alert (default: 0.5)"
        ),
    )
    parser.add_argument("--cooldown", type=float, default=30.0, help="seconds of window time to silence a repeated (rule, source) alert (default: 30)")
    parser.add_argument(
        "--whitelist",
        default=",".join(sorted(DEFAULT_WHITELIST)),
        help="comma-separated source IPs that never alert (default: the Windows host and the Defender); pass '' to disable",
    )
    parser.add_argument(
        "--protected-hosts",
        default=",".join(sorted(DEFAULT_PROTECTED_HOSTS)),
        help=(
            "comma-separated IPs of the hosts we defend; a port_scan or icmp_flood alert whose source "
            "is one of them is reply/reflection traffic and is dropped with a warning "
            "(default: the lab Victim); pass '' to disable"
        ),
    )
    parser.add_argument("--thresholds", help="JSON file of {rule_name: {threshold: value}} overrides")
    parser.add_argument("--verbose", action="store_true", help="log every record, not just warnings")

    llm = parser.add_argument_group("LLM detector (Phase 3A / 4A; only with --detector llm or hybrid)")
    llm.add_argument("--detector", choices=("rules", "llm", "hybrid"), default="rules",
                     help="decision layer: the rule baseline (default), the LLM via Ollama, or the hybrid "
                          "(rules first, the LLM for the doubtful windows)")
    llm.add_argument("--llm-model", help="Ollama model for --detector llm|hybrid, e.g. gemma3:4b")
    add_ollama_arguments(llm)
    llm.add_argument("--prompt-version", default=None,
                     help="prompt file under detect/llm/prompts (default: the frozen v2)")
    llm.add_argument("--llm-queue-size", type=int, default=DEFAULT_QUEUE_SIZE,
                     help=f"records waiting for the LLM; a full queue drops the new record (default: {DEFAULT_QUEUE_SIZE})")
    llm.add_argument("--zones", help="hybrid only: the zone file (default: config/hybrid-zones.json, frozen)")
    llm.add_argument("--hybrid-log", help="hybrid only: append one JSON line per CONFIRM / ESCALATE record "
                                          "(decided, coalesced, dropped or abandoned) to this file")

    mitigation = parser.add_argument_group("mitigation (Phase 2B; off unless --mitigate is given)")
    add_target_arguments(mitigation, "--mitigate", required=False)
    mitigation.add_argument(
        "--block-ttl",
        type=int,
        default=DEFAULT_TTL_SECONDS,
        help=f"seconds a block lasts; the enforcing host's kernel expires it (default: {DEFAULT_TTL_SECONDS})",
    )
    mitigation.add_argument("--mitigation-log", help="append one JSON line per mitigation event to this file")
    mitigation.add_argument(
        "--mac-bindings",
        help='JSON file of static IP-to-MAC bindings, {"192.168.56.20": "08:00:27:7a:19:94", ...}; they win over learned ones',
    )
    mitigation.add_argument(
        "--ipmac-policy",
        choices=IPMAC_POLICIES,
        default=DEFAULT_IPMAC_POLICY,
        help=(
            "what to do with an alert whose IP-to-MAC binding is unknown: learn = block it with a warning, "
            "strict = refuse it, off = skip the IP-to-MAC check entirely (default: %(default)s)"
        ),
    )

    console = parser.add_argument_group("operator approval (Phase 4B Part II; off unless --llm-block approve)")
    console.add_argument("--llm-block", choices=("auto", "approve"), default="auto",
                         help="auto = block every alert as before (default); approve = block CLEAR_ATTACK / CONFIRM at "
                              "once, but an ESCALATE attack decision waits for the operator (needs --detector hybrid, "
                              "--mitigate, --console-dir and --console-user)")
    console.add_argument("--console-dir", help="approve only: the console folder (owned by --console-user, mode 0700, "
                                               "with a requests/ folder, also 0700)")
    console.add_argument("--console-user", help="approve only: the user who owns --console-dir (the page's user)")
    console.add_argument("--pending-ttl", type=float, default=120.0,
                         help="approve only: seconds a pending block waits for the operator (default: 120)")
    console.add_argument("--reject-silence", type=float, default=600.0,
                         help="approve only: seconds a reject silences new pendings of that IP (default: 600)")
    outputs = parser.add_argument_group("dashboard outputs (Phase 4B T5; both off by default)")
    outputs.add_argument("--records-log", help="append every feature record as one JSON line to this file")
    outputs.add_argument("--stats-file", help="rewrite the summary counters to this JSON file every ~2 s")
    return parser.parse_args(argv)


def read_jsonl(path: str) -> Iterator[dict]:
    """Yield records from an extractor JSONL file, or stdin when path is '-'.

    A malformed line is logged and skipped rather than killing a long live
    run that is piping through another process.
    """
    stream = sys.stdin if path == "-" else open(path, encoding="utf-8")
    try:
        for number, line in enumerate(stream, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning("skipping malformed record on line %d: %s", number, exc)
    finally:
        if stream is not sys.stdin:
            stream.close()


def read_pcap(path: str, window_seconds: float, on_arp: ArpSink | None = None) -> Iterator[dict]:
    """Yield records from a PCAP, closing the file when the stream ends."""
    from scapy.utils import PcapReader

    with PcapReader(path) as packets:
        yield from extract_windows(packets, window_seconds, on_arp)


def paced(
    records: Iterator[dict],
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    on_offset: Callable[[float], None] | None = None,
    wall: Callable[[], float] = time.time,
) -> Iterator[dict]:
    """Release each record at its `window_end`, in wall time measured from the first window's start.

    Traffic time 0 is the first record's `ts`; a record whose window ends T s
    later is yielded no earlier than T s after the first record arrived. Live,
    a record comes out when its window is sealed, a little after `window_end`
    (an idle window ~2.5 s after); the replay leaves that delay out. A record
    whose timestamps `parse_iso` cannot read is released at once, with a warning.

    `on_offset` gets, once, the wall time minus the traffic time of the replay (Phase 4B spec, amendment of
    03/11/2026): traffic time t is released at wall time t + offset. Only the dashboard uses it, to show the
    traffic times of a replay on the run's clock; no record and no log line of the detector changes.
    """
    start_wall = start_traffic = None
    try:
        for record in records:
            window_end = parse_iso(record.get("window_end"))
            if start_traffic is None:
                start_traffic = parse_iso(record.get("ts"))
                start_wall = clock()
                if start_traffic is not None and on_offset is not None:
                    on_offset(wall() - start_traffic)
            if window_end is None or start_traffic is None:
                logger.warning("--pcap-realtime: record without a usable ts/window_end released at once")
                yield record
                continue
            delay = start_wall + (window_end - start_traffic) - clock()
            if delay > 0:
                sleep(delay)
            yield record
    finally:
        close = getattr(records, "close", None)
        if close is not None:
            close()


def read_live(args: argparse.Namespace, capture_stats: CaptureStats, on_arp: ArpSink | None = None) -> Iterator[dict]:
    """Yield records from a live capture, closing the capture when the stream ends.

    Closing it is what fills `capture_stats`: the kernel counters are read
    just before the capture socket closes.
    """
    from ptyxiaki.capture.sniffer import capture_packets

    packets = capture_packets(
        args.iface,
        args.bpf_filter,
        idle_yield=True,
        rcvbuf_bytes=args.rcvbuf_mb * 2**20,
        stats=capture_stats,
    )
    try:
        yield from extract_windows_live(packets, args.window_seconds, on_arp=on_arp)
    finally:
        packets.close()


def open_records(args: argparse.Namespace, capture_stats: CaptureStats, on_arp: ArpSink | None = None,
                 on_offset: Callable[[float], None] | None = None) -> Iterator[dict]:
    """Turn the chosen input source into a stream of extractor records.

    `on_arp` receives the ARP seen in a PCAP or live capture; JSONL records
    carry no ARP.
    """
    if args.pcap:
        records = read_pcap(args.pcap, args.window_seconds, on_arp)
        return paced(records, on_offset=on_offset) if args.pcap_realtime else records
    if args.iface:
        return read_live(args, capture_stats, on_arp)
    return read_jsonl(args.records)


def console_uid(user: str) -> int:
    import pwd  # POSIX only, like the console folder itself

    return pwd.getpwnam(user).pw_uid


def live_stats(args, engine, alert_filter, by_attack, firewall, runner, llm_worker, approvals, console,
               capture_stats, records_log, replay: dict | None = None) -> dict:
    """The `--stats-file` body (spec T5, D15): the summary's counters now, plus what the health page needs."""
    hybrid_worker = getattr(llm_worker, "worker", llm_worker)
    queue_ = getattr(hybrid_worker, "_queue", None)
    refused = llm_worker is not None and llm_worker.refused.is_set()
    body = {
        "counters": counters(engine.stats if engine is not None and args.detector != "llm" else None,
                             llm_worker.summary() if llm_worker is not None else None, alert_filter.stats,
                             dict(by_attack), firewall.stats if firewall is not None else None,
                             firewall.bindings.stats if firewall is not None else None,
                             getattr(runner, "stats", None), approvals.stats if approvals is not None else None,
                             console.stats if console is not None else None),
        "detector": args.detector,
        "llm_block": args.llm_block,
        "llm_model": args.llm_model,
        "llm_loaded": llm_worker is not None and not refused,
        "llm_backend_refused": refused,
        "llm_queue_depth": queue_.qsize() if queue_ is not None else None,
        "llm_queue_size": args.llm_queue_size if llm_worker is not None else None,
        "last_record_wall": records_log.last_record_wall if records_log is not None else None,
        "mitigate": args.target is not None,
        "block_ttl": args.block_ttl if args.target is not None else None,
    }
    if args.pcap_realtime:
        # Wall time minus traffic time of the replay (None until the first record): the page shifts the traffic
        # times it shows by it. Only with --pcap-realtime (amendment of 03/11/2026).
        body["traffic_offset"] = (replay or {}).get("offset")
    return body


def make_console_dir(path: str, user: str):
    """The T9-checked console folder (a seam for the tests, which run on Windows too)."""
    return ConsoleDir(path, console_uid(user))


def print_summary(
    engine: RuleEngine | None,
    alert_filter: AlertFilter,
    by_attack: Counter,
    capture_stats: CaptureStats | None = None,
    firewall: Firewall | None = None,
    runner=None,
    llm_stats: dict | None = None,
    approval_stats: dict | None = None,
) -> None:
    """Write the run's counters to stderr. Printed on Ctrl+C as well as at the end."""
    print("--- detection summary ---", file=sys.stderr)
    engine_stats = engine.stats if engine is not None else {}
    for name, value in {**engine_stats, **(llm_stats or {}), **alert_filter.stats}.items():
        if isinstance(value, float):
            value = f"{value:.1f}"
        elif value is None:
            value = "n/a"
        print(f"{name}: {value}", file=sys.stderr)
    for attack_type, count in sorted(by_attack.items()):
        print(f"{attack_type}: {count}", file=sys.stderr)
    if capture_stats is not None:
        for line in capture_summary_lines(capture_stats):
            print(line, file=sys.stderr)
    if firewall is not None:
        # Only the SSH runner has counters (ssh_master_restarts, Phase 2C.1).
        runner_stats = getattr(runner, "stats", {})
        for name, value in {**firewall.stats, **firewall.bindings.stats, **runner_stats}.items():
            print(f"{name}: {value}", file=sys.stderr)
        if firewall.stats["blocks_failed"]:
            print(
                f"WARNING: {firewall.stats['blocks_failed']} blocks FAILED - those attackers were not blocked",
                file=sys.stderr,
            )
        if firewall.stats["blocks_abandoned"]:
            print(
                f"WARNING: {firewall.stats['blocks_abandoned']} blocks ABANDONED at shutdown - never attempted",
                file=sys.stderr,
            )
    if approval_stats is not None:  # --llm-block approve only: auto prints exactly what it printed before (D12)
        for name, value in approval_stats.items():
            print(f"{name}: {value}", file=sys.stderr)
    if llm_stats and "hybrid_coalesced" in llm_stats and llm_stats.get("llm_backend_refused"):
        # The hybrid only: it runs on after a refusal (the LLM-only runner stops instead).
        print(
            "WARNING: the LLM backend REFUSED the calls - from then on the hybrid ran on the rules only "
            "(CONFIRM kept the rule's decision, ESCALATE was BENIGN)",
            file=sys.stderr,
        )


class MitigationLog:
    """Append-only JSONL sink, flushed per line: mitigation events (RQ2) and the hybrid's `--hybrid-log`."""

    def __init__(self, path: str | None) -> None:
        self._handle = open(path, "a", encoding="utf-8") if path else None

    def __call__(self, event: dict) -> None:
        if self._handle is not None:
            self._handle.write(json.dumps(event) + "\n")
            self._handle.flush()

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()


def start_mitigation(args: argparse.Namespace, whitelist: set[str], protected_hosts: set[str]):
    """Build the runner, firewall, log and worker, and install the table.

    Raises ValueError (bad option or bindings file), OSError (log or bindings
    file) or MitigationError (setup failed); all fatal. The never-block set is built here from the
    same options as the AlertFilter but on top of the firewall's own floor,
    so emptying --whitelist or --protected-hosts relaxes alerting only.
    """
    # The agent refuses a TTL outside this range on every block, so catch it
    # here, before setup, rather than as one block_failed per alert.
    if not 1 <= args.block_ttl <= MAX_TTL_SECONDS:
        raise ValueError(f"--block-ttl must be between 1 and {MAX_TTL_SECONDS}, got {args.block_ttl}")
    bindings = IpMacBindings(load_static_bindings(args.mac_bindings) if args.mac_bindings else None)
    extra = set(whitelist) | set(protected_hosts)
    if args.target.startswith("ssh://"):
        extra.add(parse_ssh_target(args.target)[1])
    log = MitigationLog(args.mitigation_log)
    approve = getattr(args, "llm_block", "auto") == "approve"
    # approve: the console thread writes pending events next to the firewall's, so the sink takes a lock.
    sink = LockedSink(log) if approve else log
    runner = None
    try:
        runner = runner_from_target(args.target, args.ssh_key, args.ssh_known_hosts, args.agent)
        firewall = Firewall(
            runner,
            build_never_block(extra),
            ttl_seconds=args.block_ttl,
            on_event=sink,
            bindings=bindings,
            ipmac_policy=args.ipmac_policy,
        )
        firewall.setup()
    except BaseException:
        if runner is not None:
            runner.close()
        log.close()
        raise
    return runner, firewall, log, (ApprovalMitigationWorker(firewall) if approve else MitigationWorker(firewall))


def evaluation_source(args: argparse.Namespace) -> str | None:
    """The PCAP or records file being read, for the frozen-prompt / frozen-zones checks (None: live or stdin)."""
    return args.pcap or (args.records if args.records not in (None, "-") else None)


def build_llm_detector(args: argparse.Namespace, whitelist: set[str]):
    """The Ollama detector with the model loaded (timed, logged); shared by `llm` and `hybrid`."""
    from ptyxiaki.detect.llm.backends.ollama import OllamaBackend
    from ptyxiaki.detect.llm.detector import LlmDetector
    from ptyxiaki.detect.llm.prompt import DEFAULT_PROMPT_VERSION, PromptBuilder, check_frozen_for_evaluation

    if not args.llm_model:
        raise ValueError(f"--detector {args.detector} needs --llm-model")
    # No retries live: a late decision is worth less than the next window, so an
    # unreachable Ollama fails the record open at once (counted as transient).
    backend = OllamaBackend(args.llm_model, url=args.ollama_url, keep_alive=args.keep_alive, num_ctx=args.num_ctx,
                            max_retries=0)
    builder = PromptBuilder(args.prompt_version or DEFAULT_PROMPT_VERSION)
    # Before the model loads: an evaluation capture never meets an unfrozen prompt (A6, amendment 26).
    source = evaluation_source(args)
    if source is not None:
        check_frozen_for_evaluation(source, builder.prompt_hash)
    # Only the whitelist is never sent to the model; the protected hosts are, and
    # their alerts go through the same filter as rule alerts (D10, amended 2026-10-18).
    detector = LlmDetector(backend, builder, whitelist)
    load_ms = backend.warmup()
    logger.info("LLM %s at %s loaded in %.0f ms; prompt %s %s", backend.model, backend.url, load_ms,
                builder.version, builder.prompt_hash[:12])
    return detector


def start_llm(args, whitelist, alert_filter, by_attack, bindings, mitigation_worker):
    """Build the Ollama detector and its worker, and load the model (timed, logged).

    Raises ValueError (bad option), OSError (prompt or few-shot file) or
    RuntimeError (Ollama not reachable); all fatal at startup. The decision
    callback runs on the LLM thread and is the only code there that touches the
    filter, the counters, the quiet-window learning and stdout.
    """
    from ptyxiaki.detect.llm.worker import LlmWorker

    detector = build_llm_detector(args, whitelist)

    def on_decision(record, decision, queue_wait_ms):
        if bindings is not None:
            # As with the rules: only a window the detector called quiet teaches
            # the binding; a failed decision is not evidence of quiet.
            bindings.observe_record(record, alerted=decision.label_pred != "BENIGN" or not decision.parse_ok)
        alert = detector.to_alert(record, decision)
        if alert is None:
            return
        for kept in alert_filter.apply([alert]):
            print(kept.to_json(), flush=True)
            by_attack[kept.attack_type] += 1
            if mitigation_worker is not None:
                mitigation_worker.submit(kept)

    def on_drop(record):
        # A window the model never saw is not evidence of quiet: mark it alerted, so the IP's
        # pending binding cannot be committed across it (as a5587de did for the rules).
        if bindings is not None:
            bindings.observe_record(record, alerted=True)

    return LlmWorker(detector, on_decision, queue_size=args.llm_queue_size, on_drop=on_drop)


def start_hybrid(args, engine, whitelist, protected_hosts, alert_filter, by_attack, bindings, mitigation_worker,
                 record_log=None, approvals=None):
    """Build the router (frozen zones), the Ollama detector and the live hybrid (spec H6).

    Raises ValueError (bad option, a zone file that does not match the rules,
    an evaluation input with unfrozen zones or prompt), OSError or RuntimeError;
    all fatal at startup. The zones are checked before the model loads. The
    emit callback runs on both threads, one call at a time (the hybrid's lock).
    """
    from ptyxiaki.detect.hybrid.live import HybridLive
    from ptyxiaki.detect.hybrid.router import Router
    from ptyxiaki.detect.hybrid.zones import (
        FROZEN_ZONES_SHA256,
        check_frozen_for_evaluation,
        load_zones,
    )

    if not args.llm_model:
        raise ValueError("--detector hybrid needs --llm-model")
    zones = load_zones(args.zones)
    source = evaluation_source(args)
    if source is not None:
        check_frozen_for_evaluation(source, zones)
    # H3: the Victim and the whitelisted hosts are judged by the rules only.
    router = Router(zones, engine.rules, trusted=set(whitelist) | set(protected_hosts))
    logger.info("hybrid zones %s (%s): %s", zones.sha256[:12],
                "frozen" if zones.sha256 == FROZEN_ZONES_SHA256 else "NOT the frozen file",
                "; ".join(f"{z.rule} ESCALATE [{z.escalate_min:g}, {z.threshold:g}) CONFIRM [{z.threshold:g}, "
                          f"{z.confirm_max:g})" for z in zones.zones.values()))
    detector = build_llm_detector(args, whitelist)

    def emit(alerts):
        for kept in alert_filter.apply(alerts):
            print(kept.to_json(), flush=True)
            by_attack[kept.attack_type] += 1
            if mitigation_worker is not None:
                mitigation_worker.submit(kept)

    def emit_approve(alerts):
        # --llm-block approve (spec D8, T7): an ESCALATE attack waits for the operator; CLEAR_ATTACK and
        # CONFIRM (confirmed or the rule's fallback) are blocked at once, exactly as with auto.
        for kept in alert_filter.apply(alerts):
            print(kept.to_json(), flush=True)
            by_attack[kept.attack_type] += 1
            if isinstance(kept.evidence, dict) and kept.evidence.get("route") == "ESCALATE":
                approvals.add(kept)
            else:
                mitigation_worker.submit(kept)

    observe = bindings.observe_record if bindings is not None else None
    return HybridLive(engine, router, detector, emit if approvals is None else emit_approve, observe,
                      queue_size=args.llm_queue_size, record_log=record_log)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    # force=True: basicConfig is a no-op once a handler exists, which left a
    # second main() call in the same process logging into the first call's
    # (possibly closed) stream and silently ignoring --verbose.
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        force=True,
    )

    # isfinite first: int() raises on nan and inf, and nan < 1 is False.
    if (
        not math.isfinite(args.window_seconds)
        or args.window_seconds < 1
        or args.window_seconds != int(args.window_seconds)
    ):
        # Record timestamps are written to whole seconds, so a fractional
        # window would give two different windows the same ts, and any
        # consumer reading those timestamps back would merge them.
        print(
            f"error: --window-seconds must be a whole number of seconds (>= 1), got {args.window_seconds}",
            file=sys.stderr,
        )
        return 2

    if not 1 <= args.rcvbuf_mb <= MAX_RCVBUF_MB:
        print(f"error: --rcvbuf-mb must be between 1 and {MAX_RCVBUF_MB}, got {args.rcvbuf_mb}", file=sys.stderr)
        return 2

    if args.pcap_realtime and not args.pcap:
        print("error: --pcap-realtime works only with --pcap", file=sys.stderr)
        return 2

    if args.detector == "hybrid" and args.target is not None and not args.mac_bindings:
        # A window in a zone never teaches a binding, so a source that is often in one (the
        # client .40) may never get a learned binding: block only with static ones (K12).
        print("error: --detector hybrid with --mitigate needs --mac-bindings (spec 4A, known issue K12)",
              file=sys.stderr)
        return 2

    if args.hybrid_log and args.detector != "hybrid":
        print("error: --hybrid-log works only with --detector hybrid", file=sys.stderr)
        return 2

    if args.llm_block == "approve":
        if args.detector != "hybrid" or args.target is None or not args.console_dir or not args.console_user:
            print("error: --llm-block approve needs --detector hybrid, --mitigate, --console-dir and --console-user "
                  "(spec 4B T7)", file=sys.stderr)
            return 2
        if not args.pending_ttl > 0 or not args.reject_silence >= 0:
            print("error: --pending-ttl must be > 0 and --reject-silence >= 0", file=sys.stderr)
            return 2
    elif args.console_dir or args.console_user:
        print("error: --console-dir / --console-user work only with --llm-block approve", file=sys.stderr)
        return 2

    whitelist = {ip.strip() for ip in args.whitelist.split(",") if ip.strip()}
    protected_hosts = {ip.strip() for ip in args.protected_hosts.split(",") if ip.strip()}

    # A bad rule set or an unusable threshold is fatal here, on purpose: a
    # detector that starts with a rule missing looks exactly like a quiet
    # network. A hand-edited thresholds file is the likeliest cause, so every
    # way it can be wrong - unreadable, not JSON, wrong type - lands here too.
    try:
        thresholds_config = None
        if args.thresholds:
            with open(args.thresholds, encoding="utf-8") as handle:
                thresholds_config = json.load(handle)
        engine = RuleEngine(load_rules(thresholds_config), args.window_seconds)
    except (RuleLoadError, ConfigError, OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    alert_filter = AlertFilter(args.min_confidence, whitelist, args.cooldown, protected_hosts)

    # The dashboard outputs open before anything starts (review of 03/11): a folder that is missing or not
    # safe (T9) exits here, with no ssh master, worker or console thread left behind. The stats are collected
    # later, from the names below, once they exist.
    runner = firewall = mitigation_log = worker = None
    approvals = console = llm_worker = None
    by_attack: Counter[str] = Counter()
    records_log = stats_file = None
    replay: dict = {"offset": None}

    def note_offset(offset: float) -> None:
        replay["offset"] = offset
        logger.info("pcap-realtime: wall time = traffic time + %.3f s (the dashboard shifts the traffic times it "
                    "shows by this)", offset)

    try:
        if args.records_log:
            records_log = RecordsLog(args.records_log)
        if args.stats_file:
            stats_file = StatsFile(args.stats_file, lambda: live_stats(
                args, engine, alert_filter, by_attack, firewall, runner, llm_worker, approvals, console,
                capture_stats, records_log, replay))
    except (OSError, SafeDirError) as exc:
        if records_log is not None:
            records_log.close()
        print(f"error: dashboard output could not open: {exc}", file=sys.stderr)
        return 2

    # `is not None`: `--mitigate ''` (an unset shell variable) must fail, not
    # quietly run a detector that blocks nothing.
    if args.target is not None:
        try:
            runner, firewall, mitigation_log, worker = start_mitigation(args, whitelist, protected_hosts)
        except (ValueError, OSError, MitigationError) as exc:
            # Fatal on purpose: a detector asked to mitigate that runs without
            # a working firewall looks exactly like one protecting the host.
            print(f"error: mitigation could not start: {exc}", file=sys.stderr)
            return 2
    bindings = firewall.bindings if firewall is not None else None

    if args.llm_block == "approve":
        try:
            folder = make_console_dir(args.console_dir, args.console_user)
        except (ConsoleDirError, KeyError, ImportError) as exc:
            print(f"error: console folder refused (spec 4B T9): {exc}", file=sys.stderr)
            try:
                worker.close()
            finally:
                runner.close()
                mitigation_log.close()
            return 2
        approvals = ApprovalQueue(args.pending_ttl, args.reject_silence, on_event=firewall.on_event)
        console = ConsoleServer(folder, approvals, worker, firewall)

    hybrid_log = None
    if args.detector != "rules":
        try:
            if args.detector == "llm":
                llm_worker = start_llm(args, whitelist, alert_filter, by_attack, bindings, worker)
            else:
                hybrid_log = MitigationLog(args.hybrid_log)
                llm_worker = start_hybrid(args, engine, whitelist, protected_hosts, alert_filter, by_attack,
                                          bindings, worker, hybrid_log, approvals)
        except (ValueError, OSError, RuntimeError) as exc:
            print(f"error: {args.detector} detector could not start: {exc}", file=sys.stderr)
            if hybrid_log is not None:
                hybrid_log.close()
            if worker is not None:
                try:
                    worker.close()
                finally:
                    runner.close()
                    mitigation_log.close()
            return 2
    if args.detector != "llm":
        logger.info("loaded %d rules: %s", len(engine.rules), ", ".join(rule.name for rule in engine.rules))
    if console is not None:
        console.start()
        logger.info("console: approvals in %s (pending %g s, reject silence %g s)", args.console_dir,
                    args.pending_ttl, args.reject_silence)

    capture_stats = CaptureStats()
    if stats_file is not None:
        stats_file.start()
    # The replay's offset only with --pcap-realtime; otherwise the call is the one before the amendment of 03/11.
    extra = {"on_offset": note_offset} if args.pcap_realtime else {}
    records = open_records(args, capture_stats, bindings.learn_arp if bindings is not None else None, **extra)
    interrupted = False
    refusal_warned = False
    try:
        for record in records:
            if records_log is not None:
                records_log.write(record)
            if llm_worker is not None:
                # Never waits: a full queue drops the record and counts it (D7). The hybrid
                # decides the CLEAR routes here and queues only CONFIRM / ESCALATE (H6).
                llm_worker.submit(record)
                if llm_worker.refused.is_set():
                    if args.detector == "llm":
                        # The backend refuses every call (bad key, model gone): stop, do not
                        # fail every further window open in silence.
                        break
                    if not refusal_warned:
                        # The hybrid's CLEAR routes are the rules': they and the mitigation go on
                        # (amendment of 2026-11-02). Loud now, again in the summary, exit 3 at the end.
                        logger.error("LLM backend REFUSED: the hybrid goes on with the rules only; CONFIRM "
                                     "windows keep the rule's decision, ESCALATE windows are BENIGN")
                        refusal_warned = True
                continue
            candidates = engine.evaluate(record)
            if bindings is not None:
                # Quiet traffic teaches the binding. "Quiet" means no rule
                # fired at all, not "no alert emitted": an alert cut by the
                # cooldown is still the attack, and must not bind its MAC.
                bindings.observe_record(record, alerted=bool(candidates))
            for alert in alert_filter.apply(candidates):
                print(alert.to_json(), flush=True)
                by_attack[alert.attack_type] += 1
                if worker is not None:
                    worker.submit(alert)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        # A Ctrl+C between records leaves the stream suspended. Closing it
        # releases the capture and reads its drop counters before the summary.
        records.close()
        try:
            if llm_worker is not None:
                # At the end of a PCAP, finish the queued decisions; on Ctrl+C,
                # count them as abandoned instead of waiting on the model. The
                # drain can take minutes (one decision per ~4 s), so a Ctrl+C
                # during it abandons the rest instead of skipping the teardown.
                try:
                    llm_worker.close(drain=not interrupted)
                except KeyboardInterrupt:
                    logger.warning("Ctrl+C during the LLM drain: abandoning the queued records")
                    llm_worker.close(drain=False)
                finally:
                    if hybrid_log is not None:
                        hybrid_log.close()
        finally:
            try:
                if console is not None:
                    console.stop()
                if worker is not None:
                    # Finish the queued blocks first, so the summary counts them all.
                    # The inner finally still stops the ssh master (ControlPersist=yes
                    # would otherwise outlive us) if a second Ctrl+C cuts the drain.
                    try:
                        worker.close()
                    finally:
                        runner.close()
                        mitigation_log.close()
            finally:
                print_summary(
                    engine if args.detector != "llm" else None,
                    alert_filter,
                    by_attack,
                    capture_stats if args.iface else None,
                    firewall,
                    runner,
                    llm_worker.summary() if llm_worker is not None else None,
                    None if approvals is None else {**approvals.stats, **console.stats},
                )
                if records_log is not None:
                    records_log.close()
                if stats_file is not None:
                    stats_file.stop({"stopped": True})

    if llm_worker is not None and llm_worker.refused.is_set():
        if args.detector == "hybrid":
            print("exit 3: the LLM backend refused the calls (HTTP 401/403/404 or a bad key); the rules and the "
                  "mitigation ran to the end; see the log", file=sys.stderr)
        else:
            print("stopped: the LLM backend refused the calls (HTTP 401/403/404 or a bad key); see the log",
                  file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
