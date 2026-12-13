"""Phase 2D scenario orchestrator (spec R3, A4, A5).

Drives one evaluation capture from a committed JSON scenario file: it starts the
benign background generator on the client `.40`, then at each scheduled offset
launches the matching attack script against the Victim, and records the real
start/end of every episode into a ground-truth manifest the labeller reads.

It does not capture - capture stays a separate `capture.sh` on the Defender, so
the zero-drop path is reused - and it never runs an arbitrary command: it maps
each episode `type` to one fixed repo script (`TYPE_TO_SCRIPT`) and validates
every argument against a per-script schema (numbers and ranges, a couple of
enums) before a packet is sent. The same validation is enforced again on the
far side by the `ptyxiaki-traffic-agent` wrapper the key is bound to (spec A1),
so the Defender cannot widen what it may launch.

Phase 4A (eval-03, spec H10) adds two optional parts of a scenario:

- `benign.heavy`: the heavier benign part K, passed to `background.sh` as its
  `--heavy-*` flags (bursts of extra browsers, a denser SSH pattern);
- `parts`: named, contiguous time ranges `[from_s, to_s)` of the scenario that
  cover `[0, duration_s]`. Every episode must fit inside one part. The
  orchestrator writes one `{"part", "t_start", "t_end"}` line per part into
  the manifest (scheduled times from t0), and the labeller tags each record
  with its part, for the per-part table T7.

Phase 5D (eval-04, spec N1-N4) adds `benign.generator`: `"background"` (the
default, everything above unchanged) or `"realistic"`, which starts
`scripts/benign/realistic.sh` instead, with the options of `benign.realistic`
(`REALISTIC_FLAGS`). Its events must fit in the run, the two backup jobs must
start >= 120 s apart, and, with parts, each event starts at the part of its
name (F1, F2, B1, B2). The benign pool .41-.51 never carries an episode.

Remote launch and real-time waiting are lab-only; the parts that are tested
offline are scenario loading/validation, the per-script argument check, the
schedule, the guard, and the manifest produced by `dry_run` (no packets, times
taken from the schedule).
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from itertools import pairwise

from ptyxiaki.eval import TYPE_TO_SCRIPT
from ptyxiaki.eval.timeutil import to_iso

LAB_SUBNET_PREFIX = "192.168.56."
DEFAULT_VICTIM = "192.168.56.20"
DEFAULT_ATTACKER = "192.168.56.10"
DEFAULT_CLIENT = "192.168.56.40"

#: The wrapper the per-destination key is forced to (spec A1). The orchestrator
#: calls `ssh <host> <REMOTE_AGENT> <script> <args...>`; the wrapper re-checks.
REMOTE_AGENT = "ptyxiaki-traffic-agent"


class ScenarioError(Exception):
    """A scenario file, an episode argument, or a lab precondition is invalid."""


# --- per-script argument schema (spec A5) --------------------------------
#
# Each entry is {flag: validator}. A validator raises ScenarioError on a bad
# value and returns the canonical string to pass on. `--target` and `--duration`
# are injected by the orchestrator (from the Victim and `duration_s`), so they
# are not accepted inside an episode's `args`.


def _int_in(name: str, low: int, high: int) -> Callable[[object], str]:
    def check(value: object) -> str:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioError(f"{name} must be an integer in [{low}, {high}], got {value!r}")
        if not low <= value <= high:
            raise ScenarioError(f"{name} must be in [{low}, {high}], got {value}")
        return str(value)

    return check


def _enum(name: str, choices: tuple[str, ...]) -> Callable[[object], str]:
    def check(value: object) -> str:
        if value not in choices:
            raise ScenarioError(f"{name} must be one of {choices}, got {value!r}")
        return str(value)

    return check


def _ports(name: str) -> Callable[[object], str]:
    def check(value: object) -> str:
        text = str(value)
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", text)
        if not match:
            raise ScenarioError(f"{name} must be 'N' or 'N-M', got {value!r}")
        low = int(match.group(1))
        high = int(match.group(2)) if match.group(2) else low
        if not (1 <= low <= 65535 and 1 <= high <= 65535 and low <= high):
            raise ScenarioError(f"{name} ports must be in 1..65535 and non-decreasing, got {value!r}")
        return text

    return check


def _path(name: str) -> Callable[[object], str]:
    def check(value: object) -> str:
        text = str(value)
        if not re.fullmatch(r"/[A-Za-z0-9_./-]*", text):
            raise ScenarioError(f"{name} must be an absolute path of [A-Za-z0-9_./-], got {value!r}")
        if ".." in text:
            raise ScenarioError(f"{name} must not contain '..', got {value!r}")
        return text

    return check


ARG_SCHEMA: dict[str, dict[str, Callable[[object], str]]] = {
    "port_scan.sh": {"ports": _ports("--ports")},
    "syn_flood.sh": {
        "port": _int_in("--port", 1, 65535),
        "rate": _int_in("--rate", 1, 1000000),
        "spread": _int_in("--spread", 0, 65535),
    },
    "udp_flood.sh": {
        "port": _int_in("--port", 1, 65535),
        "rate": _int_in("--rate", 1, 1000000),
    },
    "icmp_flood.sh": {"rate": _int_in("--rate", 1, 1000000)},
    "http_flood.sh": {
        "port": _int_in("--port", 1, 65535),
        "path": _path("--path"),
        "rate": _int_in("--rate", 1, 100000),
        "workers": _int_in("--workers", 1, 100),
        "keepalive": _enum("--keepalive", ("on", "off")),
        "max-requests": _int_in("--max-requests", 0, 100000000),
    },
    "ssh_bruteforce.sh": {"tasks": _int_in("--tasks", 1, 16)},
}

# Scripts that take a --duration flag; for these, an episode's duration_s is
# passed through as --duration. port_scan has none (nmap runs to completion).
SCRIPTS_WITH_DURATION = frozenset({"syn_flood.sh", "udp_flood.sh", "icmp_flood.sh", "http_flood.sh", "ssh_bruteforce.sh"})

# Dry-run estimate of each script's episode length in seconds, used only for the
# manifest t_end when no packets are sent. Live runs measure the real end.
_DEFAULT_DURATION = {
    "port_scan.sh": 5,
    "syn_flood.sh": 10,
    "udp_flood.sh": 10,
    "icmp_flood.sh": 10,
    "http_flood.sh": 30,
    "ssh_bruteforce.sh": 60,
}


@dataclass(frozen=True)
class Episode:
    """One scheduled attack in a scenario."""

    at_s: int
    attack_type: str
    src: str
    duration_s: int | None = None
    repeat: int = 1
    args: dict = field(default_factory=dict)

    @property
    def script(self) -> str:
        return TYPE_TO_SCRIPT[self.attack_type]

    def effective_duration(self) -> int:
        base = self.duration_s if self.duration_s is not None else _DEFAULT_DURATION[self.script]
        return base * self.repeat


@dataclass(frozen=True)
class Part:
    """A named time range of a scenario, `[from_s, to_s)` from the benign start (Phase 4A, T7)."""

    name: str
    from_s: int
    to_s: int


@dataclass(frozen=True)
class Scenario:
    """A parsed, validated scenario file."""

    seed: int
    benign: dict
    episodes: tuple[Episode, ...]
    victim: str = DEFAULT_VICTIM
    client: str = DEFAULT_CLIENT
    parts: tuple[Part, ...] = ()


#: `benign.heavy` key -> (background.sh flag, min, max). Phase 4A, eval-03 part K.
HEAVY_FLAGS = {
    "from_s": ("--heavy-from", 1, 86400),
    "burst_users": ("--heavy-burst-users", 0, 100),
    "burst_len_s": ("--heavy-burst-len", 1, 3600),
    "burst_every_s": ("--heavy-burst-every", 1, 3600),
    # Two SSH runs closer than 60 s would add up in the 60 s memory of completed connections, and
    # background.sh never starts two within SSH_MIN_GAP = 65 s: a smaller value would run at 65 s
    # without a word, so the scenario refuses it (review of 2026-11-02, #5; eval-03 has 75).
    "ssh_every_s": ("--heavy-ssh-every", 65, 86400),
    "ssh_wrong": ("--heavy-ssh-wrong", 0, 5),
}

#: background.sh: SSH_MIN_GAP (with a heavy part, no SSH pause is shorter) and the default --ssh-every.
SSH_MIN_GAP_S = 65
BACKGROUND_SSH_EVERY_S = 120


def _check_ssh_pauses(benign: dict, heavy: dict) -> None:
    """The SSH pauses background.sh will really use with a heavy part must be >= SSH_MIN_GAP.

    With `--heavy-from` the script raises every SSH pause below SSH_MIN_GAP, in
    the parts before the heavy one too, and the heavy part's pause is
    `--heavy-ssh-every`, else `--ssh-every`, else 120 s. So both final values
    are checked, not only an explicit `heavy.ssh_every_s` (review of 2026-11-02,
    #3). Without a heavy part the script raises nothing and nothing is checked.
    """
    benign_every = int(_int_in("benign.ssh_every_s (--ssh-every)", 1, 86400)(
        benign.get("ssh_every_s", BACKGROUND_SSH_EVERY_S)))
    for name, value in (("benign.heavy.ssh_every_s, or benign.ssh_every_s when it is absent",
                         heavy.get("ssh_every_s", benign_every)),
                        ("benign.ssh_every_s (with a heavy part)", benign_every)):
        if value < SSH_MIN_GAP_S:
            raise ScenarioError(f"{name} is {value} s: background.sh would raise it to SSH_MIN_GAP "
                                f"{SSH_MIN_GAP_S} s without a word; use >= {SSH_MIN_GAP_S}")


#: Phase 5D: the benign source pool of the client VM (spec N1).
BENIGN_POOL = tuple(f"192.168.56.{n}" for n in range(41, 52))
BENIGN_GENERATORS = ("background", "realistic")
#: realistic.sh's defaults (tests/test_realistic_benign.py checks them against the script).
REALISTIC_DEFAULTS = {
    "f1_at_s": 300, "f1_len_s": 120, "f1_users": 6, "f2_at_s": 480, "f2_len_s": 60, "f2_users": 20,
    "b1_at_s": 660, "b1_files": 6, "b2_at_s": 840, "b2_files": 12,
    "monitor_ssh_every_s": 10, "monitor_http_every_s": 2,
    "crowd_think": [0.2, 1.0], "dns_rate": [0.2, 2.0], "dns_burst": [20, 50], "ntp_every_s": [16, 64],
    "proxy_src": "192.168.56.49", "backup_src": "192.168.56.50", "monitor_src": "192.168.56.51",
    "only": ["browse", "monitor", "udp", "f1", "f2", "b1", "b2"],
}
REALISTIC_STREAMS = ("browse", "monitor", "udp", "f1", "f2", "b1", "b2")
#: The minimum start-to-start gap of the two backup jobs (N4): the memory of completed connections is 60 s.
BACKUP_MIN_GAP_S = 120


def _number(name: str, low: float, high: float) -> Callable[[object], str]:
    def check(value: object) -> str:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
            raise ScenarioError(f"{name} must be a number in [{low}, {high}], got {value!r}")
        text = str(value)
        if not re.fullmatch(r"[0-9]+([.][0-9]+)?", text):
            # `str(1e-05)` is `1e-05`, which the traffic agent's and realistic.sh's `is_num` refuse.
            text = format(Decimal(text), "f")
        return text

    return check


def _pool_address(name: str) -> Callable[[object], str]:
    def check(value: object) -> str:
        if value not in BENIGN_POOL:
            raise ScenarioError(f"{name} must be one of the benign pool {BENIGN_POOL[0]}-.51, got {value!r}")
        return str(value)

    return check


def _streams(value: object) -> str:
    if not isinstance(value, list) or not value or any(item not in REALISTIC_STREAMS for item in value) \
            or len(set(value)) != len(value):
        raise ScenarioError(f"benign.realistic.only must be a non-empty list of distinct {REALISTIC_STREAMS}, "
                            f"got {value!r}")
    return ",".join(value)


#: `benign.realistic` key -> realistic.sh flag(s) and validator. A pair key ([min, max]) gives two flags.
REALISTIC_FLAGS: dict[str, tuple[tuple[str, ...], Callable[[object], str]]] = {
    "f1_at_s": (("--f1-at",), _int_in("f1_at_s", 0, 86400)),
    "f1_len_s": (("--f1-len",), _int_in("f1_len_s", 1, 3600)),
    "f1_users": (("--f1-users",), _int_in("f1_users", 1, 100)),
    "f2_at_s": (("--f2-at",), _int_in("f2_at_s", 0, 86400)),
    "f2_len_s": (("--f2-len",), _int_in("f2_len_s", 1, 3600)),
    "f2_users": (("--f2-users",), _int_in("f2_users", 1, 100)),
    "b1_at_s": (("--b1-at",), _int_in("b1_at_s", 0, 86400)),
    "b1_files": (("--b1-files",), _int_in("b1_files", 1, 12)),
    "b2_at_s": (("--b2-at",), _int_in("b2_at_s", 0, 86400)),
    "b2_files": (("--b2-files",), _int_in("b2_files", 1, 12)),
    "monitor_ssh_every_s": (("--monitor-ssh-every",), _int_in("monitor_ssh_every_s", 1, 3600)),
    "monitor_http_every_s": (("--monitor-http-every",), _int_in("monitor_http_every_s", 1, 3600)),
    "crowd_think": (("--crowd-think-min", "--crowd-think-max"), _number("crowd_think", 0.05, 60)),
    "dns_rate": (("--dns-rate-min", "--dns-rate-max"), _number("dns_rate", 0, 50)),
    "dns_burst": (("--dns-burst-min", "--dns-burst-max"), _int_in("dns_burst", 0, 500)),
    "ntp_every_s": (("--ntp-min", "--ntp-max"), _int_in("ntp_every_s", 1, 3600)),
    "proxy_src": (("--proxy-src",), _pool_address("proxy_src")),
    "backup_src": (("--backup-src",), _pool_address("backup_src")),
    "monitor_src": (("--monitor-src",), _pool_address("monitor_src")),
    "only": (("--only",), _streams),
}
#: benign keys of background.sh that mean nothing to realistic.sh.
BACKGROUND_ONLY_KEYS = ("web_users", "think", "ssh_every_s", "heavy")


def benign_generator(benign: dict) -> str:
    generator = benign.get("generator", "background")
    if generator not in BENIGN_GENERATORS:
        raise ScenarioError(f"benign.generator must be one of {BENIGN_GENERATORS}, got {generator!r}")
    return generator


def _realistic_argv(options: dict) -> list[str]:
    argv: list[str] = []
    for key, value in options.items():
        flags, check = REALISTIC_FLAGS[key]
        if len(flags) == 2:
            argv += [flags[0], check(value[0]), flags[1], check(value[1])]
        else:
            argv += [flags[0], check(value)]
    return argv


def _generator_keys(benign: dict) -> None:
    """Each generator gets only its own keys: checked before anything reads `benign.heavy`."""
    if benign_generator(benign) != "realistic":
        if "realistic" in benign:
            raise ScenarioError("benign.realistic needs benign.generator 'realistic'")
        return
    for key in BACKGROUND_ONLY_KEYS:
        if key in benign:
            raise ScenarioError(f"benign.{key} is a background.sh option; realistic.sh does not take it")


def _realistic(benign: dict, parts: tuple[Part, ...], episodes: Sequence[Episode]) -> dict | None:
    """Validate `benign.realistic` for the realistic generator; the effective options (defaults filled)."""
    if benign_generator(benign) != "realistic":
        return None
    options = benign.get("realistic", {})
    if not isinstance(options, dict):
        raise ScenarioError("benign.realistic must be an object")
    for key, value in options.items():
        if key not in REALISTIC_FLAGS:
            raise ScenarioError(f"benign.realistic: unknown key {key!r} (allowed: {', '.join(REALISTIC_FLAGS)})")
        if len(REALISTIC_FLAGS[key][0]) == 2:
            if not isinstance(value, list) or len(value) != 2:
                raise ScenarioError(f"benign.realistic.{key} must be [min, max], got {value!r}")
            check = REALISTIC_FLAGS[key][1]
            check(value[0])  # each a valid number before they are compared
            check(value[1])
            if not value[0] <= value[1]:
                raise ScenarioError(f"benign.realistic.{key}: min {value[0]} is above max {value[1]}")
    _realistic_argv(options)  # every value checked
    eff = {**REALISTIC_DEFAULTS, **options}
    duration = benign["duration_s"]
    if eff["dns_rate"][0] <= 0:
        raise ScenarioError("benign.realistic.dns_rate min must be > 0")
    sources = [eff["proxy_src"], eff["backup_src"], eff["monitor_src"]]
    if len(set(sources)) != 3 or set(sources) & set(BENIGN_POOL[:8]):
        raise ScenarioError("proxy_src, backup_src and monitor_src must be distinct and outside .41-.48 (browsing)")
    on = set(eff["only"])
    events = {"F1": ("f1", eff["f1_at_s"], eff["f1_len_s"]), "F2": ("f2", eff["f2_at_s"], eff["f2_len_s"]),
              "B1": ("b1", eff["b1_at_s"], 0), "B2": ("b2", eff["b2_at_s"], 0)}
    for name, (stream, at, length) in events.items():
        if stream not in on:
            continue
        if at + length > duration or at >= duration:
            raise ScenarioError(f"event {name} ({at} s + {length} s) does not fit in benign.duration_s {duration}")
        if parts:
            part = next((p for p in parts if p.name == name), None)
            if part is None or part.from_s != at or at + length > part.to_s:
                raise ScenarioError(f"event {name} at {at} s must start at the part named {name} and end inside it")
    if {"b1", "b2"} <= on and abs(eff["b2_at_s"] - eff["b1_at_s"]) < BACKUP_MIN_GAP_S:
        raise ScenarioError(f"the backup jobs B1 and B2 must start >= {BACKUP_MIN_GAP_S} s apart")
    for episode in episodes:
        if episode.src in BENIGN_POOL:
            raise ScenarioError(f"episode {episode.attack_type}: src {episode.src} is in the benign pool, "
                                f"which is BENIGN throughout (spec N1)")
    return eff


def _heavy(benign: dict) -> dict | None:
    """Validate `benign.heavy` (None when absent)."""
    heavy = benign.get("heavy")
    if heavy is None:
        return None
    if not isinstance(heavy, dict) or "from_s" not in heavy:
        raise ScenarioError("benign.heavy must be an object with at least 'from_s'")
    for key, value in heavy.items():
        if key not in HEAVY_FLAGS:
            raise ScenarioError(f"benign.heavy: unknown key {key!r} (allowed: {', '.join(HEAVY_FLAGS)})")
        flag, low, high = HEAVY_FLAGS[key]
        _int_in(f"benign.heavy.{key} ({flag})", low, high)(value)
    _check_ssh_pauses(benign, heavy)
    if not heavy["from_s"] < benign["duration_s"]:
        raise ScenarioError(f"benign.heavy.from_s {heavy['from_s']} must be before the end {benign['duration_s']}")
    if heavy.get("burst_len_s", 20) >= heavy.get("burst_every_s", 40):
        raise ScenarioError("benign.heavy.burst_len_s must be shorter than burst_every_s")
    return dict(heavy)


def _parts(raw: object, duration_s: int) -> tuple[Part, ...]:
    """Validate `parts`: named, contiguous, covering [0, duration_s]."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw:
        raise ScenarioError("'parts' must be a non-empty list")
    parts: list[Part] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict) or set(item) != {"name", "from_s", "to_s"}:
            raise ScenarioError(f"part {index} must be an object with exactly name, from_s, to_s")
        name = item["name"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_]+", name):
            raise ScenarioError(f"part {index}: name must be [A-Za-z0-9_]+, got {name!r}")
        start = _int_in(f"part {name} from_s", 0, duration_s)(item["from_s"])
        end = _int_in(f"part {name} to_s", 0, duration_s)(item["to_s"])
        parts.append(Part(name, int(start), int(end)))
    if len({part.name for part in parts}) != len(parts):
        raise ScenarioError("part names must be unique")
    if parts[0].from_s != 0 or parts[-1].to_s != duration_s:
        raise ScenarioError(f"the parts must cover [0, {duration_s}]")
    for before, after in pairwise(parts):
        if before.to_s != after.from_s:
            raise ScenarioError(f"parts {before.name} and {after.name} are not contiguous")
    if any(part.from_s >= part.to_s for part in parts):
        raise ScenarioError("every part must have from_s < to_s")
    return tuple(parts)


def _validate_args(script: str, args: dict) -> list[str]:
    """Turn an episode's `args` into a validated flat argv tail for the script."""
    schema = ARG_SCHEMA.get(script, {})
    argv: list[str] = []
    for key, value in args.items():
        if key in ("target", "duration"):
            raise ScenarioError(f"{script}: --{key} is set by the orchestrator, not in args")
        if key not in schema:
            allowed = ", ".join(sorted(schema)) or "none"
            raise ScenarioError(f"{script}: unknown argument {key!r} (allowed: {allowed})")
        argv.extend([f"--{key}", schema[key](value)])
    return argv


def load_scenario(path: str) -> Scenario:
    """Read and validate a JSON scenario file (spec R3 shape, A4: JSON)."""
    with open(path, encoding="utf-8") as handle:
        try:
            raw = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ScenarioError(f"{path}: not JSON: {exc}") from exc
    return parse_scenario(raw)


def parse_scenario(raw: dict) -> Scenario:
    """Validate an already-decoded scenario dict."""
    if not isinstance(raw, dict):
        raise ScenarioError("scenario must be a JSON object")
    if not isinstance(raw.get("seed"), int) or isinstance(raw.get("seed"), bool):
        raise ScenarioError("scenario needs an integer 'seed'")
    benign = raw.get("benign")
    if not isinstance(benign, dict) or not isinstance(benign.get("duration_s"), int):
        raise ScenarioError("scenario needs a 'benign' object with an integer 'duration_s'")

    victim = str(raw.get("victim", DEFAULT_VICTIM))
    client = str(raw.get("client", DEFAULT_CLIENT))
    # The traffic agent accepts only the Victim as --target, so any other
    # victim would pass a dry run and fail live. Refuse it here instead.
    if victim != DEFAULT_VICTIM:
        raise ScenarioError(f"victim {victim} is not allowed: the only target is the Victim {DEFAULT_VICTIM}")
    if not client.startswith(LAB_SUBNET_PREFIX):
        raise ScenarioError(f"client {client} is not on the lab segment {LAB_SUBNET_PREFIX}0/24")

    episodes: list[Episode] = []
    for index, raw_ep in enumerate(raw.get("episodes", [])):
        if not isinstance(raw_ep, dict):
            raise ScenarioError(f"episode {index} must be an object")
        attack_type = raw_ep.get("type")
        if attack_type not in TYPE_TO_SCRIPT:
            raise ScenarioError(f"episode {index}: unknown type {attack_type!r} (known: {', '.join(sorted(TYPE_TO_SCRIPT))})")
        at_s = raw_ep.get("at_s")
        if not isinstance(at_s, int) or isinstance(at_s, bool) or at_s < 0:
            raise ScenarioError(f"episode {index}: 'at_s' must be a non-negative integer")
        src = str(raw_ep.get("src", DEFAULT_ATTACKER))
        if not src.startswith(LAB_SUBNET_PREFIX):
            raise ScenarioError(f"episode {index}: src {src} is not on the lab segment")
        duration_s = raw_ep.get("duration_s")
        if duration_s is not None and (not isinstance(duration_s, int) or isinstance(duration_s, bool) or duration_s < 1):
            raise ScenarioError(f"episode {index}: 'duration_s' must be a positive integer")
        repeat = raw_ep.get("repeat", 1)
        if not isinstance(repeat, int) or isinstance(repeat, bool) or repeat < 1:
            raise ScenarioError(f"episode {index}: 'repeat' must be a positive integer")
        args = raw_ep.get("args", {})
        if not isinstance(args, dict):
            raise ScenarioError(f"episode {index}: 'args' must be an object")
        # Validate the args now so a bad scenario fails at load, not mid-run.
        _validate_args(TYPE_TO_SCRIPT[attack_type], args)
        episodes.append(
            Episode(at_s=at_s, attack_type=attack_type, src=src, duration_s=duration_s, repeat=repeat, args=dict(args))
        )

    episodes.sort(key=lambda ep: ep.at_s)
    _generator_keys(benign)
    _heavy(benign)
    parts = _parts(raw.get("parts"), benign["duration_s"])
    for episode in episodes:
        start, end = episode.at_s, episode.at_s + episode.effective_duration()
        if parts and not any(part.from_s <= start and end <= part.to_s for part in parts):
            raise ScenarioError(f"episode {episode.attack_type} at {start}s (to {end}s) is not inside one part")
    heavy = benign.get("heavy")
    if heavy and parts and heavy["from_s"] not in {part.from_s for part in parts}:
        raise ScenarioError(f"benign.heavy.from_s {heavy['from_s']} is not the start of a part")
    _realistic(benign, parts, episodes)
    return Scenario(seed=int(raw["seed"]), benign=dict(benign), episodes=tuple(episodes), victim=victim, client=client,
                    parts=parts)


def episode_command(scenario: Scenario, episode: Episode) -> list[str]:
    """The remote argv for one episode: the wrapper, the script, the arguments.

    `--target` is the scenario Victim and `--duration` is the episode duration
    (for scripts that take it); both are injected here, never taken from `args`.
    """
    argv = [REMOTE_AGENT, episode.script, "--target", scenario.victim]
    if episode.script in SCRIPTS_WITH_DURATION and episode.duration_s is not None:
        argv += ["--duration", str(episode.duration_s)]
    argv += _validate_args(episode.script, episode.args)
    return argv


def benign_command(scenario: Scenario) -> list[str]:
    """The remote argv that starts the benign generator on the client."""
    benign = scenario.benign
    if benign_generator(benign) == "realistic":  # Phase 5D: only the options the scenario sets
        return [REMOTE_AGENT, "realistic.sh", "--target", scenario.victim, "--duration",
                str(int(benign["duration_s"])), "--seed", str(scenario.seed),
                *_realistic_argv(benign.get("realistic", {}))]
    argv = [REMOTE_AGENT, "background.sh", "--target", scenario.victim,
            "--duration", str(int(benign["duration_s"])), "--seed", str(scenario.seed)]
    if "web_users" in benign:
        argv += ["--web-users", str(int(benign["web_users"]))]
    if "ssh_every_s" in benign:
        argv += ["--ssh-every", str(int(benign["ssh_every_s"]))]
    think = benign.get("think")
    if isinstance(think, (list, tuple)) and len(think) == 2:
        argv += ["--think-min", str(think[0]), "--think-max", str(think[1])]
    for key, value in (benign.get("heavy") or {}).items():
        argv += [HEAVY_FLAGS[key][0], str(int(value))]
    return argv


# --- lab guard (spec R10) -------------------------------------------------


def _internet_reachable() -> bool:
    """True if 8.8.8.8 answers a single quick ping (i.e. NAT is still on)."""
    try:
        return subprocess.run(
            ["ping", "-c", "1", "-W", "1", "8.8.8.8"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode == 0
    except OSError:
        return False


def lab_guard(targets: Sequence[str], *, probe_internet: Callable[[], bool] = _internet_reachable) -> None:
    """Refuse unless every target is on the lab segment and there is no internet.

    The Python twin of `scripts/attacks/common.sh:lab_guard`: a target off the
    192.168.56.0/24 segment, or a reachable 8.8.8.8 (NAT cable still on, lab not
    isolated), aborts before anything is launched.
    """
    for target in targets:
        if not str(target).startswith(LAB_SUBNET_PREFIX):
            raise ScenarioError(f"target {target!r} is not on the lab segment {LAB_SUBNET_PREFIX}0/24")
    if probe_internet():
        raise ScenarioError("8.8.8.8 is reachable - the lab is NOT isolated (NAT cable still on?). Unplug it and retry.")


# --- the runner -----------------------------------------------------------


@dataclass(frozen=True)
class PartEntry:
    """A manifest line naming a part's time range (absolute, from the scheduled t0)."""

    name: str
    t_start: float
    t_end: float

    def to_json(self) -> str:
        return json.dumps({"part": self.name, "t_start": to_iso(self.t_start), "t_end": to_iso(self.t_end)})


def part_entries(scenario: Scenario, t0: float) -> list[PartEntry]:
    return [PartEntry(part.name, t0 + part.from_s, t0 + part.to_s) for part in scenario.parts]


@dataclass
class ManifestEntry:
    attack_type: str
    src_ip: str
    t_start: float
    t_end: float
    #: True for an episode cut short by a Ctrl+C: its traffic ran from t_start to
    #: the interruption (t_end), so it still carries its attack label, not BENIGN.
    partial: bool = False

    def to_json(self) -> str:
        payload = {
            "attack_type": self.attack_type,
            "src_ip": self.src_ip,
            "t_start": to_iso(self.t_start),
            "t_end": to_iso(self.t_end),
        }
        # Only add the flag when set, so a normal manifest line is unchanged.
        if self.partial:
            payload["partial"] = True
        return json.dumps(payload)


class _ManifestWriter:
    """Append manifest lines and flush after each, so a Ctrl+C keeps what finished.

    The orchestrator writes every completed episode the moment it ends, instead
    of all of them at the very end, so an interrupted run still leaves a usable
    manifest. An interruption also writes a non-episode sentinel line; the
    labeller skips any line without an `attack_type` (with a warning).
    """

    def __init__(self, path: str | None) -> None:
        # Long-lived handle: held open for the whole run and closed in close(),
        # so each episode is flushed as it finishes. Not a with-block (SIM115).
        self._handle = open(path, "w", encoding="utf-8") if path else None  # noqa: SIM115

    def append(self, entry: ManifestEntry | PartEntry) -> None:
        self._write(entry.to_json())

    def note_interrupted(self, t: float) -> None:
        self._write(json.dumps({"interrupted": True, "t": to_iso(t)}))

    def _write(self, line: str) -> None:
        if self._handle is None:
            return
        self._handle.write(line + "\n")
        self._handle.flush()

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def dry_run(scenario: Scenario, t0: float = 0.0) -> list[ManifestEntry]:
    """Produce the manifest from the schedule alone - no packets (spec R10).

    `t0` is the benign start time (epoch seconds); each episode's start is
    `t0 + at_s` and its end is start + the episode's effective duration. This is
    what the orchestrator writes in dry-run mode and is what the live run
    approximates, then corrects with measured times.
    """
    entries: list[ManifestEntry] = []
    for episode in scenario.episodes:
        start = t0 + episode.at_s
        entries.append(
            ManifestEntry(
                attack_type=episode.attack_type,
                src_ip=episode.src,
                t_start=start,
                t_end=start + episode.effective_duration(),
            )
        )
    return entries


def write_manifest(entries: Sequence[ManifestEntry], path: str, parts: Sequence[PartEntry] = ()) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(entry.to_json() + "\n" for entry in (*parts, *entries))


def capture_command(name: str) -> str:
    """The exact capture.sh line the operator runs on the Defender (spec D4, R6)."""
    return f'./capture.sh {name} --bpf "not host 192.168.56.1"'


def _ssh_exec(host: str, argv: Sequence[str], key: str | None) -> int:
    """Launch one remote command over SSH and wait for it (lab default)."""
    cmd = ["ssh"]
    if key:
        cmd += ["-i", key]
    cmd += [host, *argv]
    return subprocess.run(cmd, check=False).returncode


def _ssh_spawn(host: str, argv: Sequence[str], key: str | None) -> subprocess.Popen:
    """Start one remote command over SSH without waiting for it (lab default).

    Used for the long-running benign generator so the episodes fire on top of it
    instead of after it. The returned process is polled during the run and waited
    on at the end. The client key carries `restrict` (no pty), so terminating this
    local ssh does not reliably kill the remote `background.sh`; the orchestrator
    warns about that on a Ctrl+C.
    """
    cmd = ["ssh"]
    if key:
        cmd += ["-i", key]
    cmd += [host, *argv]
    return subprocess.Popen(cmd)


#: Extra time to wait for the benign generator to exit on its own after the last
#: episode, before giving up and terminating the local ssh.
BENIGN_WAIT_GRACE_S = 30.0

#: Time to wait after SIGTERM for the local ssh to exit before sending SIGKILL.
BENIGN_KILL_GRACE_S = 5.0


@dataclass
class ScenarioRunner:
    """Drives a live evaluation capture (spec R3). Lab-only; I/O is injected.

    The orchestrator does not capture. It prints the `capture.sh` command,
    waits for the operator to confirm the capture is running, starts the benign
    generator on the client **without waiting for it**, then launches each
    episode at its scheduled offset while the benign traffic keeps running, and
    records the measured start/end of each episode into the manifest as it goes.

    The benign generator runs for `benign.duration_s` on the client; starting it
    with `remote_exec` (which waits) would make the episodes run *after* it, not
    on top of it, and would measure `t0` at the benign generator's end. It is
    started with `remote_spawn` instead, `t0` is taken the moment it starts, and
    the process is waited on only at the end.

    The manifest is written incrementally (each episode flushed as it finishes),
    so a Ctrl+C keeps the episodes that already ran. On a Ctrl+C the runner also
    records an episode in progress as `partial` (its traffic ran, so it is not
    BENIGN), stops the benign process, writes an `interrupted` sentinel line, and
    warns that the benign generator may still be running on the client.
    """

    scenario: Scenario
    name: str
    attacker_host: str  # ssh destination for the attacker, e.g. kostas@192.168.56.10
    client_host: str  # ssh destination for the benign client .40
    attacker_key: str | None = None
    client_key: str | None = None
    manifest_path: str | None = None  # written incrementally when set
    remote_exec: Callable[[str, Sequence[str], str | None], int] = _ssh_exec
    remote_spawn: Callable[[str, Sequence[str], str | None], object] = _ssh_spawn
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], float] = time.time
    confirm: Callable[[str], str] = input
    emit: Callable[[str], None] = print
    probe_internet: Callable[[], bool] = _internet_reachable

    def _wait_benign(self, proc: object, timeout: float) -> int | None:
        """Wait up to `timeout` for the benign process; None if it did not exit."""
        try:
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def _stop_benign(self, proc: object) -> None:
        """Stop the benign ssh: SIGTERM, then SIGKILL if it ignores the terminate.

        The local ssh is the only handle the orchestrator has; the client key
        carries `restrict` (no pty), so this does not reliably reach the remote
        `background.sh` - hence the operator-facing pgrep warning on a Ctrl+C.
        """
        proc.terminate()
        if self._wait_benign(proc, BENIGN_KILL_GRACE_S) is None:
            proc.kill()

    def run(self) -> list[ManifestEntry]:
        lab_guard([self.scenario.victim, self.scenario.client, *(ep.src for ep in self.scenario.episodes)],
                  probe_internet=self.probe_internet)

        self.emit(f"On the Defender, start the capture in another terminal, then press Enter:\n  {capture_command(self.name)}")
        self.confirm("capture running? [Enter] ")

        manifest = _ManifestWriter(self.manifest_path)
        entries: list[ManifestEntry] = []
        # The episode being launched right now, for the Ctrl+C partial record.
        current: tuple[Episode, float] | None = None

        self.emit(f"starting benign generator on {self.client_host}")
        benign_proc = self.remote_spawn(self.client_host, benign_command(self.scenario), self.client_key)
        t0 = self.now()
        benign_end_clock = t0 + int(self.scenario.benign["duration_s"])
        # The parts first, so an interrupted run still has them.
        for part in part_entries(self.scenario, t0):
            manifest.append(part)

        try:
            for episode in self.scenario.episodes:
                delay = (t0 + episode.at_s) - self.now()
                if delay > 0:
                    self.sleep(delay)
                rc = benign_proc.poll()
                if rc is not None:
                    self.emit(f"WARNING: benign generator on {self.client_host} exited early with code {rc} "
                              f"before the {episode.attack_type} episode")
                argv = episode_command(self.scenario, episode)
                self.emit(f"[{episode.at_s:>5}s] {episode.attack_type} x{episode.repeat} -> {self.scenario.victim}: {' '.join(argv)}")
                start = self.now()
                current = (episode, start)
                for _ in range(episode.repeat):
                    self.remote_exec(self.attacker_host, argv, self.attacker_key)
                entry = ManifestEntry(episode.attack_type, episode.src, start, self.now())
                entries.append(entry)
                manifest.append(entry)
                current = None

            remaining = benign_end_clock - self.now()
            if remaining > 0:
                self.emit(f"waiting up to {remaining:.0f}s for the benign generator to finish")
            rc = self._wait_benign(benign_proc, max(remaining, 0.0) + BENIGN_WAIT_GRACE_S)
            if rc is None:
                self.emit(f"WARNING: benign generator did not finish in time; terminating it on {self.client_host}")
                self._stop_benign(benign_proc)
            elif rc != 0:
                self.emit(f"WARNING: benign generator exited with code {rc}")
            else:
                self.emit("benign generator finished (exit 0)")
            self.emit("scenario done; stop the capture (one Ctrl+C) and extract, then run label.py")
            return entries
        except KeyboardInterrupt:
            now = self.now()
            if current is not None:
                episode, start = current
                partial = ManifestEntry(episode.attack_type, episode.src, start, now, partial=True)
                entries.append(partial)
                manifest.append(partial)
                self.emit(f"interrupted mid-{episode.attack_type}; recorded as partial "
                          f"[{to_iso(start)} .. {to_iso(now)}]")
            self._stop_benign(benign_proc)
            manifest.note_interrupted(now)
            self.emit(f"interrupted. The benign generator may still be running on {self.client_host} until "
                      f"{to_iso(benign_end_clock)}; check with  pgrep -af {benign_command(self.scenario)[1]}  "
                      f"on the client "
                      f"before the next run.")
            raise
        finally:
            manifest.close()


def main(argv: list[str] | None = None) -> int:
    """CLI for the orchestrator (spec R3). `--dry-run` sends no packets."""
    import argparse

    parser = argparse.ArgumentParser(prog="run_scenario", description="Phase 2D evaluation scenario orchestrator.")
    parser.add_argument("scenario", help="scenario JSON file (scenarios/eval-01.json)")
    parser.add_argument("name", help="capture name, e.g. eval-01 (the manifest is <name>.manifest.jsonl)")
    parser.add_argument("--manifest", help="manifest output path (default: <name>.manifest.jsonl)")
    parser.add_argument("--dry-run", action="store_true", help="print the schedule and commands, write the manifest, send no packets")
    parser.add_argument("--attacker", default="kostas@192.168.56.10", help="SSH destination for the attacker .10")
    parser.add_argument("--client", default="kostas@192.168.56.40", help="SSH destination for the benign client .40")
    parser.add_argument("--attacker-key", help="SSH key for the attacker destination")
    parser.add_argument("--client-key", help="SSH key for the client destination")
    args = parser.parse_args(argv)

    scenario = load_scenario(args.scenario)
    manifest_path = args.manifest or f"{args.name}.manifest.jsonl"

    if args.dry_run:
        print(f"scenario {args.scenario}: seed {scenario.seed}, benign {scenario.benign.get('duration_s')}s, "
              f"{len(scenario.episodes)} episodes")
        print(f"capture command (run on the Defender): {capture_command(args.name)}")
        print(f"benign: ssh {args.client} {' '.join(benign_command(scenario))}")
        entries = dry_run(scenario)
        for episode, entry in zip(scenario.episodes, entries):
            print(f"[{episode.at_s:>5}s] ssh {args.attacker} {' '.join(episode_command(scenario, episode))}  "
                  f"(x{episode.repeat}, ~{episode.effective_duration()}s)")
        for part in scenario.parts:
            print(f"part {part.name}: [{part.from_s}s, {part.to_s}s)")
        write_manifest(entries, manifest_path, part_entries(scenario, 0.0))
        print(f"wrote manifest (scheduled times) -> {manifest_path}")
        return 0

    runner = ScenarioRunner(
        scenario=scenario,
        name=args.name,
        attacker_host=args.attacker,
        client_host=args.client,
        attacker_key=args.attacker_key,
        client_key=args.client_key,
        manifest_path=manifest_path,  # the runner writes it incrementally
    )
    try:
        runner.run()
    except KeyboardInterrupt:
        print(f"interrupted; partial manifest (completed + partial episodes) -> {manifest_path}")
        return 130
    print(f"wrote manifest (measured times) -> {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
