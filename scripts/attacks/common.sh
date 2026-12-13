#!/usr/bin/env bash
# Shared safety guard for the lab attack scripts.
#
# Every attack script sources this file and calls `lab_guard "$TARGET"` before
# it sends a single packet. The guard refuses to run against anything that is
# not a lab host, and refuses to run while the VM still has a route to the
# internet (which means the NAT cable is still connected). See
# docs/safety-checklist.md - these checks are the automated half of it.
#
# These scripts are for the isolated host-only VirtualBox lab of this thesis
# only. Never point them at a host you do not own.

set -euo pipefail

# The only network these scripts are ever allowed to touch.
readonly LAB_SUBNET_PREFIX="192.168.56."
readonly LAB_VICTIM_DEFAULT="192.168.56.20"

# Colours, only when stdout is a terminal.
if [[ -t 1 ]]; then
    readonly C_RED=$'\033[31m'; readonly C_YELLOW=$'\033[33m'
    readonly C_GREEN=$'\033[32m'; readonly C_OFF=$'\033[0m'
else
    readonly C_RED=""; readonly C_YELLOW=""; readonly C_GREEN=""; readonly C_OFF=""
fi

die() { echo "${C_RED}refusing: $*${C_OFF}" >&2; exit 1; }
info() { echo "${C_GREEN}$*${C_OFF}" >&2; }
warn() { echo "${C_YELLOW}$*${C_OFF}" >&2; }

# lab_guard TARGET_IP
#
# Aborts unless:
#   1. TARGET_IP is inside 192.168.56.0/24 (the lab segment), and
#   2. 8.8.8.8 is unreachable, i.e. the NAT cable is unplugged and there is no
#      route off the lab. A reachable internet means the isolation is broken.
lab_guard() {
    local target="${1:-}"
    [[ -n "$target" ]] || die "no target given"

    if [[ "$target" != "${LAB_SUBNET_PREFIX}"* ]]; then
        die "target '$target' is not on the lab segment ${LAB_SUBNET_PREFIX}0/24."
    fi

    # A single quick probe. If it succeeds, the lab is NOT isolated: stop.
    if ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
        die "8.8.8.8 is reachable - the lab is NOT isolated (NAT cable still on?).
        Unplug Adapter 1 on every VM, then re-run. See docs/safety-checklist.md."
    fi

    # The target should actually be up, or the run wastes time.
    if ! ping -c 1 -W 1 "$target" >/dev/null 2>&1; then
        warn "target $target did not answer a ping - continuing anyway (it may drop ICMP)."
    fi

    info "safety guard passed: target $target on lab segment, no internet route."
}

# require_cmd NAME - abort with a clear message if a tool is missing.
require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "'$1' not found. Install it on the Attacker VM (Kali: apt install $1)."
}

# need_root - hping3 needs raw sockets.
need_root() {
    [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "run with sudo (raw sockets need root)."
}

# require_int NAME VALUE MIN MAX - die unless VALUE is a base-10 integer in
# [MIN, MAX]. The `10#` forces base 10 so a value with a leading zero (e.g. a
# port written "02222") is not read as octal by `((...))`, which would let a
# non-canonical spelling slip past a numeric guard.
require_int() {
    local name="$1" value="$2" min="$3" max="$4"
    [[ "$value" =~ ^[0-9]+$ ]] || die "$name must be a non-negative integer, got '$value'"
    (( 10#$value >= min && 10#$value <= max )) || die "$name must be between $min and $max, got $value"
}

# req2 OPT [VALUE ...] - abort if an option was given without a value.
# Call from inside a case arm as `req2 "$@"` before reading $2, so a trailing
# `--rate` with no value dies with a clear message instead of a `set -u`
# "unbound variable" / `shift 2` error.
req2() {
    [[ $# -ge 2 ]] || die "option '$1' needs a value"
}

# validate_flood_bounds RATE DURATION
# Validates operator input and sets the globals INTERVAL_US and COUNT. This is
# the single place that enforces the two independent stop bounds every flood
# relies on (see docs/safety-checklist.md - a flood must never run away):
#   - RATE is an integer in 1..1000000. The upper bound guarantees
#     INTERVAL_US = 1000000/RATE >= 1, so hping3 always rate-limits and never
#     gets `-i u0` (uncontrolled max rate).
#   - DURATION is an integer >= 1, so `timeout DURATION` never gets 0 (which
#     GNU timeout treats as "no timeout") and COUNT = RATE*DURATION is never 0
#     (which hping3 treats as "send unlimited"). Both bounds would otherwise
#     vanish together and the flood would run forever.
validate_flood_bounds() {
    local rate="$1" duration="$2"
    [[ "$rate" =~ ^[0-9]+$ ]] || die "--rate must be a positive integer, got '$rate'"
    [[ "$duration" =~ ^[0-9]+$ ]] || die "--duration must be a positive integer, got '$duration'"
    (( rate >= 1 && rate <= 1000000 )) || die "--rate must be between 1 and 1000000, got $rate"
    (( duration >= 1 )) || die "--duration must be >= 1, got $duration"
    INTERVAL_US=$(( 1000000 / rate ))
    COUNT=$(( rate * duration ))
}
