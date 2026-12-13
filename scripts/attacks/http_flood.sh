#!/usr/bin/env bash
# HTTP GET flood from the Attacker against the lab Victim's Apache, for
# threshold calibration of the http_flood rule.
#
# Thin wrapper around http_flood.py (Python standard library only): it runs the
# lab safety guard, validates the bounds, then hands off to the Python flooder.
# Requests come from this host's real source IP (no spoofing), so the detector
# sees one client, which is what the per-IP http_flood rule is built to catch.
#
# Bounded two independent ways, like the hping3 floods: a wall-clock --duration
# and a hard request ceiling (--max-requests, default rate*duration). A
# `timeout` a few seconds past --duration is a final backstop in case the
# Python process wedges on a stuck socket.
#
# Usage:
#   ./http_flood.sh [--target IP] [--port N] [--path P] [--rate RPS]
#                   [--duration SEC] [--workers N] [--keepalive on|off]
#                   [--max-requests N]
#
#   --target        lab Victim IP            (default 192.168.56.20)
#   --port          destination port         (default 80)
#   --path          request path             (default /lab/)
#   --rate          aggregate requests/s     (default 200)
#   --duration      seconds to run           (default 30)
#   --workers       concurrent workers       (default 8)
#   --keepalive     reuse the connection     (default on; off = one per request)
#   --max-requests  hard ceiling             (default rate*duration)
#
# Example calibration runs (spec R7):
#   ./http_flood.sh --rate 20  --keepalive on
#   ./http_flood.sh --rate 50  --keepalive off
#   ./http_flood.sh --rate 200 --keepalive on

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"

TARGET="$LAB_VICTIM_DEFAULT"
PORT=80
URLPATH="/lab/"
RATE=200
DURATION=30
WORKERS=8
KEEPALIVE="on"
MAXREQ=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)       req2 "$@"; TARGET="$2"; shift 2 ;;
        --port)         req2 "$@"; PORT="$2"; shift 2 ;;
        --path)         req2 "$@"; URLPATH="$2"; shift 2 ;;
        --rate)         req2 "$@"; RATE="$2"; shift 2 ;;
        --duration)     req2 "$@"; DURATION="$2"; shift 2 ;;
        --workers)      req2 "$@"; WORKERS="$2"; shift 2 ;;
        --keepalive)    req2 "$@"; KEEPALIVE="$2"; shift 2 ;;
        --max-requests) req2 "$@"; MAXREQ="$2"; shift 2 ;;
        -h|--help)      grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

# No root needed: plain TCP from an unprivileged socket.
require_cmd python3
lab_guard "$TARGET"

# Validate here too, so a bad bound fails before Python starts.
[[ "$KEEPALIVE" == "on" || "$KEEPALIVE" == "off" ]] || die "--keepalive must be on or off, got '$KEEPALIVE'"
require_int "--rate" "$RATE" 1 100000
require_int "--duration" "$DURATION" 1 86400
require_int "--workers" "$WORKERS" 1 100
require_int "--port" "$PORT" 1 65535
require_int "--max-requests" "$MAXREQ" 0 100000000

info "HTTP flood: $TARGET:$PORT$URLPATH, ~${RATE} req/s for ${DURATION}s, ${WORKERS} workers, keepalive ${KEEPALIVE}"
timeout "$(( DURATION + 5 ))" python3 "$HERE/http_flood.py" \
    --target "$TARGET" --port "$PORT" --path "$URLPATH" \
    --rate "$RATE" --duration "$DURATION" --workers "$WORKERS" \
    --keepalive "$KEEPALIVE" --max-requests "$MAXREQ" || true

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
