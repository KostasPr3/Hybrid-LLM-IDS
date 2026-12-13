#!/usr/bin/env bash
# Benign web traffic from the Attacker to the lab Victim's Apache.
#
# NOT an attack: --users simulated browsers each fetch the test page and its
# assets, wait a random think time, and repeat for --duration seconds. This is
# the noise floor for the http_flood rule - the busy run fixes the highest
# benign request rate, so min_http_rate can sit above it (spec R7, D7).
#
# Two calibration presets (spec R7):
#   light:  --users 2  --duration 120
#   busy:   --users 10 --think-min 0.5 --think-max 2 --duration 120
#
# Usage:
#   ./benign_web.sh [--target IP] [--port N] [--path P] [--users N]
#                   [--duration SEC] [--think-min SEC] [--think-max SEC]
#
#   --target     lab Victim IP        (default 192.168.56.20)
#   --port       destination port     (default 80)
#   --path       page path            (default /lab/)
#   --users      concurrent browsers  (default 2)
#   --duration   seconds to run       (default 120)
#   --think-min  min think time (s)   (default 1)
#   --think-max  max think time (s)   (default 5)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"
# shellcheck source=../benign/lib_web.sh
source "$HERE/../benign/lib_web.sh"

TARGET="$LAB_VICTIM_DEFAULT"
PORT=80
URLPATH="/lab/"
USERS=2
DURATION=120
THINK_MIN=1
THINK_MAX=5

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)     req2 "$@"; TARGET="$2"; shift 2 ;;
        --port)       req2 "$@"; PORT="$2"; shift 2 ;;
        --path)       req2 "$@"; URLPATH="$2"; shift 2 ;;
        --users)      req2 "$@"; USERS="$2"; shift 2 ;;
        --duration)   req2 "$@"; DURATION="$2"; shift 2 ;;
        --think-min)  req2 "$@"; THINK_MIN="$2"; shift 2 ;;
        --think-max)  req2 "$@"; THINK_MAX="$2"; shift 2 ;;
        -h|--help)    grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

# No root needed: curl is unprivileged.
require_cmd curl
lab_guard "$TARGET"

require_int "--port" "$PORT" 1 65535
require_int "--users" "$USERS" 1 100
require_int "--duration" "$DURATION" 1 86400
[[ "$THINK_MIN" =~ ^[0-9]+([.][0-9]+)?$ ]] || die "--think-min must be a number, got '$THINK_MIN'"
[[ "$THINK_MAX" =~ ^[0-9]+([.][0-9]+)?$ ]] || die "--think-max must be a number, got '$THINK_MAX'"
awk -v a="$THINK_MIN" -v b="$THINK_MAX" 'BEGIN{ exit !(a <= b) }' \
    || die "--think-min ($THINK_MIN) must be <= --think-max ($THINK_MAX)"

# The browser loop lives in scripts/benign/lib_web.sh so background.sh reuses it.
web_run "$TARGET" "$PORT" "$URLPATH" "$USERS" "$DURATION" "$THINK_MIN" "$THINK_MAX"

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
