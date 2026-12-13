#!/usr/bin/env bash
# Benign baseline traffic from the Attacker to the lab Victim.
#
# NOT an attack: a low-rate mix of ping and a few HTTP fetches, so the
# calibration has a noise floor to compare the floods against. Runs for
# --duration seconds (default 40) - long enough for several feature windows.
# Because it is low rate, live capture on the Defender loses no packets, so you
# may capture it with capture.sh (uniform with the rest) or sniff it live.
#
# Usage:
#   ./baseline.sh [--target IP] [--duration SEC]
#
#   --target    lab Victim IP   (default 192.168.56.20)
#   --duration  seconds to run  (default 40)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"

TARGET="$LAB_VICTIM_DEFAULT"
DURATION=40

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)   req2 "$@"; TARGET="$2"; shift 2 ;;
        --duration) req2 "$@"; DURATION="$2"; shift 2 ;;
        -h|--help)  grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

# No root needed: ping and curl are unprivileged.
require_cmd ping
lab_guard "$TARGET"

info "baseline: benign ping + HTTP to $TARGET for ${DURATION}s"

# Ping once a second in the background for the whole run.
ping -i 1 "$TARGET" >/dev/null 2>&1 &
PING_PID=$!
trap 'kill "$PING_PID" 2>/dev/null || true' EXIT

# A few HTTP fetches spread across the run, if the Victim serves web and curl
# is present. Missing curl or a closed port is not fatal - the ping alone still
# gives a baseline.
end=$(( SECONDS + DURATION ))
if command -v curl >/dev/null 2>&1; then
    while [[ $SECONDS -lt $end ]]; do
        curl -s -o /dev/null --max-time 3 "http://$TARGET/" || true
        sleep 5
    done
else
    warn "curl not found - baseline is ping only."
    while [[ $SECONDS -lt $end ]]; do sleep 1; done
fi

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
