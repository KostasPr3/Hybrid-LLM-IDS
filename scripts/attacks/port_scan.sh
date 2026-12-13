#!/usr/bin/env bash
# TCP SYN port scan from the Attacker against a lab Victim.
#
# This is the one attack the baseline already has a committed fixture for
# (tests/fixtures/portscan_lab.pcap). The script is here so the whole
# calibration set can be reproduced from one place.
#
# Usage:
#   sudo ./port_scan.sh [--target IP] [--ports RANGE]
#
#   --target   lab Victim IP     (default 192.168.56.20)
#   --ports    nmap port range   (default 1-1000)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"

TARGET="$LAB_VICTIM_DEFAULT"
PORTS="1-1000"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) req2 "$@"; TARGET="$2"; shift 2 ;;
        --ports)  req2 "$@"; PORTS="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

need_root
require_cmd nmap
lab_guard "$TARGET"

info "SYN scan: $TARGET ports $PORTS"
nmap -sS -p "$PORTS" -n "$TARGET"

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
