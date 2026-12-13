#!/usr/bin/env bash
# Capture helper - runs on the DEFENDER VM (192.168.56.30), not the Attacker.
#
# It records the lab traffic to a PCAP with tcpdump, then runs the extractor on
# that PCAP (--pcap, so there are zero capture drops - the reference path from
# Phase 2A.1). The result is one JSONL of per-window features per attack, which
# is the raw material for threshold calibration.
#
# Workflow (two terminals on the Defender):
#   Terminal 1:  ./capture.sh <name>
#                # tcpdump starts; leave it running
#   Terminal 2 / Attacker VM: run one attack script (syn_flood.sh, ...)
#   Terminal 1:  Ctrl+C when the attack finishes
#                # the script then extracts <name>.jsonl automatically; a
#                # second Ctrl+C during the extraction is ignored (it prints
#                # "wait"), so it cannot cut the JSONL short
#
# Usage:
#   ./capture.sh NAME [--iface IF] [--peer ATTACKER_IP] [--victim VICTIM_IP]
#
#   NAME       label for the run, e.g. syn_flood, udp_flood, icmp_flood, baseline
#   --iface    host-only interface to sniff   (default enp0s8)
#   --peer     Attacker IP for the BPF filter (default 192.168.56.10)
#   --victim   Victim IP for the BPF filter   (default 192.168.56.20)
#   --bpf      full BPF filter, overriding --peer/--victim. Phase 2D evaluation
#              captures use `--bpf "not host 192.168.56.1"` (spec D4), so the
#              benign client .40 and all of the Victim's replies are recorded.
#
# Output goes to ~/captures/<NAME>.pcap and ~/captures/<NAME>.jsonl.

set -euo pipefail

NAME="${1:-}"
[[ -n "$NAME" && "$NAME" != -* ]] || { echo "usage: ./capture.sh NAME [--iface IF] [--peer IP] [--victim IP]" >&2; exit 1; }
shift

IFACE="enp0s8"
PEER="192.168.56.10"
VICTIM="192.168.56.20"
BPF_OVERRIDE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface)  [[ $# -ge 2 ]] || { echo "option '$1' needs a value" >&2; exit 1; }; IFACE="$2"; shift 2 ;;
        --peer)   [[ $# -ge 2 ]] || { echo "option '$1' needs a value" >&2; exit 1; }; PEER="$2"; shift 2 ;;
        --victim) [[ $# -ge 2 ]] || { echo "option '$1' needs a value" >&2; exit 1; }; VICTIM="$2"; shift 2 ;;
        --bpf)    [[ $# -ge 2 ]] || { echo "option '$1' needs a value" >&2; exit 1; }; BPF_OVERRIDE="$2"; shift 2 ;;
        *) echo "unknown option '$1'" >&2; exit 1 ;;
    esac
done

OUTDIR="$HOME/captures"
mkdir -p "$OUTDIR"
PCAP="$OUTDIR/$NAME.pcap"
JSONL="$OUTDIR/$NAME.jsonl"
BPF="${BPF_OVERRIDE:-host $PEER and host $VICTIM}"

# Find the repo's venv python, so the extractor runs even from ~/captures.
REPO="$HOME/ptyxiaki"
PY="$REPO/.venv/bin/python"
[[ -x "$PY" ]] || PY="python3"

TCPLOG="$OUTDIR/$NAME.tcpdump.txt"

echo "capturing to $PCAP  (iface $IFACE, filter: $BPF)"
echo "run the attack now on the Attacker VM, then press Ctrl+C here to stop and extract."

# tcpdump exits non-zero on SIGINT; that is the normal stop, so do not let
# `set -e` abort before the extraction step. tcpdump prints its summary
# ("N packets captured / received by filter / dropped by kernel") to stderr on
# exit; send stderr to a file so we can report the kernel drops for this file,
# then echo it. With -w there is no per-packet output to miss meanwhile.
#
# -Z makes tcpdump drop privileges to the invoking user before opening the
# savefile, so the PCAP is owned by that user and the non-root extractor below
# can read it (without -Z, sudo tcpdump writes a root-owned file that a
# restrictive umask can leave mode 0600 and unreadable, aborting the script
# after the capture is already done).
sudo tcpdump -i "$IFACE" -Z "$(id -un)" -w "$PCAP" "$BPF" 2> "$TCPLOG" || true
cat "$TCPLOG" >&2

# At flood rate even tcpdump can drop packets on a VM. That does not spoil the
# calibration - we read per-window values, not totals - but record it per file
# so it travels with the numbers.
DROPS_LINE="$(grep -i 'dropped by kernel' "$TCPLOG" | tail -1 || true)"
DROPS_NUM="$(echo "$DROPS_LINE" | grep -oE '[0-9]+' | head -1 || true)"
[[ -n "$DROPS_NUM" ]] || DROPS_NUM="unknown"

echo
echo "extracting features -> $JSONL"
# A second Ctrl+C here would kill the extractor and leave a truncated JSONL
# behind the PCAP. Ignore SIGINT in the extractor (a background job, started
# with SIGINT ignored, so Python installs no KeyboardInterrupt handler) and only
# print a notice in this shell until it finishes. `wait` returns early (>128)
# when the trap runs; `kill -0` tells that apart from the extractor exiting
# (a finished but unreaped child still answers it, so its status is not lost).
trap 'echo "extraction is running - wait (περίμενε). Ctrl+C is ignored until it finishes." >&2' INT
( trap '' INT; exec "$PY" -m ptyxiaki.features.extractor --pcap "$PCAP" > "$JSONL" ) &
EXTRACT_PID=$!
while :; do
    EXTRACT_RC=0
    wait "$EXTRACT_PID" || EXTRACT_RC=$?
    kill -0 "$EXTRACT_PID" 2>/dev/null || break
done
trap - INT
if [[ "$EXTRACT_RC" -ne 0 ]]; then
    echo "extraction failed (exit $EXTRACT_RC); $JSONL is incomplete" >&2
    exit "$EXTRACT_RC"
fi

echo "done:"
echo "  $PCAP"
echo "  $JSONL   ($(wc -l < "$JSONL") windows)"
echo "  tcpdump kernel drops for this file: ${DROPS_NUM}  (0 is ideal; non-zero is fine for calibration)"
echo "  full tcpdump summary in $TCPLOG"
