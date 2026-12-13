#!/usr/bin/env bash
# Benign SSH traffic from the Attacker to the lab Victim's test user.
#
# NOT an attack: a handful of real logins as `ptyxtest`, the way a forgetful
# user behaves - three wrong passwords, then the correct one (entry 200 of the
# committed wordlist), then one scp. This fixes the highest benign value of
# recent_completed_conns_per_port["22"], so the ssh_bruteforce threshold can
# sit above it (spec R7, D7). The handful of connections here is far below any
# brute force.
#
# The ptyxtest shell is nologin, so a correct password opens no shell and the
# scp is refused - that is fine: calibration measures the connection pattern to
# port 22, not a working session. needs `sshpass` for the non-interactive wrong
# passwords.
#
# Usage:
#   ./benign_ssh.sh [--target IP] [--port N] [--user NAME] [--wordlist FILE] [--wrong N]
#
#   --target    lab Victim IP    (default 192.168.56.20)
#   --port      SSH port         (default 22)
#   --user      account          (default ptyxtest)
#   --wordlist  password list    (default wordlists/ssh_small.txt; line 200 = the real password)
#   --wrong     wrong passwords before the right one, 0-5 (default 3). Each is one
#               completed connection to port 22: a run makes N + 2 (Phase 4A,
#               eval-03 part K uses 5, so 7, still under the threshold of 9).

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"

TARGET="$LAB_VICTIM_DEFAULT"
PORT=22
USER_NAME="ptyxtest"
WORDLIST="$HERE/wordlists/ssh_small.txt"
WRONG=3

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)   req2 "$@"; TARGET="$2"; shift 2 ;;
        --port)     req2 "$@"; PORT="$2"; shift 2 ;;
        --user)     req2 "$@"; USER_NAME="$2"; shift 2 ;;
        --wordlist) req2 "$@"; WORDLIST="$2"; shift 2 ;;
        --wrong)    req2 "$@"; WRONG="$2"; shift 2 ;;
        -h|--help)  grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

require_cmd ssh
require_cmd scp
require_cmd sshpass
lab_guard "$TARGET"

require_int "--port" "$PORT" 1 65535
require_int "--wrong" "$WRONG" 0 5
WRONG=$(( 10#$WRONG ))
PORT=$(( 10#$PORT ))                            # canonical decimal for the guard below
(( PORT != 2222 )) || die "port 2222 is the agent's block channel, never a benign-traffic target."
[[ -r "$WORDLIST" ]] || die "wordlist '$WORDLIST' not found or unreadable."
REAL_PW="$(sed -n '200p' "$WORDLIST")"
[[ -n "$REAL_PW" ]] || die "no entry 200 in '$WORDLIST' (the real password lives there)."

# Force password auth and never touch the real known_hosts or key agent: this
# is lab-only throwaway traffic to a host-only VM. ssh takes the port with -p;
# scp needs -P (its -p means preserve times), so the port is added per command.
SSH_OPTS=( -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
           -o PreferredAuthentications=password -o PubkeyAuthentication=no
           -o ConnectTimeout=5 -o BatchMode=no )

info "benign SSH: $USER_NAME@$TARGET:$PORT - $WRONG wrong passwords, then the right one, then one scp"

# Wrong attempts (three by default), like a user who forgot the password.
for (( i = 1; i <= WRONG; i++ )); do
    wrong="benign-wrong-$i"
    sshpass -p "$wrong" ssh "${SSH_OPTS[@]}" -p "$PORT" "$USER_NAME@$TARGET" true >/dev/null 2>&1 \
        && warn "a 'wrong' password unexpectedly authenticated" || true
    sleep 2
done

# The correct password. Auth succeeds; nologin then closes the session, which
# is the expected benign outcome.
sshpass -p "$REAL_PW" ssh "${SSH_OPTS[@]}" -p "$PORT" "$USER_NAME@$TARGET" true >/dev/null 2>&1 \
    && info "correct password authenticated (session closed by nologin)" \
    || info "correct password authenticated; nologin closed the session (non-zero rc is expected)"
sleep 2

# One scp. nologin refuses the transfer; the connection to port 22 still
# happens, which is all the calibration needs.
TMPF="$(mktemp)"
echo "ptyxiaki lab benign scp $(date -u +%FT%TZ)" > "$TMPF"
sshpass -p "$REAL_PW" scp "${SSH_OPTS[@]}" -P "$PORT" "$TMPF" "$USER_NAME@$TARGET:/tmp/ptyxiaki-benign.txt" >/dev/null 2>&1 \
    && info "scp copied" || info "scp refused by nologin (expected); the connection still occurred"
rm -f "$TMPF"

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
