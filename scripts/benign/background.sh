#!/usr/bin/env bash
# Continuous benign background traffic from the client .40 (Phase 2D, spec R2).
#
# NOT an attack and NOT a calibration preset: a realistic *continuous* mix
# toward the Victim for the whole capture, so the evaluation has true negatives
# and a false-positive rate. Three streams run in parallel for --duration:
#   - web:  several browsers fetch /lab/ and its assets with random think times
#           (the shared core in ../benign/lib_web.sh, same as benign_web.sh);
#   - ssh:  an occasional correct ptyxtest login (reuses ../attacks/benign_ssh.sh);
#   - ping: a low-rate heartbeat.
#
# Intensity defaults sit at the "busy" web profile (10 users, 0.5-2 s think),
# which calibration measured at ~71 req/s - deliberately just UNDER the
# http_flood threshold of 78, so the run genuinely stresses the FPR instead of
# being trivially quiet. SSH logins are spread out so completed connections to
# port 22 stay well under the ssh_bruteforce threshold of 9. No threshold is
# touched (spec D7): if a benign window does trip a rule, that is the finding
# the evaluation is here to measure.
#
# Heavier part (Phase 4A, eval-03 part K): from --heavy-from seconds on, a
# fourth stream adds --heavy-burst-users browsers for --heavy-burst-len seconds
# every --heavy-burst-every seconds (bursts near, not over, the busy profile),
# and the SSH stream runs every --heavy-ssh-every seconds with
# --heavy-ssh-wrong wrong passwords (benign_ssh.sh --wrong). Two SSH runs are
# never closer than 65 s, so they never add up inside the 60 s memory of
# completed connections. Without --heavy-from nothing changes.
#
# --seed makes a run reproducible: it seeds $RANDOM, which drives the web think
# times. Runs on the client .40; needs curl, ssh, sshpass, ping. Capture stays
# on the Defender (scripts/attacks/capture.sh), exactly as for the attacks.
#
# Usage:
#   ./background.sh [--target IP] [--duration SEC] [--seed N] [--web-users N]
#                   [--think-min SEC] [--think-max SEC] [--ssh-every SEC]
#                   [--ping-every SEC] [--port N] [--user NAME] [--wordlist FILE]
#                   [--heavy-from SEC [--heavy-burst-users N] [--heavy-burst-len SEC]
#                    [--heavy-burst-every SEC] [--heavy-ssh-every SEC] [--heavy-ssh-wrong N]]

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../attacks/common.sh
source "$HERE/../attacks/common.sh"
# shellcheck source=lib_web.sh
source "$HERE/lib_web.sh"

TARGET="$LAB_VICTIM_DEFAULT"
DURATION=900
SEED=20261014
WEB_USERS=10
THINK_MIN=0.5
THINK_MAX=2.0
SSH_EVERY=120
PING_EVERY=10
PORT=80
USER_NAME="ptyxtest"
WORDLIST="$HERE/../attacks/wordlists/ssh_small.txt"
HEAVY_FROM=""            # empty: no heavier part (eval-01/02)
HEAVY_BURST_USERS=0
HEAVY_BURST_LEN=20
HEAVY_BURST_EVERY=40
HEAVY_SSH_EVERY=""       # default: --ssh-every
HEAVY_SSH_WRONG=3

#: The shortest pause between two SSH runs: the memory of completed connections is 60 s.
SSH_MIN_GAP=65

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)     req2 "$@"; TARGET="$2"; shift 2 ;;
        --duration)   req2 "$@"; DURATION="$2"; shift 2 ;;
        --seed)       req2 "$@"; SEED="$2"; shift 2 ;;
        --web-users)  req2 "$@"; WEB_USERS="$2"; shift 2 ;;
        --think-min)  req2 "$@"; THINK_MIN="$2"; shift 2 ;;
        --think-max)  req2 "$@"; THINK_MAX="$2"; shift 2 ;;
        --ssh-every)  req2 "$@"; SSH_EVERY="$2"; shift 2 ;;
        --ping-every) req2 "$@"; PING_EVERY="$2"; shift 2 ;;
        --port)       req2 "$@"; PORT="$2"; shift 2 ;;
        --user)       req2 "$@"; USER_NAME="$2"; shift 2 ;;
        --wordlist)   req2 "$@"; WORDLIST="$2"; shift 2 ;;
        --heavy-from)        req2 "$@"; HEAVY_FROM="$2"; shift 2 ;;
        --heavy-burst-users) req2 "$@"; HEAVY_BURST_USERS="$2"; shift 2 ;;
        --heavy-burst-len)   req2 "$@"; HEAVY_BURST_LEN="$2"; shift 2 ;;
        --heavy-burst-every) req2 "$@"; HEAVY_BURST_EVERY="$2"; shift 2 ;;
        --heavy-ssh-every)   req2 "$@"; HEAVY_SSH_EVERY="$2"; shift 2 ;;
        --heavy-ssh-wrong)   req2 "$@"; HEAVY_SSH_WRONG="$2"; shift 2 ;;
        -h|--help)    grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

require_cmd curl
require_cmd ssh
require_cmd ping
require_int "--duration" "$DURATION" 1 86400
require_int "--seed" "$SEED" 0 2147483647
require_int "--web-users" "$WEB_USERS" 1 100
require_int "--ssh-every" "$SSH_EVERY" 1 86400
require_int "--ping-every" "$PING_EVERY" 1 3600
require_int "--port" "$PORT" 1 65535
[[ "$THINK_MIN" =~ ^[0-9]+([.][0-9]+)?$ ]] || die "--think-min must be a number, got '$THINK_MIN'"
[[ "$THINK_MAX" =~ ^[0-9]+([.][0-9]+)?$ ]] || die "--think-max must be a number, got '$THINK_MAX'"
awk -v a="$THINK_MIN" -v b="$THINK_MAX" 'BEGIN{ exit !(a <= b) }' \
    || die "--think-min ($THINK_MIN) must be <= --think-max ($THINK_MAX)"
[[ -n "$HEAVY_SSH_EVERY" ]] || HEAVY_SSH_EVERY="$SSH_EVERY"
if [[ -n "$HEAVY_FROM" ]]; then
    require_int "--heavy-from" "$HEAVY_FROM" 1 $(( DURATION - 1 ))
    require_int "--heavy-burst-users" "$HEAVY_BURST_USERS" 0 100
    require_int "--heavy-burst-len" "$HEAVY_BURST_LEN" 1 3600
    require_int "--heavy-burst-every" "$HEAVY_BURST_EVERY" 1 3600
    require_int "--heavy-ssh-every" "$HEAVY_SSH_EVERY" 1 86400
    require_int "--heavy-ssh-wrong" "$HEAVY_SSH_WRONG" 0 5
    HEAVY_FROM=$(( 10#$HEAVY_FROM )); HEAVY_BURST_USERS=$(( 10#$HEAVY_BURST_USERS ))
    HEAVY_BURST_LEN=$(( 10#$HEAVY_BURST_LEN )); HEAVY_BURST_EVERY=$(( 10#$HEAVY_BURST_EVERY ))
    HEAVY_SSH_EVERY=$(( 10#$HEAVY_SSH_EVERY )); HEAVY_SSH_WRONG=$(( 10#$HEAVY_SSH_WRONG ))
    (( HEAVY_BURST_LEN < HEAVY_BURST_EVERY )) \
        || die "--heavy-burst-len ($HEAVY_BURST_LEN) must be < --heavy-burst-every ($HEAVY_BURST_EVERY)"
fi

# The guard checks the lab segment and that there is no internet route; the SSH
# sub-script guards again when it runs.
lab_guard "$TARGET"

# Seed the think-time RNG so a run reproduces (spec D8, R2 --seed).
RANDOM="$SEED"

info "benign background: ${DURATION}s toward $TARGET (seed $SEED, $WEB_USERS web users, ssh every ${SSH_EVERY}s, ping every ${PING_EVERY}s)"
if [[ -n "$HEAVY_FROM" ]]; then
    info "heavier part from ${HEAVY_FROM}s: +$HEAVY_BURST_USERS web users for ${HEAVY_BURST_LEN}s every ${HEAVY_BURST_EVERY}s, ssh every ${HEAVY_SSH_EVERY}s with $HEAVY_SSH_WRONG wrong passwords"
fi
# Every stream measures time from here, so the heavier part starts at the same offset in each.
T_START=$SECONDS

# The three streams run in parallel for the whole duration. INT/TERM stops all.
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' INT TERM

# Stream 1: the web browsers (blocks for DURATION, so it runs in its own job).
web_run "$TARGET" "$PORT" "/lab/" "$WEB_USERS" "$DURATION" "$THINK_MIN" "$THINK_MAX" &
pids+=( "$!" )

# Stream 2: an occasional correct SSH login via the existing benign script.
(
    end=$(( T_START + DURATION ))
    while (( SECONDS < end )); do
        every="$SSH_EVERY"
        extra=()
        if [[ -n "$HEAVY_FROM" ]] && (( SECONDS - T_START >= HEAVY_FROM )); then
            every="$HEAVY_SSH_EVERY"
            extra=( --wrong "$HEAVY_SSH_WRONG" )
        fi
        "$HERE/../attacks/benign_ssh.sh" --target "$TARGET" --user "$USER_NAME" --wordlist "$WORDLIST" \
            ${extra[@]+"${extra[@]}"} >/dev/null 2>&1 || true
        nap="$every"
        if [[ -n "$HEAVY_FROM" ]]; then
            # The pause follows the part we are in NOW (a run may end after the heavier part
            # began): start the heavier SSH on time, never within SSH_MIN_GAP of the run just made.
            to_heavy=$(( HEAVY_FROM - (SECONDS - T_START) ))
            if (( to_heavy <= 0 )); then
                nap="$HEAVY_SSH_EVERY"
            elif (( to_heavy < SSH_EVERY )); then
                nap="$to_heavy"
            else
                nap="$SSH_EVERY"
            fi
            (( nap >= SSH_MIN_GAP )) || nap="$SSH_MIN_GAP"
        fi
        sleep "$nap"
    done
) &
pids+=( "$!" )

# Stream 3: a low-rate ICMP heartbeat, bounded by duration.
timeout "$DURATION" ping -i "$PING_EVERY" "$TARGET" >/dev/null 2>&1 &
pids+=( "$!" )

# Stream 4 (heavier part only): bursts of extra browsers at fixed offsets from T_START.
if [[ -n "$HEAVY_FROM" ]] && (( HEAVY_BURST_USERS > 0 )); then
    (
        RANDOM=$(( (SEED + 1) % 32768 ))  # its own reproducible think times
        k=0
        while :; do
            at=$(( HEAVY_FROM + k * HEAVY_BURST_EVERY ))
            (( at + HEAVY_BURST_LEN <= DURATION )) || break
            wait_s=$(( at - (SECONDS - T_START) ))
            if (( wait_s > 0 )); then sleep "$wait_s"; fi
            web_run "$TARGET" "$PORT" "/lab/" "$HEAVY_BURST_USERS" "$HEAVY_BURST_LEN" "$THINK_MIN" "$THINK_MAX"
            k=$(( k + 1 ))
        done
    ) &
    pids+=( "$!" )
fi

wait
trap - INT TERM

info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
