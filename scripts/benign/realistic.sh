#!/usr/bin/env bash
# Realistic benign traffic from several client addresses (Phase 5D, eval-04, spec N1, N3, N4).
#
# NOT an attack: the traffic of a small network that a per-source threshold can
# mistake for one. Every stream binds to its own source address of the pool
# 192.168.56.41-.51, which A2 adds to the client VM's host-only interface; the
# client's own .40 sends nothing. The only destination is the Victim .20.
#
# Always on, for --duration seconds (N3):
#   browse   .41-.48, one profile each, drawn once from --seed: 3 light (2 users,
#            think 2-8 s), 3 busy (6 users, think 0.5-2 s), 1 API poller (one
#            keep-alive client, 1 request/s to /lab/data.json), 1 polite crawler
#            (1 user, think 0.5-1.5 s, walks the 200 pages /lab/pages/p001-p200.html).
#            A light or busy page load is /lab/ and its 10 assets, as in background.sh.
#   monitor  from --monitor-src (.51): a TCP open/close on port 22 every
#            --monitor-ssh-every s, no login, and GET /lab/health.txt every
#            --monitor-http-every s.
#   udp      from every pool address: DNS queries to the Victim at a rate drawn in
#            [--dns-rate-min, --dns-rate-max]/s, a burst of --dns-burst-min..max
#            queries at every simulated page load, and an NTP poll every
#            --ntp-min..--ntp-max s (scripts/benign/realistic_helper.py).
# Events, at offsets from the start (N4):
#   f1       at --f1-at for --f1-len s: each of .41-.48 runs --f1-users browsers with
#            think --crowd-think-min..max; the address's light/busy/crawler users
#            pause meanwhile (they "jump to" the crowd), the API poller goes on.
#   f2       at --f2-at for --f2-len s: --f2-users browsers behind --proxy-src (.49).
#            The light/busy/crawler users of .41-.48 pause meanwhile, as in f1 (spec
#            amendment of 2026-11-26); the API poller, DNS and NTP go on.
#   b1, b2   at --b1-at / --b2-at: --backup-src (.50) copies --b1-files / --b2-files
#            files backup-01.bin... from the Victim, one scp per file, key
#            ~/.ssh/ptyxiaki-backup, Victim user ptyxbackup (Ubuntu already has a
#            system user "backup"). The two jobs start >= 120 s apart,
#            so they never add up in the 60 s memory of completed connections.
#            A job has 60 s; one still copying then is cut, with a warning.
#
# Deadlines (spec amendment of 2026-11-26, scripts/benign/lib_deadline.sh): every
# stream and event runs in a process group of its own, at nice 10, and the script
# ends each group at its deadline (f1 and f2 at their end, b1 and b2 60 s after
# their start, everything at --duration): KILL to the whole group (a Python helper
# gets TERM first, prints its summary, and KILL 1 s later if it is still there).
# Every curl has --max-time 5. The log gives the real time of every end, with its
# deadline and the delay; a delay above 2 s is also a warning.
#
# --only LIST runs a subset (comma list of browse,monitor,udp,f1,f2,b1,b2), for the
# A2 dry runs of one stream or event. --print-plan prints the plan and exits
# without sending anything. --seed makes the profiles and the think times
# reproducible (the think times only since the A6 fix of 2026-12-01; eval-04 ran
# before it, so its think times are not reproducible from the seed). Runs on the client VM, unprivileged; needs curl, scp, python3, ip.
#
# Usage:
#   ./realistic.sh [--target IP] [--duration SEC] [--seed N] [--only LIST]
#                  [--f1-at SEC] [--f1-len SEC] [--f1-users N]
#                  [--f2-at SEC] [--f2-len SEC] [--f2-users N]
#                  [--crowd-think-min SEC] [--crowd-think-max SEC]
#                  [--b1-at SEC] [--b1-files N] [--b2-at SEC] [--b2-files N]
#                  [--monitor-ssh-every SEC] [--monitor-http-every SEC]
#                  [--dns-rate-min Q] [--dns-rate-max Q] [--dns-burst-min N] [--dns-burst-max N]
#                  [--ntp-min SEC] [--ntp-max SEC]
#                  [--proxy-src IP] [--backup-src IP] [--monitor-src IP] [--print-plan]

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../attacks/common.sh
source "$HERE/../attacks/common.sh"
# shellcheck source=lib_web.sh
source "$HERE/lib_web.sh"  # WEB_ASSETS: the same page and assets as background.sh
# shellcheck source=lib_deadline.sh
source "$HERE/lib_deadline.sh"  # spawn, stop_groups, sleep_until, log_end

PYTHON="${PYTHON:-python3}"
HELPER="$HERE/realistic_helper.py"

TARGET="$LAB_VICTIM_DEFAULT"
DURATION=1800
SEED=20261124
ONLY="browse,monitor,udp,f1,f2,b1,b2"
BROWSE_SRC=( 192.168.56.41 192.168.56.42 192.168.56.43 192.168.56.44
             192.168.56.45 192.168.56.46 192.168.56.47 192.168.56.48 )
PROXY_SRC=192.168.56.49
BACKUP_SRC=192.168.56.50
MONITOR_SRC=192.168.56.51
F1_AT=300; F1_LEN=120; F1_USERS=6
F2_AT=480; F2_LEN=60; F2_USERS=20
CROWD_THINK_MIN=0.2; CROWD_THINK_MAX=1.0
B1_AT=660; B1_FILES=6
B2_AT=840; B2_FILES=12
MONITOR_SSH_EVERY=10; MONITOR_HTTP_EVERY=2
DNS_RATE_MIN=0.2; DNS_RATE_MAX=2.0; DNS_BURST_MIN=20; DNS_BURST_MAX=50
NTP_MIN=16; NTP_MAX=64
PRINT_PLAN=0

# Fixed by the spec (N3a), not options.
LIGHT_USERS=2; LIGHT_THINK_MIN=2.0; LIGHT_THINK_MAX=8.0
BUSY_USERS=6; BUSY_THINK_MIN=0.5; BUSY_THINK_MAX=2.0
CRAWL_THINK_MIN=0.5; CRAWL_THINK_MAX=1.5; CRAWL_PAGES=200
API_EVERY=1
BACKUP_USER=ptyxbackup
BACKUP_KEY="$HOME/.ssh/ptyxiaki-backup"
BACKUP_MAX_FILES=12
#: Two backup jobs never start closer than this (N4): the memory of completed connections is 60 s.
BACKUP_MIN_GAP=120
#: A backup job is cut this long after its start, so it stays inside the 60 s memory and the gap above.
BACKUP_MAX_LEN=60
readonly VICTIM_ONLY="192.168.56.20"
readonly STREAMS="browse monitor udp f1 f2 b1 b2"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)             req2 "$@"; TARGET="$2"; shift 2 ;;
        --duration)           req2 "$@"; DURATION="$2"; shift 2 ;;
        --seed)               req2 "$@"; SEED="$2"; shift 2 ;;
        --only)               req2 "$@"; ONLY="$2"; shift 2 ;;
        --f1-at)              req2 "$@"; F1_AT="$2"; shift 2 ;;
        --f1-len)             req2 "$@"; F1_LEN="$2"; shift 2 ;;
        --f1-users)           req2 "$@"; F1_USERS="$2"; shift 2 ;;
        --f2-at)              req2 "$@"; F2_AT="$2"; shift 2 ;;
        --f2-len)             req2 "$@"; F2_LEN="$2"; shift 2 ;;
        --f2-users)           req2 "$@"; F2_USERS="$2"; shift 2 ;;
        --crowd-think-min)    req2 "$@"; CROWD_THINK_MIN="$2"; shift 2 ;;
        --crowd-think-max)    req2 "$@"; CROWD_THINK_MAX="$2"; shift 2 ;;
        --b1-at)              req2 "$@"; B1_AT="$2"; shift 2 ;;
        --b1-files)           req2 "$@"; B1_FILES="$2"; shift 2 ;;
        --b2-at)              req2 "$@"; B2_AT="$2"; shift 2 ;;
        --b2-files)           req2 "$@"; B2_FILES="$2"; shift 2 ;;
        --monitor-ssh-every)  req2 "$@"; MONITOR_SSH_EVERY="$2"; shift 2 ;;
        --monitor-http-every) req2 "$@"; MONITOR_HTTP_EVERY="$2"; shift 2 ;;
        --dns-rate-min)       req2 "$@"; DNS_RATE_MIN="$2"; shift 2 ;;
        --dns-rate-max)       req2 "$@"; DNS_RATE_MAX="$2"; shift 2 ;;
        --dns-burst-min)      req2 "$@"; DNS_BURST_MIN="$2"; shift 2 ;;
        --dns-burst-max)      req2 "$@"; DNS_BURST_MAX="$2"; shift 2 ;;
        --ntp-min)            req2 "$@"; NTP_MIN="$2"; shift 2 ;;
        --ntp-max)            req2 "$@"; NTP_MAX="$2"; shift 2 ;;
        --proxy-src)          req2 "$@"; PROXY_SRC="$2"; shift 2 ;;
        --backup-src)         req2 "$@"; BACKUP_SRC="$2"; shift 2 ;;
        --monitor-src)        req2 "$@"; MONITOR_SRC="$2"; shift 2 ;;
        --print-plan)         PRINT_PLAN=1; shift ;;
        -h|--help)            grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option '$1' (try --help)" ;;
    esac
done

# --- checks (all before anything is sent) -------------------------------------------------------

in_pool() { [[ "$1" =~ ^192\.168\.56\.(4[1-9]|5[01])$ ]]; }
is_num() { [[ "$1" =~ ^[0-9]+([.][0-9]+)?$ ]]; }
num_le() { awk -v a="$1" -v b="$2" 'BEGIN{ exit !(a <= b) }'; }
num_in() {  # num_in FLAG VALUE LOW HIGH: a decimal number in [LOW, HIGH]
    is_num "$2" || die "$1 must be a number, got '$2'"
    awk -v v="$2" -v lo="$3" -v hi="$4" 'BEGIN{ exit !(v + 0 >= lo + 0 && v + 0 <= hi + 0) }' \
        || die "$1 must be in [$3, $4], got '$2'"
}
on() { [[ ",$ONLY," == *",$1,"* ]]; }

[[ "$TARGET" == "$VICTIM_ONLY" ]] || die "--target '$TARGET' is not the Victim $VICTIM_ONLY"
[[ "$ONLY" =~ ^[a-z0-9]+(,[a-z0-9]+)*$ ]] || die "--only must be a comma list, got '$ONLY'"
for stream in ${ONLY//,/ }; do
    [[ " $STREAMS " == *" $stream "* ]] || die "--only: unknown stream '$stream' (known: ${STREAMS// /,})"
done
require_int "--duration" "$DURATION" 1 86400
require_int "--seed" "$SEED" 0 2147483647
for pair in "--f1-at:$F1_AT" "--f2-at:$F2_AT" "--b1-at:$B1_AT" "--b2-at:$B2_AT"; do
    require_int "${pair%%:*}" "${pair#*:}" 0 86400
done
require_int "--f1-len" "$F1_LEN" 1 3600
require_int "--f2-len" "$F2_LEN" 1 3600
require_int "--f1-users" "$F1_USERS" 1 100
require_int "--f2-users" "$F2_USERS" 1 100
require_int "--b1-files" "$B1_FILES" 1 "$BACKUP_MAX_FILES"
require_int "--b2-files" "$B2_FILES" 1 "$BACKUP_MAX_FILES"
require_int "--monitor-ssh-every" "$MONITOR_SSH_EVERY" 1 3600
require_int "--monitor-http-every" "$MONITOR_HTTP_EVERY" 1 3600
require_int "--dns-burst-min" "$DNS_BURST_MIN" 0 500
require_int "--dns-burst-max" "$DNS_BURST_MAX" 0 500
require_int "--ntp-min" "$NTP_MIN" 1 3600
require_int "--ntp-max" "$NTP_MAX" 1 3600
# Bounds from the Cowork review of 2026-11-24: think 0.05-60 s, DNS 0-50 queries/s per address.
num_in "--crowd-think-min" "$CROWD_THINK_MIN" 0.05 60
num_in "--crowd-think-max" "$CROWD_THINK_MAX" 0.05 60
num_in "--dns-rate-min" "$DNS_RATE_MIN" 0 50
num_in "--dns-rate-max" "$DNS_RATE_MAX" 0 50
num_le "$CROWD_THINK_MIN" "$CROWD_THINK_MAX" || die "--crowd-think-min must be <= --crowd-think-max"
num_le "$DNS_RATE_MIN" "$DNS_RATE_MAX" || die "--dns-rate-min must be <= --dns-rate-max"
# Inside [0, 50], the minimum must still be above 0: the helper draws exponential gaps from the rate.
awk -v a="$DNS_RATE_MIN" 'BEGIN{ exit !(a > 0) }' || die "--dns-rate-min must be > 0"
(( 10#$DNS_BURST_MIN <= 10#$DNS_BURST_MAX )) || die "--dns-burst-min must be <= --dns-burst-max"
(( 10#$NTP_MIN <= 10#$NTP_MAX )) || die "--ntp-min must be <= --ntp-max"
for v in DURATION SEED F1_AT F1_LEN F1_USERS F2_AT F2_LEN F2_USERS B1_AT B1_FILES B2_AT B2_FILES \
         MONITOR_SSH_EVERY MONITOR_HTTP_EVERY DNS_BURST_MIN DNS_BURST_MAX NTP_MIN NTP_MAX; do
    printf -v "$v" '%d' "$(( 10#${!v} ))"  # canonical base 10 from here on
done

# Every event that runs must end inside the run.
if on f1; then (( F1_AT + F1_LEN <= DURATION )) || die "f1 ($F1_AT + $F1_LEN s) does not fit in --duration $DURATION"; fi
if on f2; then (( F2_AT + F2_LEN <= DURATION )) || die "f2 ($F2_AT + $F2_LEN s) does not fit in --duration $DURATION"; fi
if on b1; then (( B1_AT < DURATION )) || die "b1 at $B1_AT s does not fit in --duration $DURATION"; fi
if on b2; then (( B2_AT < DURATION )) || die "b2 at $B2_AT s does not fit in --duration $DURATION"; fi
if on b1 && on b2; then
    gap=$(( B2_AT > B1_AT ? B2_AT - B1_AT : B1_AT - B2_AT ))
    (( gap >= BACKUP_MIN_GAP )) || die "b1 and b2 start $gap s apart; they must be >= $BACKUP_MIN_GAP s apart"
fi

# The sources: the pool only, each with one role. The script checks this itself, not only the traffic agent,
# so a local run (the A2 dry runs) cannot send from .40 or from outside the pool either.
for src in "${BROWSE_SRC[@]}" "$PROXY_SRC" "$BACKUP_SRC" "$MONITOR_SRC"; do
    in_pool "$src" || die "source '$src' is not in the benign pool 192.168.56.41-.51"
done
ALL_SRC=( "${BROWSE_SRC[@]}" "$PROXY_SRC" "$BACKUP_SRC" "$MONITOR_SRC" )
[[ $(printf '%s\n' "${ALL_SRC[@]}" | sort -u | wc -l) -eq ${#ALL_SRC[@]} ]] \
    || die "--proxy-src, --backup-src and --monitor-src must be distinct and not one of ${BROWSE_SRC[0]}-.48"

# The browsing profile of each address (N3a), from the seed.
declare -A PROFILE=()
plan_lines="$("$PYTHON" "$HELPER" plan --seed "$SEED" "${BROWSE_SRC[@]}")" || die "the profile plan failed"
while read -r src profile; do
    PROFILE[$src]="${profile%$'\r'}"
done <<< "$plan_lines"
for src in "${BROWSE_SRC[@]}"; do
    [[ " light busy api crawler " == *" ${PROFILE[$src]:-none} "* ]] || die "no profile for $src in the plan"
done

if (( PRINT_PLAN )); then
    echo "target $TARGET duration $DURATION seed $SEED only $ONLY"
    for src in "${BROWSE_SRC[@]}"; do echo "browse $src ${PROFILE[$src]}"; done
    echo "monitor $MONITOR_SRC ssh-every $MONITOR_SSH_EVERY http-every $MONITOR_HTTP_EVERY"
    echo "udp ${ALL_SRC[*]} dns-rate $DNS_RATE_MIN-$DNS_RATE_MAX burst $DNS_BURST_MIN-$DNS_BURST_MAX ntp $NTP_MIN-$NTP_MAX"
    echo "f1 at $F1_AT len $F1_LEN users $F1_USERS think $CROWD_THINK_MIN-$CROWD_THINK_MAX on ${BROWSE_SRC[*]}"
    echo "f2 at $F2_AT len $F2_LEN users $F2_USERS think $CROWD_THINK_MIN-$CROWD_THINK_MAX on $PROXY_SRC"
    echo "b1 at $B1_AT files $B1_FILES from $BACKUP_SRC"
    echo "b2 at $B2_AT files $B2_FILES from $BACKUP_SRC"
    exit 0
fi

require_cmd curl
require_cmd ip
require_cmd "$PYTHON"
deadline_init
if on b1 || on b2; then
    require_cmd scp
    [[ -r "$BACKUP_KEY" ]] || die "the backup key $BACKUP_KEY is missing (docs/lab-setup.md, Phase 5D)"
fi
# Every source must be an address of this VM, or curl/ssh would fail or, worse, use .40.
local_addrs=" $(ip -4 -o addr show | awk '{ split($4, a, "/"); printf "%s ", a[1] }') "
for src in "${ALL_SRC[@]}"; do
    [[ "$local_addrs" == *" $src "* ]] || die "source $src is not configured on this VM (ip addr add $src/24 dev <host-only if>)"
done

lab_guard "$TARGET"

# --- the streams ----------------------------------------------------------------------------------
# Each stream (browse, the health check, every Python helper) and each event (f1, f2, b1, b2) is one process
# group, started with spawn; this shell is the scheduler that ends each group at its deadline (lib_deadline.sh).

WORK="$(mktemp -d)"
cleanup() { stop_groups "${PGROUPS[@]}"; rm -rf "$WORK"; }
trap 'cleanup; exit 130' INT TERM HUP
trap 'rm -rf "$WORK"' EXIT

fifo_of() { echo "$WORK/dns-$1"; }
elapsed() { now_us; echo $(( (NOW_US - T0_US) / 1000000 )); }
at_us() { echo $(( T0_US + $1 * 1000000 )); }  # at_us SEC: the time SEC s after the start

# page_load SRC URL...: one browser visit (the page and its assets), or one crawler page.
page_load() {
    local src="$1" url
    if on udp; then echo b 1<>"$(fifo_of "$src")"; fi  # the DNS burst of this page load
    shift
    for url in "$@"; do
        curl -s -o /dev/null --max-time 5 --interface "$src" "$url" \
            || warn "curl failed (exit $?) at $(date -u +%FT%T) from $src: $url"
    done
}

# think MIN MAX R: a pause from R, a $RANDOM the caller drew. It must not read $RANDOM itself: it runs inside
# $(...), a subshell that bash reseeds from the clock, so the per-user seed would be lost (A6 review, 2026-12-01).
think() {
    awk -v a="$1" -v b="$2" -v r="$3" 'BEGIN{ printf "%.2f", a + (r/32767)*(b-a) }'
}

# paused_until NOW: the end (in s from the start) of the crowd event that pauses the browsing users at NOW,
# or nothing. The light, busy and crawler users of .41-.48 pause during f1 and during f2; the API poller,
# DNS and NTP go on.
paused_until() {
    if on f1 && (( $1 >= F1_AT && $1 < F1_AT + F1_LEN )); then echo $(( F1_AT + F1_LEN )); return 0; fi
    if on f2 && (( $1 >= F2_AT && $1 < F2_AT + F2_LEN )); then echo $(( F2_AT + F2_LEN )); return 0; fi
    return 0
}

# browse_user SRC KIND THINK_MIN THINK_MAX FROM UNTIL PAUSE SEED
# KIND page: /lab/ and its assets; crawl: the next of the 200 pages. PAUSE 1: idle during f1 and f2.
browse_user() {
    local src="$1" kind="$2" tmin="$3" tmax="$4" from="$5" until="$6" pause="$7" page=0 now asset resume r
    RANDOM="$8"
    local base="http://$TARGET/lab/"
    while :; do
        now=$(elapsed)
        (( now < until )) || break
        if (( now < from )); then sleep_until "$(at_us "$from")"; continue; fi
        if (( pause )); then
            resume=$(paused_until "$now")
            if [[ -n "$resume" ]]; then sleep_until "$(at_us "$resume")"; continue; fi
        fi
        if [[ "$kind" == crawl ]]; then
            page=$(( page % CRAWL_PAGES + 1 ))
            page_load "$src" "$(printf '%spages/p%03d.html' "$base" "$page")"
        else
            local urls=()
            for asset in "${WEB_ASSETS[@]}"; do urls+=( "${base}${asset}" ); done
            page_load "$src" "${urls[@]}"
        fi
        r=$RANDOM  # drawn here, in the user's own shell, where RANDOM was seeded
        sleep "$(think "$tmin" "$tmax" "$r")"
    done
}

# users SRC N KIND THINK_MIN THINK_MAX FROM UNTIL PAUSE SEED: N browse_user jobs, in the caller's group.
users() {
    local u
    for (( u = 0; u < $2; u++ )); do
        browse_user "$1" "$3" "$4" "$5" "$6" "$7" "$8" $(( ($9 + u) % 32768 )) &
    done
}

octet() { echo "${1##*.}"; }

# browse: the light, busy and crawler profiles; the API poller is a helper of its own (started below).
browse_stream() {
    local src seed
    for src in "${BROWSE_SRC[@]}"; do
        seed=$(( (SEED + 100 * $(octet "$src")) % 32768 ))
        case "${PROFILE[$src]}" in
            light)   users "$src" "$LIGHT_USERS" page "$LIGHT_THINK_MIN" "$LIGHT_THINK_MAX" 0 "$DURATION" 1 "$seed" ;;
            busy)    users "$src" "$BUSY_USERS" page "$BUSY_THINK_MIN" "$BUSY_THINK_MAX" 0 "$DURATION" 1 "$seed" ;;
            crawler) users "$src" 1 crawl "$CRAWL_THINK_MIN" "$CRAWL_THINK_MAX" 0 "$DURATION" 1 "$seed" ;;
            api)     ;;
            *) die "no profile for $src" ;;
        esac
        info "browse: $src ${PROFILE[$src]}"
    done
    wait
}

# monitor: the HTTP health check (the TCP check on 22 is a helper of its own, started below).
monitor_http() {
    local k=0 at now
    while :; do
        at=$(( k * MONITOR_HTTP_EVERY ))
        (( at < DURATION )) || break
        now=$(elapsed)
        if (( at > now )); then sleep_until "$(at_us "$at")"; fi
        curl -s -o /dev/null --max-time 5 --interface "$MONITOR_SRC" "http://$TARGET/lab/health.txt" \
            || warn "health check failed (exit $?) at $(date -u +%FT%T)"
        k=$(( k + 1 ))
    done
}

# f1 and f2: the crowds, from their start; the scheduler ends them at their end.
f1_event() {
    local src
    sleep_until "$(at_us "$F1_AT")"
    stamp "f1 start ($F1_USERS users on each of ${#BROWSE_SRC[@]} addresses)"
    for src in "${BROWSE_SRC[@]}"; do
        users "$src" "$F1_USERS" page "$CROWD_THINK_MIN" "$CROWD_THINK_MAX" "$F1_AT" $(( F1_AT + F1_LEN )) 0 \
            $(( (SEED + 7 * $(octet "$src")) % 32768 ))
    done
    wait
}
f2_event() {
    sleep_until "$(at_us "$F2_AT")"
    stamp "f2 start ($F2_USERS users on $PROXY_SRC)"
    users "$PROXY_SRC" "$F2_USERS" page "$CROWD_THINK_MIN" "$CROWD_THINK_MAX" "$F2_AT" $(( F2_AT + F2_LEN )) 0 \
        $(( (SEED + 49) % 32768 ))
    wait
}

# b1 and b2: the backup jobs, one scp per file; the scheduler cuts a job still copying at its deadline.
backup_job() {  # backup_job NAME AT FILES
    local name="$1" at="$2" files="$3" i file
    sleep_until "$(at_us "$at")"
    stamp "$name start ($files files from $BACKUP_SRC)"
    for (( i = 1; i <= files; i++ )); do
        file="$(printf 'backup-%02d.bin' "$i")"
        scp -q -o BatchMode=yes -o ConnectTimeout=10 -o BindAddress="$BACKUP_SRC" -i "$BACKUP_KEY" \
            "$BACKUP_USER@$TARGET:$file" "$WORK/$file" || warn "$name: scp of $file failed (exit $?)"
        rm -f "$WORK/$file"
    done
    stamp "$name end"
}
backup_deadline() {  # backup_deadline AT: BACKUP_MAX_LEN s after AT, and never after the run
    local end=$(( $1 + BACKUP_MAX_LEN ))
    echo $(( end < DURATION ? end : DURATION ))
}

info "realistic benign: ${DURATION}s toward $TARGET (seed $SEED, streams $ONLY)"
now_us
T0_US=$NOW_US
stamp_us "$T0_US" "start"

# The groups: a Python helper is stopped with TERM (it prints its summary), a bash loop with KILL.
DEADLINES=()  # "DUE_US NAME PGID KIND"; KIND event: ends at its deadline; backup: ends by itself or is cut
if on udp; then  # one helper per pool address, for the whole run
    for src in "${ALL_SRC[@]}"; do
        mkfifo "$(fifo_of "$src")"
        spawn term "$PYTHON" "$HELPER" udp --src "$src" --target "$TARGET" --duration "$DURATION" \
            --seed $(( SEED + $(octet "$src") )) --dns-rate-min "$DNS_RATE_MIN" --dns-rate-max "$DNS_RATE_MAX" \
            --burst-min "$DNS_BURST_MIN" --burst-max "$DNS_BURST_MAX" --ntp-min "$NTP_MIN" --ntp-max "$NTP_MAX" \
            --burst-fifo "$(fifo_of "$src")"
    done
fi
if on browse; then
    spawn kill browse_stream
    for src in "${BROWSE_SRC[@]}"; do
        if [[ "${PROFILE[$src]}" == api ]]; then
            spawn term "$PYTHON" "$HELPER" api --src "$src" --target "$TARGET" \
                --duration "$DURATION" --every "$API_EVERY" --path /lab/data.json
        fi
    done
fi
if on monitor; then
    spawn term "$PYTHON" "$HELPER" tcpcheck --src "$MONITOR_SRC" --target "$TARGET" --port 22 \
        --duration "$DURATION" --every "$MONITOR_SSH_EVERY"
    spawn kill monitor_http
fi
if on f1; then spawn kill f1_event; DEADLINES+=( "$(at_us $(( F1_AT + F1_LEN ))) f1 $SPAWNED event" ); fi
if on f2; then spawn kill f2_event; DEADLINES+=( "$(at_us $(( F2_AT + F2_LEN ))) f2 $SPAWNED event" ); fi
if on b1; then
    spawn kill backup_job b1 "$B1_AT" "$B1_FILES"
    DEADLINES+=( "$(at_us "$(backup_deadline "$B1_AT")") b1 $SPAWNED backup" )
fi
if on b2; then
    spawn kill backup_job b2 "$B2_AT" "$B2_FILES"
    DEADLINES+=( "$(at_us "$(backup_deadline "$B2_AT")") b2 $SPAWNED backup" )
fi

# The scheduler: every deadline in time order, then the end of the run.
if (( ${#DEADLINES[@]} )); then
    mapfile -t DEADLINES < <(printf '%s\n' "${DEADLINES[@]}" | sort -n -k1,1)
fi
for line in "${DEADLINES[@]}"; do
    read -r due name pg kind <<< "$line"
    sleep_until "$due"
    if [[ "$kind" == backup ]]; then
        group_alive "$pg" || continue  # it finished and logged its own end
        stop_groups "$pg"
        log_end "$name" "$name end" "$due" "cut at its deadline"
        warn "warning: $name was cut at its deadline before every file was copied"
    else
        stop_groups "$pg"
        log_end "$name" "$name end" "$due"
    fi
done
RUN_DUE=$(at_us "$DURATION")
sleep_until "$RUN_DUE"
stop_groups "${PGROUPS[@]}"
wait || true
trap - INT TERM HUP
log_end run done "$RUN_DUE"
info "done. Capture is on the Defender; see scripts/attacks/capture.sh."
