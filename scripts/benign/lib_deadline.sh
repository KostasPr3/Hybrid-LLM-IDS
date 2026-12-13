#!/usr/bin/env bash
# Hard deadlines for realistic.sh (Phase 5D, amendment of 2026-11-26).
#
# In the combined dry run of 2026-11-25 the client was overloaded (load average 29.6 on 2 vCPU) and F2,
# set to 60 s, ended 6.7 minutes late. With these functions every stream and every event runs in a
# process group of its own, and the scheduler (the shell that sources this file) ends each group at its
# deadline: KILL to the whole group, or TERM and KILL after DEADLINE_GRACE_US for a Python helper (it prints
# its summary on TERM). The traffic runs at nice DEADLINE_NICE, the scheduler at the normal priority, so the
# scheduler still gets the CPU under load.
# Every end is logged with its deadline and its delay; a delay above 2 s is also a warning.
#
# Sourced after scripts/attacks/common.sh (info, warn). Needs bash 5 (EPOCHREALTIME); no date(1).
# Times are integer microseconds since the epoch (EPOCHREALTIME without its decimal point).

readonly DEADLINE_LATE_WARN_US=2000000  # a deadline missed by more than 2 s is a warning
readonly DEADLINE_GRACE_US=1000000      # after TERM, the group has 1 s before KILL
readonly DEADLINE_NICE=10
PGROUPS=()   # the process groups started by spawn; the leader's pid is the group id
SPAWNED=""   # the group id of the last spawn
RENICE=""    # set by deadline_init when renice exists

# deadline_init: check the shell, and find renice (the traffic runs at the normal priority without it).
deadline_init() {
    [[ -n "${EPOCHREALTIME:-}" ]] || die "bash 5 or newer is needed (EPOCHREALTIME)"
    if command -v renice >/dev/null 2>&1; then
        RENICE=renice
    else
        warn "renice not found: the traffic runs at the scheduler's priority, so deadlines may slip under load"
    fi
}

# now_us: the time now, in NOW_US.
now_us() { NOW_US=${EPOCHREALTIME/[.,]/}; }

# fmt_us US: the UTC time US as 2026-11-25T19:26:29.928Z (milliseconds truncated, as GNU date's %3N).
# Bash's own printf formats the seconds and the milliseconds are cut from US, so no date(1) is involved:
# uutils date 0.8.0 (Ubuntu 26.04) ignores the width of %3N and prints nine digits. TZ=UTC0 applies to this
# printf only.
fmt_us() { TZ=UTC0 printf '%(%FT%T)T.%sZ\n' "${1:0:${#1}-6}" "${1: -6:3}"; }

# stamp_us US MESSAGE...: a log line with the time US, taken when the moment happened, not when it is printed.
stamp_us() { local us="$1"; shift; info "$(fmt_us "$us") $*"; }

# stamp MESSAGE...: a log line with the time now.
stamp() { now_us; stamp_us "$NOW_US" "$@"; }

# sleep_until US: sleep until the time US; return at once if it has passed.
sleep_until() {
    local left
    now_us
    left=$(( $1 - NOW_US ))
    (( left > 0 )) || return 0
    printf -v left '%d.%06d' $(( left / 1000000 )) $(( left % 1000000 ))
    sleep "$left"
}

# spawn term|kill CMD [ARG...]: run CMD (a function or a program) in the background, in a process group of
# its own, at nice DEADLINE_NICE, stdin /dev/null. Its children stay in that group. The group id goes to
# SPAWNED and PGROUPS. How stop_groups ends the group:
#   term  TERM, then KILL after the grace: for one Python helper, which prints its summary on TERM;
#   kill  KILL at once: for bash loops with curl, scp and sleep, which have nothing to save. Bash reports
#         every child that a TERM kills ("Terminated ..."), which would fill the log; a KILL leaves no shell
#         alive to report.
# Job control is on only for the fork, so Ctrl+C still reaches this shell and its trap.
declare -A PGROUP_STOP=()
spawn() {
    local how="$1"
    shift
    [[ "$how" == term || "$how" == kill ]] || die "spawn: '$how' is not term or kill"
    set -m
    {
        set +m
        if [[ -n "$RENICE" ]]; then "$RENICE" -n "$DEADLINE_NICE" -p "$BASHPID" >/dev/null 2>&1 || true; fi
        "$@"
    } </dev/null &
    SPAWNED=$!
    set +m
    disown "$SPAWNED"  # tracked by its group (group_alive), not as a job: no "Killed" report from this shell
    PGROUPS+=( "$SPAWNED" )
    PGROUP_STOP[$SPAWNED]=$how
}

# group_alive PGID: true while any process of the group is left.
group_alive() { kill -0 -- "-$1" 2>/dev/null; }

# stop_groups PGID...: end every group as spawn set (TERM or KILL), and wait until each is gone; a TERM group
# still there after the grace gets KILL, with a warning.
stop_groups() {
    local pg left=() end
    for pg in "$@"; do
        if [[ "${PGROUP_STOP[$pg]:-term}" == kill ]]; then
            if kill -KILL -- "-$pg" 2>/dev/null; then left+=( "$pg" ); fi
        elif kill -TERM -- "-$pg" 2>/dev/null; then
            left+=( "$pg" )
        fi
    done
    (( ${#left[@]} )) || return 0
    now_us
    end=$(( NOW_US + DEADLINE_GRACE_US ))
    while :; do
        local still=()
        for pg in "${left[@]}"; do
            if group_alive "$pg"; then still+=( "$pg" ); fi
        done
        left=( "${still[@]}" )
        (( ${#left[@]} )) || return 0
        now_us
        (( NOW_US < end )) || break
        sleep 0.05
    done
    for pg in "${left[@]}"; do
        [[ "${PGROUP_STOP[$pg]:-term}" == kill ]] || warn "process group $pg did not stop on TERM: KILL"
        kill -KILL -- "-$pg" 2>/dev/null || true
    done
}

# log_end NAME LABEL DUE_US [NOTE]: log LABEL with the real time, the deadline DUE_US and the delay after
# it. A delay above 2 s is also a warning.
log_end() {
    local name="$1" label="$2" due="$3" note="${4:-}" late late_s
    now_us
    late=$(( NOW_US - due ))
    (( late > 0 )) || late=0
    printf -v late_s '%d.%02d' $(( late / 1000000 )) $(( late % 1000000 / 10000 ))
    stamp_us "$NOW_US" "$label (deadline $(fmt_us "$due"), $late_s s after it${note:+; $note})"
    if (( late > DEADLINE_LATE_WARN_US )); then
        warn "warning: $name ended $late_s s after its deadline $(fmt_us "$due"), more than 2 s"
    fi
}
