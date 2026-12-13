#!/usr/bin/env bash
# Shared browser-like web traffic core (Phase 2D, spec R2, minor item 4).
#
# Both scripts/attacks/benign_web.sh (the calibration presets) and
# scripts/benign/background.sh (the continuous evaluation mix) source this file
# and call `web_run`, so the "several browsers fetch the page and its assets
# with random think times" logic lives in exactly one place. Sourcing requires
# common.sh to be sourced first (for `info`).
#
# This file is sourced, not executed: it defines functions and sets WEB_ASSETS,
# but runs nothing on its own.

# The committed test site (scripts/victim/site): the page plus its assets, so
# one visit is a browser-like burst of requests.
WEB_ASSETS=( "" "style.css" "app.js" \
             "img/tile1.svg" "img/tile2.svg" "img/tile3.svg" "img/tile4.svg" \
             "img/tile5.svg" "img/tile6.svg" "img/tile7.svg" "img/tile8.svg" )

# web_run TARGET PORT URLPATH USERS DURATION THINK_MIN THINK_MAX
#
# Spawns USERS browsers that each fetch the page and its assets, wait a random
# think time in [THINK_MIN, THINK_MAX], and repeat for DURATION seconds, then
# waits for them. An INT/TERM kills the browsers started so far. The think time
# draws on $RANDOM, so a caller that sets RANDOM to a fixed seed before calling
# gets a reproducible sequence.
web_run() {
    local target="$1" port="$2" urlpath="$3" users="$4" duration="$5" think_min="$6" think_max="$7"

    local base="http://$target:$port$urlpath"
    [[ "$base" == */ ]] || base="$base/"
    info "web: $users users on $base for ${duration}s, think ${think_min}-${think_max}s"

    local one_user
    one_user() {
        local end=$(( SECONDS + duration )) asset think
        while (( SECONDS < end )); do
            for asset in "${WEB_ASSETS[@]}"; do
                # A failure (28 = the 5 s timeout) goes to stderr with its UTC time, for the
                # technical check after the eval-03 capture (spec H10, 30/10/2026).
                curl -s -o /dev/null --max-time 5 "${base}${asset}" \
                    || warn "curl failed (exit $?) at $(date -u +%FT%T): ${base}${asset}"
            done
            think=$(awk -v a="$think_min" -v b="$think_max" -v r="$RANDOM" \
                        'BEGIN{ printf "%.2f", a + (r/32767)*(b-a) }')
            sleep "$think"
        done
    }

    local -a pids=()
    trap 'kill "${pids[@]}" 2>/dev/null || true' INT TERM
    local u
    for (( u = 0; u < users; u++ )); do
        one_user &
        pids+=( "$!" )
    done
    wait
    trap - INT TERM
}
