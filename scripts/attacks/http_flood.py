#!/usr/bin/env python3
"""HTTP GET flood generator for lab threshold calibration (Phase 2C.1).

Standard library only. It is invoked by http_flood.sh, which runs the lab
safety guard (lab_guard in common.sh) first; the shell wrapper is the intended
entry point. This file repeats a light target-address check - lab segment
192.168.56.0/24 only - as defence in depth, and refuses anything else, so it
cannot be pointed at a real host even if run on its own.

The flood is bounded two independent ways, like the hping3 floods:
  * a wall-clock deadline (--duration), and
  * a hard request ceiling (--max-requests, default rate*duration).
Whichever is reached first stops every worker, so a run can never race away.
--rate is the aggregate request rate across all workers; each worker paces
itself to rate/workers requests per second. No spoofing: the requests come
from this host's real source IP, so the detector sees one client.
"""

import argparse
import http.client
import sys
import threading
import time

LAB_SUBNET_PREFIX = "192.168.56."


def parse_args():
    p = argparse.ArgumentParser(description="lab HTTP GET flood (calibration)")
    p.add_argument("--target", default="192.168.56.20", help="lab Victim IP")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--path", default="/lab/", help="request path")
    p.add_argument("--rate", type=int, default=200, help="aggregate requests/s")
    p.add_argument("--duration", type=int, default=30, help="seconds to run")
    p.add_argument("--workers", type=int, default=8, help="concurrent workers")
    p.add_argument("--keepalive", choices=["on", "off"], default="on",
                   help="reuse the TCP connection (on) or one per request (off)")
    p.add_argument("--max-requests", type=int, default=0,
                   help="hard ceiling; 0 means rate*duration")
    return p.parse_args()


def validate(args):
    if not args.target.startswith(LAB_SUBNET_PREFIX):
        sys.exit(f"refusing: target '{args.target}' is not on the lab segment "
                 f"{LAB_SUBNET_PREFIX}0/24.")
    if not 1 <= args.rate <= 100000:
        sys.exit(f"refusing: --rate must be 1..100000, got {args.rate}")
    if args.duration < 1:
        sys.exit(f"refusing: --duration must be >= 1, got {args.duration}")
    if not 1 <= args.workers <= 100:
        sys.exit(f"refusing: --workers must be 1..100, got {args.workers}")
    if not 1 <= args.port <= 65535:
        sys.exit(f"refusing: --port must be 1..65535, got {args.port}")
    if args.max_requests < 0:
        sys.exit(f"refusing: --max-requests must be >= 0 (0 = rate*duration), "
                 f"got {args.max_requests}")


def worker(args, deadline, interval, state, lock, max_requests):
    conn = None
    conn_header = "keep-alive" if args.keepalive == "on" else "close"
    next_send = time.monotonic()
    while True:
        if time.monotonic() >= deadline:
            break
        with lock:
            if state["sent"] >= max_requests:
                break
            state["sent"] += 1
        try:
            if conn is None:
                conn = http.client.HTTPConnection(args.target, args.port, timeout=5)
            conn.request("GET", args.path, headers={"Connection": conn_header})
            resp = conn.getresponse()
            resp.read()
            with lock:
                if 200 <= resp.status < 300:
                    state["ok"] += 1
                else:
                    state["non2xx"] += 1
            if args.keepalive == "off":
                conn.close()
                conn = None
        except Exception:
            with lock:
                state["errors"] += 1
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            conn = None
        # Pace this worker to rate/workers req/s.
        next_send += interval
        sleep = next_send - time.monotonic()
        if sleep > 0:
            time.sleep(sleep)
        else:
            next_send = time.monotonic()
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def main():
    args = parse_args()
    validate(args)
    max_requests = args.max_requests or args.rate * args.duration
    interval = args.workers / args.rate  # seconds between a worker's requests
    state = {"sent": 0, "ok": 0, "non2xx": 0, "errors": 0}
    lock = threading.Lock()
    start = time.monotonic()
    deadline = start + args.duration

    print(f"HTTP flood: http://{args.target}:{args.port}{args.path} "
          f"~{args.rate} req/s for {args.duration}s, {args.workers} workers, "
          f"keepalive {args.keepalive} (<= {max_requests} requests)",
          file=sys.stderr)

    threads = [threading.Thread(target=worker,
                                args=(args, deadline, interval, state, lock, max_requests))
               for _ in range(args.workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    elapsed = time.monotonic() - start
    rate = state["sent"] / elapsed if elapsed > 0 else 0.0
    print(f"done: sent={state['sent']} ok={state['ok']} "
          f"non2xx={state['non2xx']} errors={state['errors']} "
          f"elapsed={elapsed:.1f}s effective={rate:.0f} req/s", file=sys.stderr)


if __name__ == "__main__":
    main()
