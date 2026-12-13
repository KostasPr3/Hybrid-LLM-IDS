#!/usr/bin/env python3
"""Phase 4A H10: technical check of the heavier benign part K, after the eval-03 capture.

    python scripts/hybrid/feasibility_k.py ~/captures/eval-03.jsonl ~/captures/eval-03.manifest.jsonl \
        [--part K] [--client 192.168.56.40]

Runs right after the eval-03 capture and before any detector (spec H10,
amendment of 30/10/2026, which replaced the separate feasibility capture). It
reads the extractor JSONL and the orchestrator's manifest, keeps only the
client's windows whose middle falls in part K (the labeller's rule,
`part_for_record`), and checks them against the criteria of the eval-03
proposal (section 4):

- web: the highest `http_requests / window_seconds` should be in [55, 71]:
  near the busy profile of the calibration (71), never over it, so well under
  the http_flood threshold of 78;
- SSH: the highest `recent_completed_conns_per_port["22"]` must be <= 7 (one
  run of benign_ssh with 5 wrong passwords), under the ssh_bruteforce
  threshold of 9.

It prints the distribution and the verdict. A web peak outside [55, 71] is a
finding to report, not a reason to capture again: only a technical failure
(curl timeouts, swap, non-200, kernel drops, an orchestrator error) is, and
those are read on the machines (runbook `experiments/hybrid/a4-feasibility-runbook.md`);
they are not in the JSONL. Exit codes: 0 pass, 1 fail, 2 bad input.
"""

import argparse
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))

from ptyxiaki.detect.hybrid.zones import ZONE_VALUES  # noqa: E402
from ptyxiaki.eval.label import LabelError, load_parts, part_for_record  # noqa: E402

WEB_MIN, WEB_MAX = 55.0, 71.0
SSH_MAX = 7


def nearest_rank(values, q):
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, int(round(q / 100 * len(ordered))) - 1))]


def check(records, client, parts, part):
    """(lines, passed) for the client's windows in `part`."""
    windows = [r for r in records if r.get("src_ip") == client and part_for_record(r, parts) == part]
    if not windows:
        return [f"no window of {client} in part {part}"], False
    web = [ZONE_VALUES["http_flood"](r) for r in windows]
    ssh = [ZONE_VALUES["ssh_bruteforce"](r) for r in windows]
    web_ok = WEB_MIN <= max(web) <= WEB_MAX
    ssh_ok = max(ssh) <= SSH_MAX
    lines = [
        f"windows of {client} in part {part}: {len(windows)}",
        f"web req/s: p50 {nearest_rank(web, 50):.1f}, p90 {nearest_rank(web, 90):.1f}, p99 {nearest_rank(web, 99):.1f}, "
        f"max {max(web):.1f} (want {WEB_MIN:g}-{WEB_MAX:g}): {'ok' if web_ok else 'FAIL'}",
        f"web windows >= 45 (ESCALATE band): {sum(v >= 45 for v in web)}, > 71: {sum(v > WEB_MAX for v in web)}, "
        f">= 78 (rule fires): {sum(v >= 78 for v in web)}",
        f"completed_22: max {max(ssh):g} (want <= {SSH_MAX}): {'ok' if ssh_ok else 'FAIL'}; "
        f"windows >= 3: {sum(v >= 3 for v in ssh)}, >= 9: {sum(v >= 9 for v in ssh)}",
    ]
    if not web_ok:
        lines.append("-> web peak outside the target: keep the capture and report it (H10, 30/10); "
                     "capture again only for a technical failure")
    if not ssh_ok:
        lines.append("-> completed_22 over 7 should not happen: stop and ask before any detector")
    return lines, web_ok and ssh_ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("records", help="extractor JSONL of the eval-03 capture")
    parser.add_argument("manifest", help="the orchestrator's manifest, with the part lines")
    parser.add_argument("--part", default="K")
    parser.add_argument("--client", default="192.168.56.40")
    args = parser.parse_args(argv)
    try:
        with open(args.records, encoding="utf-8") as handle:
            records = [json.loads(line) for line in handle if line.strip()]
        parts = load_parts(args.manifest)
        if args.part not in {p.name for p in parts}:
            raise LabelError(f"{args.manifest}: no part {args.part!r} (parts: {[p.name for p in parts]})")
        lines, passed = check(records, args.client, parts, args.part)
    except (OSError, ValueError, LabelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    print("verdict:", "PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
