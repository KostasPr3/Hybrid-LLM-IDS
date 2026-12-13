# Phase 5B: the IP-to-MAC check and a forged source that shares the window with the real host

Status: **closed as a documentation phase (2026-11-19).** This spec started as a draft for a live
IP-spoofing experiment (Cowork brief of 2026-11-19, first draft 5ba9d8d). The same day, the user decided
that the supervisor does not want spoofing experiments, so the phase has **no live run, no traffic script and
no code change**. The only work is a read-only check of the existing captures and logs. The gap it concerns
is recorded as known issue **K35**, with fix S2-B as a proposal (section 4).

Numbering: K35 follows K34 of the 4A spec. That series runs K1-K10 (3A), K11 (3B), K12-K34 (4A). The 4B
spec has its own list, K1-K13.

## 1. The gap (found 2026-11-19 by an offline replay)

Phase 2B.1 R3 decides a block from the MACs seen for the alert's source in the window:

- one MAC that is not the bound one: refuse, `ipmac_mismatch`;
- several MACs, the bound MAC among them: **block**, `verified`, `ipmac_multiple_seen: true`. This rule came
  from the 2B.1 `/code-review`. It stops an attacker that adds one forged frame per window to its real flood;
- several MACs, none bound: refuse, `ipmac_multiple`.

Take an attacker that forges the source of a host that is **active at the same time**. The real host's
own packets then put the bound MAC into the same window. With a forged SYN flood that happens by itself: the
Victim answers each forged SYN with a SYN-ACK to the real host, and the real host answers with a RST from its
own MAC. The window then holds both MACs, and the firewall blocks the innocent host as `verified`.

**Scratch replay (2026-11-19, not committed).** The replay used the helpers of `tests/test_ipmac.py` and ran
the detector with `--mitigate dry-run`, static bindings for .40 and .10, and `--cooldown 0`. The PCAP held a
4 s forged SYN flood with source .40 from MAC A, at 300 pps toward .20:80.

| what the real .40 (MAC B) sends in the flood | result for .40 |
|---|---|
| nothing | `block_refused`, `ipmac_mismatch`, `blocks_applied: 0` |
| a RST for every forged SYN | `block_applied`, `ipmac: verified`, `ipmac_multiple_seen: true` |
| one RST per 100 forged SYNs | blocked as `verified` as well |

The replay tests of 2B.1 pass because, in their PCAPs, the innocent host is silent during the forged flood.

## 2. Read-only check: does the gap appear in the existing data? (2026-11-19)

Inputs: `data/evaluation/eval-{01,02,03}.labelled.jsonl` (`src_macs` of every record), the A7 live run
(`experiments/hybrid/a7/mitigation.jsonl`, `run_log.txt`), and, for completeness, the two B3 replays of the
A7 PCAP (`experiments/dashboard/b3*/mitigation.jsonl`).

| input | result |
|---|---|
| eval-01 (1021 windows), eval-02 (1015), eval-03 (1125) | **0 windows with more than one MAC for a source**; 0 windows without a MAC. Each lab address has exactly one MAC in all three captures: .10 `08:00:27:fc:32:05`, .20 `08:00:27:7a:19:94`, .30 `08:00:27:0b:dd:87`, .40 `08:00:27:b7:b5:7f`. |
| A7, `mitigation.jsonl` | 17 events (6 `block_applied`, 11 `block_refreshed`): 10 for .10, 7 for .40. Every event has exactly one MAC and `ipmac: verified`; none has `ipmac_multiple_seen`. **The 7 events of .40** (4 applied, 3 refreshed, all HTTP_FLOOD) carry only .40's own MAC `08:00:27:b7:b5:7f`. `run_log.txt`: `blocks_refused_ipmac: 0`, `ipmac_bindings: 4`, `ipmac_conflicts: 0`. `mitigation_rules.jsonl` is empty. |
| B3 attempt 1 and 2 | No event has more than one MAC or `ipmac_multiple_seen`. The events with no MAC have `ipmac: null` (not a block decision of the IP-to-MAC check). |

**Conclusion.** The gap does not appear in any capture or live run of the thesis. No traffic was forged in
them, so no block of .40 depended on the multi-MAC rule. The A7 blocks of .40 are what the A7 note already says:
the hybrid's false positives on the real client, from its own MAC. No published number depends on K35
(the 3B, 4A dev, 4A eval-03 and 5A summaries, and T8 of A7).

## 3. Known issue K35

**K35: a forged source is blocked as `verified` when the real host speaks in the same window.** When an
attacker forges the source of a lab host that is active, the alert window holds the bound MAC (the real
host's traffic, or its RSTs to the Victim's SYN-ACKs) next to the attacker's MAC. The 2B.1 multi-MAC rule then
blocks the innocent host. The IP-to-MAC check protects a host against a forged flood **only while that host is
silent**. It holds with a static binding (`--mac-bindings`, as in the replay) and with a learned one alike.
The gap is shown by a scratch replay only (section 1). It is absent from every capture of the thesis (section 2).
Not fixed (user decision of 2026-11-19); the proposed fix is S2-B below.

## 4. Proposal S2-B (not implemented)

Detection stays per IP: records, `features`, the rules, the LLM, the hybrid and the ML models are unchanged.

- When a window has more than one MAC for a source, the extractor also writes top-level identity metadata
  `src_mac_features`, outside `features` like `src_macs`. It is `{mac: the window features computed on that
  MAC's packets only}`. Single-MAC windows, which are every window of the thesis data, are unchanged.
- For a multi-MAC alert, the firewall re-runs **the rule of the alert's class** on the bound MAC's entry. If
  the rule fires, the block goes ahead as `verified` with `ipmac_multiple_seen: true`, as today. If not, the
  block is refused as `ipmac_mismatch`, with `observed_mac` the MAC whose entry fires (or `null`) and
  `bound_mac` the bound MAC.
- Only `port_scan`, `syn_flood`, `udp_flood` and `icmp_flood` are re-checked: their features are window-only,
  and they are the attacks whose source can be forged without a handshake. `http_flood` and `ssh_bruteforce`
  need a completed TCP handshake and keep today's rule.
- Expected effect: the forged-source case is refused, because the bound MAC carries only RSTs and background
  traffic. The 2B.1 escape (real flood plus one forged frame per window) is still blocked, because the bound
  MAC carries the flood. With 0 multi-MAC windows in eval-01/02/03, no reported number would change.
- What it would need: a test that fails before the fix (the replay of section 1 with the client's RSTs), the
  2B.1 replay tests still green, the golden files and every summary identical, and a `/code-review`.

Rejected alternative (S2-C): refuse every multi-MAC alert with a non-bound MAC for a statically bound IP.
It is simpler, but it reopens the 2B.1 escape: a statically bound attacker adds one forged frame per window and
becomes unblockable.

## 5. For the thesis

The thesis can state K35 in the IP-to-MAC section (limits), next to the two 2B.1 limits (trust on first use,
per-packet MAC spoofing). The live check of 2B.1 stays as it is. The case is not tested live, by the user's
decision, so the thesis must not claim that the check protects an active host from a forged flood.
