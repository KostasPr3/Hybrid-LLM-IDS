# Phase 2B.1 spec: IP-to-MAC consistency check before a block

Status: accepted (live acceptance passed 2026-09-30 on a5587de, `experiments/mitigation-acceptance-2026-09-28.md` section "Phase 2B.1") · Author: planning session (Cowork) · Date: 2026-09-30
Branch: `phase-2b1-ipmac` from `main` (`b09501f`). Scope: detector records + mitigation guard + tests.
Do NOT change the Victim agent. Do NOT start Phase 2C.

## 1. Why

Phase 2B blocks by **source IP**. On a LAN the source IP is easy to forge, so an attacker who forges
the address of an innocent, non-protected host (say `192.168.56.40`) gets that host blocked for 300 s.
Protected hosts (.1, .20, .30) are already safe (never-block, checked on the Defender and in the agent).
This phase closes the gap for everyone else.

The Defender sits on the same L2 segment and sees Ethernet frames, so for every packet it knows the
**source MAC** as well as the source IP. A forged IP arrives with the attacker's own MAC. If the
Defender knows which MAC really belongs to that IP, it can see the mismatch and **refuse the block**.
Design rule: when in doubt about who the sender is, we prefer *not* blocking an innocent host over
blocking fast. Refusals are reported, never silent.

## 2. Requirements

**R1 — records carry the source MACs.** The extractor adds a top-level field to every record:
`"src_macs": [...]` = sorted list of the distinct Ethernet source MACs (lowercase, `aa:bb:cc:dd:ee:ff`)
seen for that `src_ip` in that window. Empty list when the packets have no Ethernet layer (raw-IP
PCAPs, old JSONL input). It is identity metadata, not a feature: keep it out of `features` so the
feature schema and the LLM prompt stay unchanged. `Alert` gets a `src_macs` field copied from the record.
Old JSONL without the field must still load (treat as `[]`).

**R2 — the Defender keeps an IP→MAC binding table** (new module, e.g. `mitigate/ipmac.py`). Sources:
1. **Static file** `--mac-bindings PATH` (JSON `{ "192.168.56.20": "08:00:27:7a:19:94", ... }`), optional.
2. **ARP on the wire:** sender IP → sender MAC of every ARP request and reply the capture sees
   (the extractor currently drops non-IP packets; route ARP to the binding table instead of dropping it).
3. **Quiet traffic:** a record with exactly one MAC and **no alert** in that window binds its `src_ip`
   to that MAC, **committed only when the same IP's next record is quiet too** (revised
   2026-09-30 after `/code-review`). Windows sit on fixed boundaries, so a flood that starts
   late in a window leaves a short first window where no rule fires; committed at once, it
   would bind a forged source IP to the attacker's MAC and make the rest of the flood
   `verified`. A candidate whose next record alerts is dropped.
- **First binding wins.** A later source that disagrees never overwrites; it marks the IP **conflicted**,
  increments `ipmac_conflicts`, and logs a WARNING with both MACs.
- A static binding always wins over learned ones; a learned value that disagrees with it is a conflict.

**R3 — the check, inside `Firewall.block()`**, after the existing never-block check (that one stays first):

| Situation | Outcome | `error` / `ipmac` in the event |
|---|---|---|
| `alert.src_macs` has more than one MAC, the bound MAC among them | block | `ipmac: "verified"` + `ipmac_multiple_seen: true` |
| `alert.src_macs` has more than one MAC, none of them bound | refuse | `ipmac_multiple` |
| binding exists and the (single) alert MAC differs | refuse | `ipmac_mismatch` (+ `observed_mac`, `bound_mac`) |
| binding exists and matches | block | `ipmac: "verified"` |
| no binding, or `src_macs` empty | policy below | `ipmac: "unverified"` |

The bound MAC is the static one if there is one, else the first learned one.
**A conflict alone never refuses a block** (revised 2026-09-30, before review). The first
draft refused every block of a conflicted IP, even with the right MAC. That let the attacker
make its own IP unblockable: one forged frame with its IP and a fake MAC marks the IP
conflicted, then it floods from its real IP and MAC. A conflict is still counted
(`ipmac_conflicts`) and logged at WARNING, and any event whose IP is conflicted carries
`"ipmac_conflict_seen": true`; the bound MAC decides as in the table.

**Several MACs that include the bound one are blocked** (revised 2026-09-30 after
`/code-review`). Refusing every multi-MAC alert let an attacker keep its real flood unblockable
with one forged frame per window (its own IP, a fake MAC). An attacker able to put the bound
MAC on the wire could have sent the whole flood from it, so this costs no protection.

**Known limits.** Both are closed only by `--mac-bindings` for the hosts it lists, or by
switch-level port security / 802.1X, outside this lab. The check catches a forged IP sent
from the attacker's real MAC (e.g. `hping3 -a`); it cannot catch a forged IP *and* MAC.
- **Per-packet MAC spoofing without ever using the bound MAC.** An attacker that forges its
  source MAC on every packet, never sending from the bound one, is refused (`ipmac_multiple`)
  or mismatched, so its flood is not blocked. With no binding for its IP it is refused as
  `ipmac_multiple` under every policy except `off`.
- **Trust on first use.** The first learned binding is trusted, and a later conflict does
  not undo it. An attacker who speaks first for an IP (ARP, or two quiet windows) owns its
  binding: a forged innocent IP then verifies, and its own IP bound to a fake MAC first
  turns its real flood into a mismatch.

Policy flag `--ipmac-policy {learn,strict,off}`:
- `learn` (**default**): an unverified IP is blocked, with a WARNING (keeps today's behaviour for an
  attacker who starts attacking without any earlier traffic).
- `strict`: an unverified IP is refused (`ipmac_unverified`).
- `off`: skip the whole check (for comparison runs).

**R4 — refusals are events, not retries.** An `ipmac_*` refusal is a `block_refused` event, counted and
never retried; the next alert for the same IP (after cooldown) is checked again.

**R5 — observability.** Summary counters: `blocks_refused_ipmac`, `ipmac_bindings`, `ipmac_conflicts`,
`ipmac_unverified_blocks`. Every mitigation-log event carries `src_macs` and the `ipmac` status, so the
thesis can report how many blocks were verified.

**R6 — out of scope.** Blocking by MAC on the Victim (nftables `ether saddr`) is a possible later step;
do not add it now. No change to `agent.py`, the sudoers rule or the SSH key.

## 3. Tests

- **Extractor:** Ethernet PCAP written with `wrpcap` → `src_macs` correct and sorted; two MACs for one IP
  in a window → both listed; raw-IP packets → `[]`; old JSONL without the field loads.
- **Bindings:** static, ARP (request and reply), quiet records; first-seen wins; conflict marking and
  counter; static beats learned.
- **Firewall:** each row of the R3 table; never-block still refused first; `learn` / `strict` / `off`;
  a conflicted IP with the bound MAC is blocked (`verified`, `ipmac_conflict_seen: true`) and
  with another MAC refused (`ipmac_mismatch`); several MACs with the bound one blocked
  (`ipmac_multiple_seen: true`), without it refused.
- **Quiet learning:** one quiet record is only a candidate; two in a row commit; a candidate
  followed by an alert is dropped.
- **End-to-end replay (no live spoofing needed):** a PCAP built in the test where
  (a) host `.40` (MAC B) first sends an ARP reply and a little benign traffic, then flood-shaped traffic with
  source IP `.40` arrives from MAC A → detector with `--mitigate dry-run` → `block_refused`, `ipmac_mismatch`;
  (b) flood from `.10` whose MAC was already seen (ARP or quiet traffic) → block applied, `ipmac: "verified"`;
  (c) `.10` seen honestly, then one forged ARP for `.10` with a fake MAC, then a real flood from its
  bound MAC → block applied, `verified`, `ipmac_conflict_seen: true`;
  (d) static binding for `.10` + forged frame + real flood → block applied;
  (e) static binding for `.10`, flood from its real MAC plus one fake-MAC frame per window →
  block applied, `verified`, `ipmac_multiple_seen: true`;
  (f) forged `.40` flood from MAC A starting 0.1 s before a window ends, no ARP, `strict` →
  refused `ipmac_unverified`, no binding learned; two quiet windows before a flood → `verified`.
- Extend `tests/test_pcap_cli_fresh.py` so the new flags run in a fresh interpreter.
- Full suite green.

## 4. Acceptance (live, with the user)

1. Detector with `--mitigate` and default policy, one SYN-flood round from the Attacker (as in 2B):
   block applied, event `ipmac: "verified"` (the Attacker's ARP/traffic was seen before the alert),
   summary shows `blocks_refused_ipmac: 0`.
2. The forged-source behaviour is proven by the end-to-end replay test above; no live forged-source
   traffic is needed for acceptance.
3. Record the numbers in `experiments/` (short addendum to the 2B report), then merge to `main`.

## 5. Docs

- `docs/specs/phase-2b1-ip-mac-check.md` = this file.
- `docs/running-live.md`: document `--mac-bindings` and `--ipmac-policy`.
- `CLAUDE.md`: add Phase 2B.1 to the roadmap **before** Phase 2C. Order after it stays:
  2C (web server + HTTP flood / Slowloris / SSH brute force) → 2D (background traffic, Suricata, NTP) →
  Phase 3 (LLM) → Phase 4 (hybrid).

## Amendment of 2026-11-19: known issue K35 (Phase 5B)

A third limit, found by an offline replay in Phase 5B. A forged flood whose source is an **active** host is
blocked as `verified` (`ipmac_multiple_seen: true`). The real host's own packets in the same window, for example
its RSTs to the Victim's SYN-ACKs, put the bound MAC next to the attacker's MAC. So the check protects a host
only while that host is silent. The gap is absent from every capture and live run of the thesis: 0 multi-MAC
windows in eval-01/02/03, and all A7 blocks have a single MAC. It is not fixed. The proposed fix (S2-B, a
per-MAC re-check of the firing rule) and the check are in `docs/specs/phase-5b-spoofing.md`.
