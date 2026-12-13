"""RQ2 measurement: how long from attack start to block, and does the traffic stop?

    python -m ptyxiaki.mitigate.measure --pcap ~/captures/run.pcap --log ~/captures/mitigation.jsonl

Inputs are two files written on the Defender during a live run: a tcpdump
PCAP of the lab segment, and the detector's `--mitigation-log`. Both carry
Defender clock times (packet timestamps and `time.time()`), so no clock sync
between VMs is needed.

For every `block_applied` event, one JSON line on stdout:

- `t_first`: the first packet from the blocked address to the Victim in the
  PCAP (after any earlier block of that address expired): the attack start as
  the Defender saw it;
- `detection_s = t_alert - t_first` and `mitigation_s = t_applied - t_alert`,
  which add up to `attack_to_block_s`;
- packets from the attacker to the Victim, and replies from the Victim to the
  attacker, before and after `t_applied` (up to the block's expiry). The
  Defender is not inline, so the attacker's packets stay on the wire after
  the block; the evidence that they stop *reaching* the Victim is the
  Victim's replies falling to about zero. The per-address drop counter from
  `python -m ptyxiaki.mitigate status` is the second, independent proof.
"""

import argparse
import json
import sys
from collections.abc import Iterable, Iterator

from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS

DEFAULT_VICTIM = min(DEFAULT_PROTECTED_HOSTS)


def read_events(path: str) -> list[dict]:
    """The block_applied and block_refreshed events of a mitigation log, in file order."""
    events = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            if event.get("event") in ("block_applied", "block_refreshed"):
                events.append(event)
    return events


def packet_flows(packets: Iterable) -> Iterator[tuple[float, str, str]]:
    """(time, src, dst) for every IPv4 packet."""
    from scapy.layers.inet import IP

    for pkt in packets:
        if IP in pkt:
            yield float(pkt.time), pkt[IP].src, pkt[IP].dst


def _expiry(event: dict) -> float:
    ttl = event.get("ttl")
    return float(event["t_applied"]) + float(ttl) if ttl else float("inf")


def block_end(events: list[dict], index: int) -> float:
    """When the block started by events[index] ends: its expiry, pushed out by
    every later refresh of the same address, up to the next new block of it."""
    ip = events[index]["ip"]
    end = _expiry(events[index])
    for later in events[index + 1:]:
        if later["ip"] != ip:
            continue
        if later["event"] == "block_applied":
            break
        if float(later["t_applied"]) < end:
            end = max(end, _expiry(later))
    return end


def measure(flows: Iterable[tuple[float, str, str]], events: list[dict], victim: str) -> list[dict]:
    """One result per block_applied event. Pure: works on (time, src, dst) tuples."""
    # Keep only the traffic between the victim and a blocked address, indexed by
    # (src, dst): a flood PCAP has millions of packets and each block looks at
    # two small pairs, not at the whole capture.
    blocked = {event["ip"] for event in events if event["event"] == "block_applied"}
    by_pair: dict[tuple[str, str], list[float]] = {}
    for t, src, dst in flows:
        if (src == victim and dst in blocked) or (dst == victim and src in blocked):
            by_pair.setdefault((src, dst), []).append(t)
    for times in by_pair.values():
        times.sort()
    results = []
    previous_end: dict[str, float] = {}

    for index, event in enumerate(events):
        if event["event"] != "block_applied":
            continue
        ip = event["ip"]
        t_alert = float(event["t_alert"])
        t_applied = float(event["t_applied"])
        t_end = block_end(events, index)
        since = previous_end.get(ip, float("-inf"))
        previous_end[ip] = t_end

        to_victim = [t for t in by_pair.get((ip, victim), ()) if t >= since]
        replies = [t for t in by_pair.get((victim, ip), ()) if t >= since]
        t_first = to_victim[0] if to_victim else None

        def split(times: list[float]) -> tuple[int, int]:
            before = sum(1 for t in times if t < t_applied)
            after = sum(1 for t in times if t_applied <= t < t_end)
            return before, after

        attacker_before, attacker_after = split(to_victim)
        replies_before, replies_after = split(replies)
        results.append(
            {
                "ip": ip,
                "rule": event.get("rule"),
                "attack_type": event.get("attack_type"),
                "t_first": t_first,
                "t_alert": t_alert,
                "t_applied": t_applied,
                "t_block_end": t_end,
                "detection_s": None if t_first is None else round(t_alert - t_first, 3),
                "mitigation_s": round(t_applied - t_alert, 3),
                "attack_to_block_s": None if t_first is None else round(t_applied - t_first, 3),
                "attacker_packets_before": attacker_before,
                "attacker_packets_after": attacker_after,
                "victim_replies_before": replies_before,
                "victim_replies_after": replies_after,
            }
        )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ptyxiaki.mitigate.measure", description=__doc__.splitlines()[0])
    parser.add_argument("--pcap", required=True, help="tcpdump capture from the Defender covering the run")
    parser.add_argument("--log", required=True, help="the detector's --mitigation-log file")
    parser.add_argument("--victim", default=DEFAULT_VICTIM, help=f"the protected host (default: {DEFAULT_VICTIM})")
    args = parser.parse_args(argv)

    # The layers must be registered before the reader opens the file: it maps
    # the link type (1 = Ethernet, what tcpdump writes) to a class only once,
    # on open. scapy.layers.inet pulls in l2. Without it every packet is Raw
    # and nothing matches - the tests never saw this because they import the
    # layers first.
    import scapy.layers.inet  # noqa: F401
    from scapy.utils import PcapReader

    events = read_events(args.log)
    if not any(event["event"] == "block_applied" for event in events):
        print("error: no block_applied events in the log", file=sys.stderr)
        return 1
    with PcapReader(args.pcap) as packets:
        results = measure(packet_flows(packets), events, args.victim)
    for result in results:
        print(json.dumps(result))
        if result["t_first"] is None:
            print(f"WARNING: no packets from {result['ip']} to {args.victim} in the PCAP", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
