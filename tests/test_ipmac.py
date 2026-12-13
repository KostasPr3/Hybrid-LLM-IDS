"""Phase 2B.1: IP-to-MAC bindings, the check in Firewall.block(), and a replay.

The replay builds a PCAP with a forged-source flood in it (helpers.spoofing_packets),
so the spoofing case is proven without sending forged traffic anywhere.
"""

import json
from dataclasses import replace

import pytest
from helpers import (
    ATTACKER_IP,
    INNOCENT_IP,
    MAC_A,
    MAC_B,
    MAC_C,
    VICTIM_IP,
    arp_packet,
    on_wire,
    spoofing_packets,
)
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap
from test_firewall import make_alert, make_firewall

from ptyxiaki.detect.rules.__main__ import main as detect_main
from ptyxiaki.mitigate.ipmac import IpMacBindings, load_static_bindings, normalize_mac


def quiet_record(src_ip: str, macs: list[str]) -> dict:
    return {"ts": "2026-09-30T10:00:00Z", "window_end": "2026-09-30T10:00:02Z", "src_ip": src_ip, "src_macs": macs}


# --- the binding table ------------------------------------------------------


def test_static_bindings_load_and_normalize(tmp_path):
    path = tmp_path / "macs.json"
    path.write_text(json.dumps({INNOCENT_IP: "08-00-27-BB-BB-BB"}), encoding="utf-8")

    assert load_static_bindings(str(path)) == {INNOCENT_IP: MAC_B}


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", json.dumps({"not-an-ip": MAC_B}), json.dumps({INNOCENT_IP: "zz:00:27:bb:bb:bb"})],
)
def test_a_bad_static_file_is_an_error(tmp_path, content):
    path = tmp_path / "macs.json"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError):
        load_static_bindings(str(path))


def test_arp_request_and_reply_bind(caplog):
    bindings = IpMacBindings()
    bindings.learn_arp(ATTACKER_IP, MAC_C)
    bindings.learn_arp(INNOCENT_IP, MAC_B.upper())

    assert bindings.lookup(ATTACKER_IP) == (MAC_C, False)
    assert bindings.lookup(INNOCENT_IP) == (MAC_B, False)
    assert bindings.stats == {"ipmac_bindings": 2, "ipmac_conflicts": 0}


def quiet_twice(bindings: IpMacBindings, src_ip: str, macs: list[str]) -> None:
    """Two quiet windows in a row: what it takes to commit a quiet binding."""
    bindings.observe_record(quiet_record(src_ip, macs), alerted=False)
    bindings.observe_record(quiet_record(src_ip, macs), alerted=False)


def test_two_quiet_records_with_one_mac_bind_and_with_two_macs_do_not():
    bindings = IpMacBindings()
    quiet_twice(bindings, ATTACKER_IP, [MAC_C])
    quiet_twice(bindings, INNOCENT_IP, [MAC_A, MAC_B])
    quiet_twice(bindings, "192.168.56.41", [])

    assert bindings.lookup(ATTACKER_IP) == (MAC_C, False)
    assert bindings.lookup(INNOCENT_IP) == (None, False)
    assert len(bindings) == 1


def test_one_quiet_record_is_only_a_candidate():
    bindings = IpMacBindings()
    bindings.observe_record(quiet_record(ATTACKER_IP, [MAC_C]), alerted=False)

    assert bindings.lookup(ATTACKER_IP) == (None, False)


def test_a_quiet_candidate_is_dropped_when_the_next_window_alerts():
    bindings = IpMacBindings()
    bindings.observe_record(quiet_record(INNOCENT_IP, [MAC_A]), alerted=False)  # partial first window
    bindings.observe_record(quiet_record(INNOCENT_IP, [MAC_A]), alerted=True)  # the flood proper
    bindings.observe_record(quiet_record(INNOCENT_IP, [MAC_A]), alerted=False)  # a quiet tail: candidate only

    assert bindings.lookup(INNOCENT_IP) == (None, False)


def test_a_candidate_waits_for_its_own_ip_not_for_other_traffic():
    bindings = IpMacBindings()
    bindings.observe_record(quiet_record(INNOCENT_IP, [MAC_B]), alerted=False)
    bindings.observe_record(quiet_record(ATTACKER_IP, [MAC_C]), alerted=False)
    bindings.observe_record(quiet_record(INNOCENT_IP, [MAC_B]), alerted=False)

    assert bindings.lookup(INNOCENT_IP) == (MAC_B, False)
    assert bindings.lookup(ATTACKER_IP) == (None, False)


def test_first_binding_wins_and_a_disagreement_marks_a_conflict(caplog):
    bindings = IpMacBindings()
    bindings.learn_arp(INNOCENT_IP, MAC_B)
    quiet_twice(bindings, INNOCENT_IP, [MAC_A])
    bindings.learn_arp(INNOCENT_IP, MAC_A)  # the same disagreement again: counted once

    assert bindings.lookup(INNOCENT_IP) == (MAC_B, True)
    assert bindings.conflicts == 1
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "CONFLICT" in r.message]
    assert len(warnings) == 1
    assert MAC_A in warnings[0].message and MAC_B in warnings[0].message


def test_the_same_mac_again_is_not_a_conflict():
    bindings = IpMacBindings()
    bindings.learn_arp(INNOCENT_IP, MAC_B)
    quiet_twice(bindings, INNOCENT_IP, [MAC_B])

    assert bindings.lookup(INNOCENT_IP) == (MAC_B, False)
    assert bindings.conflicts == 0


def test_static_beats_learned_and_a_learned_disagreement_is_a_conflict():
    bindings = IpMacBindings({INNOCENT_IP: MAC_B})
    bindings.learn_arp(INNOCENT_IP, MAC_A)

    assert bindings.lookup(INNOCENT_IP) == (MAC_B, True)
    assert bindings.conflicts == 1


def test_learning_is_limited_to_the_lab_network_and_valid_input():
    bindings = IpMacBindings()
    bindings.learn_arp("10.0.0.5", MAC_A)
    bindings.learn_arp("0.0.0.0", MAC_A)
    bindings.learn_arp("garbage", MAC_A)
    bindings.learn_arp(ATTACKER_IP, "ff:ff:ff:ff:ff:ff")
    bindings.learn_arp(ATTACKER_IP, "not a mac")

    assert len(bindings) == 0


@pytest.mark.parametrize("text", ["", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "08:00:27:bb:bb", None, 5])
def test_normalize_mac_rejects_unusable_values(text):
    assert normalize_mac(text) is None


# --- the check in Firewall.block(): one test per row of the spec's R3 table --


def alert_with(macs: tuple[str, ...], src_ip: str = INNOCENT_IP):
    return replace(make_alert(src_ip), src_macs=macs)


def firewall_with(bindings: IpMacBindings | None = None, policy: str = "learn"):
    return make_firewall(bindings=bindings or IpMacBindings(), ipmac_policy=policy)


@pytest.mark.parametrize("static", [{INNOCENT_IP: MAC_B}, {}], ids=["bound", "unbound"])
def test_several_macs_without_the_bound_one_are_refused(static):
    firewall, events = firewall_with(IpMacBindings(static))

    event = firewall.block(alert_with((MAC_A, MAC_C)))

    assert (event["event"], event["error"], event["ipmac"]) == ("block_refused", "ipmac_multiple", "multiple")
    assert event["src_macs"] == [MAC_A, MAC_C]
    assert firewall.runner.commands == []
    assert firewall.stats["blocks_refused"] == firewall.stats["blocks_refused_ipmac"] == 1
    assert events == [event]


def test_several_macs_including_the_bound_one_are_blocked_as_verified():
    firewall, _ = firewall_with(IpMacBindings({INNOCENT_IP: MAC_B}))

    event = firewall.block(alert_with((MAC_A, MAC_B)))

    assert (event["event"], event["ipmac"], event["ipmac_multiple_seen"]) == ("block_applied", "verified", True)
    assert firewall.runner.commands == [["block", INNOCENT_IP, "300"]]


def test_a_conflict_alone_does_not_refuse_the_bound_mac_blocks_and_reports_it():
    bindings = IpMacBindings()
    bindings.learn_arp(INNOCENT_IP, MAC_B)
    bindings.learn_arp(INNOCENT_IP, MAC_A)
    firewall, _ = firewall_with(bindings)

    event = firewall.block(alert_with((MAC_B,)))

    assert (event["event"], event["ipmac"], event["ipmac_conflict_seen"]) == ("block_applied", "verified", True)
    assert firewall.runner.commands == [["block", INNOCENT_IP, "300"]]
    assert firewall.stats["blocks_refused_ipmac"] == 0


def test_a_conflicted_ip_still_refuses_the_other_mac():
    bindings = IpMacBindings()
    bindings.learn_arp(INNOCENT_IP, MAC_B)
    bindings.learn_arp(INNOCENT_IP, MAC_A)
    firewall, _ = firewall_with(bindings)

    event = firewall.block(alert_with((MAC_A,)))

    assert (event["event"], event["error"], event["ipmac_conflict_seen"]) == ("block_refused", "ipmac_mismatch", True)
    assert (event["observed_mac"], event["bound_mac"]) == (MAC_A, MAC_B)


def test_no_conflict_means_no_conflict_seen_key():
    firewall, _ = firewall_with(IpMacBindings({INNOCENT_IP: MAC_B}))

    event = firewall.block(alert_with((MAC_B,)))

    assert "ipmac_conflict_seen" not in event


def test_a_mac_that_differs_from_the_binding_is_refused_with_both_macs(caplog):
    firewall, _ = firewall_with(IpMacBindings({INNOCENT_IP: MAC_B}))

    event = firewall.block(alert_with((MAC_A,)))

    assert (event["event"], event["error"], event["ipmac"]) == ("block_refused", "ipmac_mismatch", "mismatch")
    assert (event["observed_mac"], event["bound_mac"]) == (MAC_A, MAC_B)
    assert firewall.runner.commands == []
    assert any("ipmac_mismatch" in r.message and r.levelname == "WARNING" for r in caplog.records)


def test_a_matching_mac_is_blocked_as_verified():
    firewall, _ = firewall_with(IpMacBindings({INNOCENT_IP: MAC_B}))

    event = firewall.block(alert_with((MAC_B,)))

    assert (event["event"], event["ipmac"], event["error"]) == ("block_applied", "verified", None)
    assert firewall.runner.commands == [["block", INNOCENT_IP, "300"]]
    assert firewall.stats["ipmac_unverified_blocks"] == 0


@pytest.mark.parametrize(
    ("bindings", "macs"),
    [(IpMacBindings(), (MAC_A,)), (IpMacBindings({INNOCENT_IP: MAC_B}), ())],
    ids=["no-binding", "no-mac"],
)
def test_learn_blocks_an_unverified_ip_with_a_warning(caplog, bindings, macs):
    firewall, _ = firewall_with(bindings, "learn")

    event = firewall.block(alert_with(macs))

    assert (event["event"], event["ipmac"]) == ("block_applied", "unverified")
    assert firewall.stats["ipmac_unverified_blocks"] == 1
    assert any("WITHOUT ip-mac verification" in r.message and r.levelname == "WARNING" for r in caplog.records)


@pytest.mark.parametrize(
    ("bindings", "macs"),
    [(IpMacBindings(), (MAC_A,)), (IpMacBindings({INNOCENT_IP: MAC_B}), ())],
    ids=["no-binding", "no-mac"],
)
def test_strict_refuses_an_unverified_ip(bindings, macs):
    firewall, _ = firewall_with(bindings, "strict")

    event = firewall.block(alert_with(macs))

    assert (event["event"], event["error"], event["ipmac"]) == ("block_refused", "ipmac_unverified", "unverified")
    assert firewall.runner.commands == []
    assert firewall.stats["blocks_refused_ipmac"] == 1


def test_off_skips_the_check_even_for_a_mismatch():
    firewall, _ = firewall_with(IpMacBindings({INNOCENT_IP: MAC_B}), "off")

    event = firewall.block(alert_with((MAC_A,)))

    assert (event["event"], event["ipmac"]) == ("block_applied", "off")


def test_the_never_block_check_still_comes_first():
    firewall, _ = firewall_with(IpMacBindings({"192.168.56.20": MAC_A}))

    event = firewall.block(alert_with((MAC_A,), src_ip="192.168.56.20"))

    assert (event["event"], event["error"], event["ipmac"]) == (
        "block_refused",
        "protected or whitelisted host",
        None,
    )
    assert firewall.stats["blocks_refused_ipmac"] == 0


def test_an_ipmac_refusal_is_not_retried_and_the_next_alert_is_checked_again():
    bindings = IpMacBindings({INNOCENT_IP: MAC_B})
    firewall, events = firewall_with(bindings)

    firewall.block(alert_with((MAC_A,)))
    second = firewall.block(alert_with((MAC_B,)))

    assert [e["event"] for e in events] == ["block_refused", "block_applied"]
    assert second["ipmac"] == "verified"
    assert firewall.stats["block_retries"] == 0
    assert firewall.runner.commands == [["block", INNOCENT_IP, "300"]]


def test_an_unknown_policy_is_rejected():
    with pytest.raises(ValueError):
        make_firewall(ipmac_policy="maybe")


# --- end to end: a replay of a forged-source flood ---------------------------


def run_replay(tmp_path, *extra: str, packets=None) -> tuple[int, list[dict], str]:
    pcap = tmp_path / "spoof.pcap"
    wrpcap(str(pcap), packets if packets is not None else spoofing_packets())
    log = tmp_path / "mitigation.jsonl"
    code = detect_main(["--pcap", str(pcap), "--mitigate", "dry-run", "--mitigation-log", str(log), *extra])
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return code, events, str(log)


def test_replay_refuses_the_forged_source_and_blocks_the_honest_one(tmp_path, capsys):
    code, events, _ = run_replay(tmp_path)

    assert code == 0
    by_ip = {event["ip"]: event for event in events}
    assert set(by_ip) == {INNOCENT_IP, ATTACKER_IP}

    forged = by_ip[INNOCENT_IP]
    assert (forged["event"], forged["error"], forged["ipmac"]) == ("block_refused", "ipmac_mismatch", "mismatch")
    assert (forged["observed_mac"], forged["bound_mac"]) == (MAC_A, MAC_B)
    assert forged["src_macs"] == [MAC_A]

    honest = by_ip[ATTACKER_IP]
    assert (honest["event"], honest["ipmac"]) == ("block_applied", "verified")
    assert honest["src_macs"] == [MAC_C]

    err = capsys.readouterr().err
    for line in ("blocks_applied: 1", "blocks_refused_ipmac: 1", "ipmac_bindings: 2", "ipmac_conflicts: 0",
                 "ipmac_unverified_blocks: 0"):
        assert line in err


def attacker_escape_packets() -> list:
    """The escape the conflict rule must not allow.

    The attacker .10 (real MAC C) is seen honestly first, then forges one ARP
    claiming its own IP for a fake MAC A (marking .10 conflicted), then SYN
    floods from its real IP and MAC.
    """
    packets = [arp_packet(1000.0, ATTACKER_IP, MAC_C), arp_packet(1000.5, ATTACKER_IP, MAC_A)]
    for i in range(600):
        syn = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        packets.append(on_wire(syn, MAC_C, 1002.0 + i * (4.0 / 600)))
    return packets


def test_one_forged_frame_per_window_does_not_make_the_attacker_unblockable(tmp_path):
    """The attacker .10, bound statically to its real MAC C, floods from C and adds in
    every window one frame with its own IP and a fake MAC A, so every record has two MACs."""
    macs = tmp_path / "macs.json"
    macs.write_text(json.dumps({ATTACKER_IP: MAC_C}), encoding="utf-8")
    packets = []
    for i in range(600):
        t = 1002.0 + i * (4.0 / 600)
        syn = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        packets.append(on_wire(syn, MAC_C, t))
        if i % 300 == 0:
            decoy = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=39999, dport=80, flags="S")
            packets.append(on_wire(decoy, MAC_A, t + 0.001))

    _, events, _ = run_replay(tmp_path, "--mac-bindings", str(macs), packets=packets)

    (event,) = events
    assert event["src_macs"] == [MAC_A, MAC_C]
    assert (event["event"], event["ipmac"], event["ipmac_multiple_seen"]) == ("block_applied", "verified", True)


def partial_window_flood() -> list:
    """A flood forging .40 from MAC A that starts 0.1 s before a window ends.

    No ARP from .40 is seen. The first window [1000, 1002) holds 15 SYN, below
    every threshold, so no rule fires on it; the two windows after it alert.
    """
    packets = []
    for i in range(15):
        syn = IP(src=INNOCENT_IP, dst=VICTIM_IP) / TCP(sport=30000 + i, dport=80, flags="S")
        packets.append(on_wire(syn, MAC_A, 1001.9 + i * (0.1 / 15)))
    for i in range(600):
        syn = IP(src=INNOCENT_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        packets.append(on_wire(syn, MAC_A, 1002.0 + i * (4.0 / 600)))
    return packets


def test_the_partial_first_window_of_a_flood_does_not_teach_the_binding(tmp_path, capsys):
    _, events, _ = run_replay(tmp_path, "--ipmac-policy", "strict", packets=partial_window_flood())

    (event,) = events
    assert (event["ip"], event["event"], event["error"]) == (INNOCENT_IP, "block_refused", "ipmac_unverified")
    assert "ipmac_bindings: 0" in capsys.readouterr().err


def test_two_quiet_windows_before_the_flood_do_teach_the_binding(tmp_path):
    packets = []
    for i in range(4):  # quiet traffic in [1000, 1002) and [1002, 1004)
        benign = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=50000, dport=22, flags="A")
        packets.append(on_wire(benign, MAC_C, 1000.5 + i))
    for i in range(600):
        syn = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(sport=40000 + i, dport=80, flags="S")
        packets.append(on_wire(syn, MAC_C, 1004.0 + i * (4.0 / 600)))

    _, events, _ = run_replay(tmp_path, "--ipmac-policy", "strict", packets=packets)

    (event,) = events
    assert (event["event"], event["ipmac"]) == ("block_applied", "verified")


def test_a_forged_frame_first_does_not_make_the_attacker_unblockable(tmp_path, capsys):
    _, events, _ = run_replay(tmp_path, packets=attacker_escape_packets())

    (event,) = events
    assert (event["ip"], event["event"], event["ipmac"]) == (ATTACKER_IP, "block_applied", "verified")
    assert event["ipmac_conflict_seen"] is True
    assert "ipmac_conflicts: 1" in capsys.readouterr().err


def test_a_static_binding_survives_a_forged_frame_and_the_real_flood_is_blocked(tmp_path):
    macs = tmp_path / "macs.json"
    macs.write_text(json.dumps({ATTACKER_IP: MAC_C}), encoding="utf-8")
    # Only the forged ARP and the flood: the binding comes from the file.
    packets = attacker_escape_packets()[1:]

    _, events, _ = run_replay(tmp_path, "--mac-bindings", str(macs), packets=packets)

    (event,) = events
    assert (event["event"], event["ipmac"], event["ipmac_conflict_seen"]) == ("block_applied", "verified", True)


def test_replay_with_the_check_off_blocks_the_innocent_host(tmp_path):
    _, events, _ = run_replay(tmp_path, "--ipmac-policy", "off")

    assert sorted((e["ip"], e["event"], e["ipmac"]) for e in events) == [
        (ATTACKER_IP, "block_applied", "off"),
        (INNOCENT_IP, "block_applied", "off"),
    ]


def test_replay_with_a_static_binding_file(tmp_path):
    macs = tmp_path / "macs.json"
    macs.write_text(json.dumps({ATTACKER_IP: MAC_C}), encoding="utf-8")

    _, events, _ = run_replay(tmp_path, "--mac-bindings", str(macs), "--ipmac-policy", "strict")

    assert {e["ip"]: (e["event"], e["ipmac"]) for e in events} == {
        ATTACKER_IP: ("block_applied", "verified"),
        INNOCENT_IP: ("block_refused", "mismatch"),
    }


def test_detector_exits_2_on_a_bad_binding_file(tmp_path, capsys):
    macs = tmp_path / "macs.json"
    macs.write_text("{", encoding="utf-8")

    code = detect_main(["--records", "-", "--mitigate", "dry-run", "--mac-bindings", str(macs)])

    assert code == 2
    assert "mitigation could not start" in capsys.readouterr().err


def test_detector_rejects_an_unknown_policy(capsys):
    with pytest.raises(SystemExit):
        detect_main(["--records", "-", "--mitigate", "dry-run", "--ipmac-policy", "maybe"])
