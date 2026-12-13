"""Phase 5C A2: the open decisions and the proposed split (eval.cicids2017_a2_options)."""

import pytest

from ptyxiaki.eval import cicids2017 as cic
from ptyxiaki.eval import cicids2017_a2_options as opt
from ptyxiaki.eval.label import Part, label_for_record, part_for_record

T0 = 1499443200.0  # 2017-07-07 16:00 UTC


def _run(first, last, packets=10, ports=5):
    return {"first_ts": first, "last_ts": last, "packets": packets, "ports": ports, "protocols": {"tcp": packets}}


def _truth(runs):
    return {
        "offset_hours": -3,
        "pcaps": {"friday": {"first": cic.to_iso_precise(T0 - 6 * 3600), "last": cic.to_iso_precise(T0 + 5 * 3600)}},
        "port_scan_runs": runs,
        "attacks": {"DDoS LOIT": {"first_ts": T0 + 3 * 3600, "last_ts": T0 + 3 * 3600 + 1200}},
    }


def test_scan_assignment_versions():
    assert [opt.scan_assignment("c0", 9)[n] for n in range(1, 10)] == ["calibration"] * 4 + ["test"] * 5
    assert [opt.scan_assignment("c0'", 9)[n] for n in range(1, 10)] == ["calibration"] * 5 + ["test"] * 4
    c1 = opt.scan_assignment("c1", 9)
    assert [n for n in range(1, 10) if c1[n] == "calibration"] == [1, 3, 5, 8]
    assert [n for n in range(1, 10) if c1[n] == "test"] == [2, 4, 6, 7, 9]
    with pytest.raises(ValueError):
        opt.scan_assignment("c1", 10)  # run 10 has no part


def test_merge_parts_joins_neighbours_and_drops_empty_blocks():
    parts = opt.merge_parts([("a", 0, 1), ("a", 1, 2), ("b", 2, 2), ("b", 2, 3), ("a", 3, 4)])
    assert parts == [Part("a", 0, 2), Part("b", 2, 3), Part("a", 3, 4)]


def test_friday_parts_cut_between_runs_and_at_the_ddos_midpoint():
    runs = [_run(T0 + 60 * i * 10, T0 + 60 * i * 10 + 100) for i in range(9)]
    parts = opt.friday_parts(_truth(runs), "c0")
    names = [p.name for p in parts]
    assert names == ["excluded", "calibration", "test", "calibration", "test"]
    afternoon = cic._local_to_epoch(opt.FRIDAY_AFTERNOON_LOCAL, -3)
    assert parts[0].t_end == afternoon
    # c0: runs 1-4 calibrate; the cut is halfway between run 4's last packet and run 5's first.
    assert parts[1].t_end == (runs[3]["last_ts"] + runs[4]["first_ts"]) / 2
    ddos_mid = T0 + 3 * 3600 + 600
    assert parts[3].t_end == ddos_mid and parts[4].t_start == ddos_mid
    # Every run lies inside a part of its own assignment.
    for number, run in enumerate(runs, start=1):
        middle = {"ts": cic.to_iso_precise(run["first_ts"]), "window_end": cic.to_iso_precise(run["first_ts"] + 2)}
        assert part_for_record(middle, parts) == opt.scan_assignment("c0", 9)[number]


def test_friday_parts_c1_alternates():
    runs = [_run(T0 + 60 * i * 10, T0 + 60 * i * 10 + 100) for i in range(9)]
    parts = opt.friday_parts(_truth(runs), "c1")
    for number, run in enumerate(runs, start=1):
        record = {"ts": cic.to_iso_precise(run["first_ts"]), "window_end": cic.to_iso_precise(run["first_ts"] + 2)}
        assert part_for_record(record, parts) == opt.scan_assignment("c1", 9)[number]


def _row(second, src, dst, packets=1):
    return cic.Row(second, src, dst, 6, 8080, src == opt.BOTNET_C2, packets, 0, 0, 0, 0, 0, 0,
                   second + 0.1, second + 0.2)


def test_botnet_lines_cover_each_host_and_the_server():
    rows = [_row(100, "192.168.10.5", opt.BOTNET_C2), _row(400, opt.BOTNET_C2, "192.168.10.5"),
            _row(200, "192.168.10.9", opt.BOTNET_C2), _row(300, "172.16.0.1", "192.168.10.50")]
    contacts = opt.c2_contacts(rows)
    assert set(contacts) == {"192.168.10.5", "192.168.10.9", opt.BOTNET_C2}
    assert contacts["192.168.10.5"].seconds == {100, 400}
    lines = {line["src_ip"]: line for line in opt.botnet_lines(contacts)}
    assert lines["192.168.10.5"]["t_start"] == cic.to_iso_precise(100.1)
    assert lines[opt.BOTNET_C2]["t_end"] == cic.to_iso_precise(400.2)
    assert all(line["attack_type"] == cic.OUT_OF_SCOPE for line in lines.values())
    # With the unchanged labeller, a host window inside its span is OUT_OF_SCOPE, with or without C&C packets.
    episodes = opt._episodes(list(lines.values()))
    window = {"src_ip": "192.168.10.5", "ts": cic.to_iso_precise(250), "window_end": cic.to_iso_precise(252),
              "features": {"window_seconds": 2.0}}
    assert label_for_record(window, episodes) == cic.OUT_OF_SCOPE
    assert not opt.has_contact(window, contacts)
    assert opt.has_contact(window | {"ts": cic.to_iso_precise(100), "window_end": cic.to_iso_precise(102)}, contacts)


def test_ssh_manifests_only_moves_the_ssh_end():
    lines = [{"attack_type": "OUT_OF_SCOPE", "src_ip": "172.16.0.1", "t_start": "a", "t_end": "b", "name": "FTP-Patator"},
             {"attack_type": "SSH_BRUTEFORCE", "src_ip": "172.16.0.1", "t_start": "c", "t_end": "d", "name": "SSH-Patator"}]
    truth = {"attacks": {"SSH-Patator": {"extent": {"t_end": "e"}}}}
    variants = opt.ssh_manifests(lines, truth)
    assert variants["a0"] == lines
    assert variants["a1"][0] == lines[0]
    assert variants["a1"][1] == lines[1] | {"t_end": "e"}
    assert lines[1]["t_end"] == "d"  # the input is not changed


def test_a2_note_prints_the_extent_gap_value(tmp_path):
    """The ground-truth paragraph of a2-data.md had `{truth['extent_gap_seconds']:.0f}` printed literally."""
    import json

    from ptyxiaki.eval import cicids2017_a2 as a2

    truth = json.loads(a2.GROUND_TRUTH.read_text(encoding="utf-8"))
    text = a2.render_note(tmp_path, truth, {"classes": {}}, None)
    assert "{truth[" not in text
    assert f"while the gap stays <= {truth['extent_gap_seconds']:.0f} s" in text
