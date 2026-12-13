"""Phase 2D labeller tests (spec R10).

Records come from the real extractor (house rule: no hand-written feature
dicts), then the labeller is checked against a manifest: inside an episode gets
the type, outside gets BENIGN, a boundary window follows the majority-overlap
rule (tie -> attack), the benign client .40 and the Victim .20 are always
BENIGN, and a window that two different episode types would claim raises.
"""

import json

import pytest

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.label import (
    Episode,
    LabelError,
    label_for_record,
    label_histogram,
    label_records,
    load_manifest,
)
from ptyxiaki.eval.timeutil import to_iso
from tests.helpers import ATTACKER_IP, INNOCENT_IP, VICTIM_IP, records_for, tcp_session


def _windowed_records(src: str, dst: str, starts):
    """One extractor record per 2 s window for `src`, one burst per start time."""
    packets = []
    for i, start in enumerate(starts):
        packets += tcp_session(start, dport=80, sport=40000 + i, src=src, dst=dst, payloads=[b"GET / HTTP/1.1\r\n\r\n"])
    records = [r for r in records_for(packets) if r["src_ip"] == src]
    records.sort(key=lambda r: r["ts"])
    return records


def test_inside_outside_and_tie_boundary():
    # Five windows at [1000,1002) .. [1008,1010) for the attacker.
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1000.5, 1002.5, 1004.5, 1006.5, 1008.5])
    assert len(records) == 5
    # Episode covers [1002, 1007]: full overlap for windows 2-3, exactly half
    # (1 s of 2 s) for the [1006,1008) window -> tie -> attack.
    episode = Episode("PORT_SCAN", ATTACKER_IP, 1002.0, 1007.0)
    labels = [label_for_record(r, [episode]) for r in records]
    assert labels == [BENIGN, "PORT_SCAN", "PORT_SCAN", "PORT_SCAN", BENIGN]


def test_minority_boundary_is_benign():
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1006.5])
    # Episode ends at 1006.9: overlap with [1006,1008) is 0.9 s < 1 s -> BENIGN.
    episode = Episode("PORT_SCAN", ATTACKER_IP, 1002.0, 1006.9)
    assert label_for_record(records[0], [episode]) == BENIGN


def test_client_and_victim_always_benign():
    # The benign client .40 and the Victim .20 are never an episode source.
    client = _windowed_records(INNOCENT_IP, VICTIM_IP, [1002.5, 1004.5])
    episode = Episode("PORT_SCAN", ATTACKER_IP, 1000.0, 1010.0)
    assert all(label_for_record(r, [episode]) == BENIGN for r in client)

    victim = _windowed_records(VICTIM_IP, ATTACKER_IP, [1002.5])
    assert label_for_record(victim[0], [episode]) == BENIGN


def test_two_attacker_types_guard_raises():
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1004.5])
    episodes = [
        Episode("PORT_SCAN", ATTACKER_IP, 1000.0, 1010.0),
        Episode("SYN_FLOOD", ATTACKER_IP, 1000.0, 1010.0),
    ]
    with pytest.raises(LabelError):
        label_for_record(records[0], episodes)


def test_same_type_overlap_is_not_ambiguous():
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1004.5])
    episodes = [
        Episode("PORT_SCAN", ATTACKER_IP, 1000.0, 1006.0),
        Episode("PORT_SCAN", ATTACKER_IP, 1004.0, 1010.0),
    ]
    assert label_for_record(records[0], episodes) == "PORT_SCAN"


def test_label_records_and_histogram():
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1000.5, 1002.5, 1004.5])
    episode = Episode("HTTP_FLOOD", ATTACKER_IP, 1002.0, 1010.0)
    labelled = label_records(records, [episode])
    # Input is not mutated.
    assert all(r["label"] is None for r in records)
    histogram = label_histogram(labelled)
    assert histogram[BENIGN] == 1
    assert histogram["HTTP_FLOOD"] == 2


def test_episode_from_dict_roundtrips_iso():
    raw = {"attack_type": "SYN_FLOOD", "src_ip": ATTACKER_IP, "t_start": to_iso(1000.0), "t_end": to_iso(1010.0)}
    episode = Episode.from_dict(raw)
    assert episode.attack_type == "SYN_FLOOD"
    assert episode.t_end - episode.t_start == 10.0


def test_episode_from_dict_rejects_bad():
    with pytest.raises(LabelError):
        Episode.from_dict({"attack_type": "X", "src_ip": ATTACKER_IP, "t_start": "nope", "t_end": to_iso(1.0)})
    with pytest.raises(LabelError):
        Episode.from_dict({"attack_type": "X", "src_ip": ATTACKER_IP, "t_start": to_iso(10.0), "t_end": to_iso(1.0)})


def test_load_manifest_skips_interrupted_sentinel(tmp_path, capsys):
    # A manifest from an interrupted run: one episode, then a sentinel line.
    manifest = tmp_path / "eval.manifest.jsonl"
    manifest.write_text(
        json.dumps({"attack_type": "PORT_SCAN", "src_ip": ATTACKER_IP,
                    "t_start": to_iso(1000.0), "t_end": to_iso(1010.0)}) + "\n"
        + json.dumps({"interrupted": True, "t": to_iso(1012.0)}) + "\n",
        encoding="utf-8",
    )
    episodes = load_manifest(str(manifest))
    assert len(episodes) == 1 and episodes[0].attack_type == "PORT_SCAN"
    # The skip is surfaced, not silent, so a truncated capture is visible.
    assert "skipping non-episode manifest line" in capsys.readouterr().err


def test_load_manifest_loads_partial_episode_like_any_other(tmp_path):
    # A partial episode (traffic ran until the interruption) keeps its type.
    manifest = tmp_path / "eval.manifest.jsonl"
    manifest.write_text(
        json.dumps({"attack_type": "SYN_FLOOD", "src_ip": ATTACKER_IP,
                    "t_start": to_iso(1000.0), "t_end": to_iso(1003.0), "partial": True}) + "\n",
        encoding="utf-8",
    )
    episodes = load_manifest(str(manifest))
    assert len(episodes) == 1
    assert episodes[0].attack_type == "SYN_FLOOD"
    assert episodes[0].t_end - episodes[0].t_start == 3.0

    # And it labels a record normally, not BENIGN.
    records = _windowed_records(ATTACKER_IP, VICTIM_IP, [1000.5])
    assert label_for_record(records[0], episodes) == "SYN_FLOOD"


# --- review 2026-11-02 #6: part lines and episode lines are told apart the same way -----------------

def test_a_line_that_is_both_a_part_and_an_episode_is_refused_by_both_loaders(tmp_path):
    from ptyxiaki.eval.label import LabelError, load_parts

    manifest = tmp_path / "m.manifest.jsonl"
    manifest.write_text(json.dumps({"part": "K", "attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER_IP,
                                    "t_start": "2026-10-31T16:38:25Z", "t_end": "2026-10-31T16:39:25Z"}) + "\n",
                        encoding="utf-8")
    with pytest.raises(LabelError, match="both a part and an episode"):
        load_manifest(str(manifest))
    with pytest.raises(LabelError, match="both a part and an episode"):
        load_parts(str(manifest))


def test_load_parts_reports_a_corrupt_line_as_a_label_error(tmp_path):
    from ptyxiaki.eval.label import LabelError, load_parts

    manifest = tmp_path / "m.manifest.jsonl"
    manifest.write_text('{"part": "S", "t_start": "2026-10-31T16:26:00Z", "t_end": "2026-10-31T16:30:50Z"}\n'
                        '{"part": "M", "t_sta\n', encoding="utf-8")
    with pytest.raises(LabelError, match="line 2: not JSON"):
        load_parts(str(manifest))
