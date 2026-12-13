"""Phase 3A A1: episode metrics (D11) on synthetic records, and the report's Episodes table.

Episode metrics read only labels, timestamps and source IPs, never features,
so these records are hand-written.
"""

import json

import pytest

from ptyxiaki.eval.episodes import (
    TAIL_SECONDS,
    episode_metrics,
    episodes_markdown,
    summarize,
)
from ptyxiaki.eval.label import Episode
from ptyxiaki.eval.timeutil import parse_iso, to_iso

T0 = parse_iso("2026-10-17T12:00:00Z")
ATTACKER = "192.168.56.10"
CLIENT = "192.168.56.40"


def window(offset, src=ATTACKER, label="BENIGN"):
    return {"ts": to_iso(T0 + offset), "window_end": to_iso(T0 + offset + 2), "src_ip": src, "label": label}


def episode(attack_type="SSH_BRUTEFORCE", start=0, end=20, src=ATTACKER):
    return Episode(attack_type=attack_type, src_ip=src, t_start=T0 + start, t_end=T0 + end)


def build(predicted_offsets, attack="SSH_BRUTEFORCE"):
    """Ten attack windows at 0..18 s, then benign tail windows at 20..90 s."""
    records, y_pred = [], []
    for offset in range(0, 20, 2):
        records.append(window(offset, label=attack))
        y_pred.append(attack if offset in predicted_offsets else "BENIGN")
    return records, y_pred


def test_first_detection_and_windows_before():
    records, y_pred = build({6, 8, 14})
    [result] = episode_metrics([episode(start=1)], records, y_pred)
    assert result.windows == 10 and result.detected == 3
    assert result.recall == pytest.approx(0.3)
    assert result.first_detect == to_iso(T0 + 8)  # window_end of the window starting at 6
    assert result.ttd_s == 7.0  # 8 - 1
    assert result.windows_before_first == 3
    assert not result.missed


def test_a_wrong_attack_type_is_not_a_detection():
    records, _ = build(set())
    y_pred = ["PORT_SCAN"] * len(records)
    [result] = episode_metrics([episode()], records, y_pred)
    assert result.missed and result.ttd_s is None and result.windows_before_first is None
    assert result.detected == 0 and result.recall == 0.0


def test_tail_fp_counts_the_60_s_after_the_end_only():
    records, y_pred = build({0})
    offsets = [20, 22, 50, 80, 82]  # ts in (t_end, t_end + 60] are 22, 50, 80; 20 is t_end itself, 82 is past it
    for offset in offsets:
        records.append(window(offset))
        y_pred.append("SSH_BRUTEFORCE")
    records.append(window(30, src=CLIENT))  # another source: never this episode's tail
    y_pred.append("HTTP_FLOOD")
    records.append(window(40))  # benign and predicted benign: not a false positive
    y_pred.append("BENIGN")
    [result] = episode_metrics([episode(end=20)], records, y_pred)
    assert TAIL_SECONDS == 60.0
    assert result.tail_fp == 3


def test_summary_per_attack_type():
    records, y_pred = build({4})
    extra, extra_pred = build({10})
    shifted = [{**r, "ts": to_iso(parse_iso(r["ts"]) + 1000), "window_end": to_iso(parse_iso(r["window_end"]) + 1000)}
               for r in extra]
    episodes = [episode(start=0), episode(start=1000, end=1020)]
    results = episode_metrics(episodes, records + shifted, y_pred + extra_pred)
    assert [r.ttd_s for r in results] == [6.0, 12.0]
    [summary] = summarize(results)
    assert (summary.episodes, summary.median_ttd_s, summary.missed, summary.tail_fp) == (2, 9.0, 0, 0)
    text = "\n".join(episodes_markdown(results))
    assert "## Episodes" in text and "| SSH_BRUTEFORCE | 2 | 9.0 | 0 | 0 |" in text


def test_lengths_must_match():
    with pytest.raises(ValueError):
        episode_metrics([episode()], [window(0)], [])


def test_report_has_an_episodes_table(tmp_path, capsys):
    from ptyxiaki.eval.__main__ import main

    records, _ = build(set())
    labelled = tmp_path / "cap.labelled.jsonl"
    labelled.write_text("".join(json.dumps({**r, "features": {}}) + "\n" for r in records), encoding="utf-8")
    assert main(["report", str(labelled)]) == 0
    assert "Episodes table skipped" in capsys.readouterr().out

    (tmp_path / "cap.manifest.jsonl").write_text(json.dumps({
        "attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER, "t_start": to_iso(T0), "t_end": to_iso(T0 + 20),
    }) + "\n", encoding="utf-8")
    assert main(["report", str(labelled)]) == 0
    out = capsys.readouterr().out
    assert "## Episodes" in out and "| SSH_BRUTEFORCE | 1 | n/a | 1 | 0 |" in out
