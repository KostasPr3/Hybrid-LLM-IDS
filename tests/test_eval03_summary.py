"""Phase 4A A6: the helpers of the eval-03 summary (`eval.eval03_summary`).

The summary itself needs the eval-03 capture (gitignored), so these tests cover
the parts that do not: the scenario labels of the episodes, the hash check of
the determinism reports, and the criteria of the hypothesis table.
"""

import json

import pytest

from ptyxiaki.eval.compare import Capture, CompareError
from ptyxiaki.eval.eval03_summary import _determinism, _overlap, _scenario_labels
from ptyxiaki.eval.label import Episode


def _capture(*types: str) -> Capture:
    episodes = [Episode(t, "192.168.56.10", 100.0 * i, 100.0 * i + 20) for i, t in enumerate(types)]
    return Capture("eval-03", None, [], episodes)


def _scenario(tmp_path, episodes):
    path = tmp_path / "eval-03.json"
    path.write_text(json.dumps({"episodes": episodes}), encoding="utf-8")
    return path


def test_scenario_labels_name_the_rate_and_the_tasks(tmp_path):
    path = _scenario(tmp_path, [{"type": "PORT_SCAN", "args": {}},
                                {"type": "HTTP_FLOOD", "args": {"rate": 74}},
                                {"type": "SSH_BRUTEFORCE", "args": {"tasks": 1}}])
    labels = _scenario_labels(_capture("PORT_SCAN", "HTTP_FLOOD", "SSH_BRUTEFORCE"), path)
    assert labels == ["PORT_SCAN", "HTTP_FLOOD 74 rps", "SSH_BRUTEFORCE -t 1"]


def test_scenario_labels_refuse_another_episode_order(tmp_path):
    path = _scenario(tmp_path, [{"type": "SSH_BRUTEFORCE", "args": {"tasks": 1}},
                                {"type": "HTTP_FLOOD", "args": {"rate": 74}}])
    with pytest.raises(CompareError, match="not the manifest"):
        _scenario_labels(_capture("HTTP_FLOOD", "SSH_BRUTEFORCE"), path)


def test_determinism_report_is_refused_when_a_named_file_changed(tmp_path, monkeypatch):
    from ptyxiaki.detect.llm.offline import file_sha256

    monkeypatch.chdir(tmp_path)
    run = tmp_path / "run.jsonl"
    run.write_text('{"a": 1}\n', encoding="utf-8")
    report = tmp_path / "report.md"
    report.write_text(f"# Determinism\n\n- Hybrid run: `run.jsonl` `{file_sha256(run)[:12]}`\n\n| x |\n",
                      encoding="utf-8")
    title, body = _determinism("4b", report)
    assert title == "4b" and body.startswith("- Hybrid run:") and "# Determinism" not in body
    run.write_text('{"a": 2}\n', encoding="utf-8")
    with pytest.raises(CompareError, match="not the file the report was made from"):
        _determinism("4b", report)


def test_overlap_of_intervals():
    assert _overlap((0.80, 0.90), (0.85, 0.95))
    assert _overlap((0.80, 0.90), (0.90, 0.95))
    assert not _overlap((0.80, 0.84), (0.85, 0.95))
