"""Phase 5D A5: the helpers of the eval-04 summary (`eval/eval04_summary.py`)."""

from __future__ import annotations

import pytest

from ptyxiaki.eval.compare import CompareError
from ptyxiaki.eval.eval04_summary import (
    POOL,
    _direction,
    _eval03_row,
    read_pcap_sha256,
    read_profiles,
)


class _Text:
    def __init__(self, text: str) -> None:
        self.eval03_text = text


def _log(tmp_path, lines):
    path = tmp_path / "orchestrator.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_read_profiles_takes_the_browse_lines(tmp_path):
    lines = ["realistic benign: 1800s", *[f"browse: {ip} light" for ip in POOL[:8]], "f1 start"]
    assert read_profiles(_log(tmp_path, lines)) == dict.fromkeys(POOL[:8], "light")


def test_read_profiles_refuses_a_missing_address(tmp_path):
    lines = [f"browse: {ip} busy" for ip in POOL[:7]]
    with pytest.raises(CompareError):
        read_profiles(_log(tmp_path, lines))


def test_read_pcap_sha256(tmp_path):
    path = tmp_path / "x.sha256"
    path.write_text("a" * 64 + "  /home/kostas/captures/eval-04.pcap\n", encoding="utf-8")
    assert read_pcap_sha256(path) == "a" * 64
    path.write_text("not a hash\n", encoding="utf-8")
    with pytest.raises(CompareError):
        read_pcap_sha256(path)


def test_eval03_row_must_be_the_detectors_own_row():
    text = ("| hybrid gemma3:4b | eval-03 | 136 | 191 | 0.195 (191/977) [0.172, 0.222] |\n"
            "| hybrid gemma3:4b H1 (ablation) | eval-03 | 136 | 243 | 0.249 (243/977) [0.223, 0.277] |\n")
    _eval03_row(_Text(text), "hybrid gemma3:4b", "0.195 (191/977) [0.172, 0.222]")
    with pytest.raises(CompareError):  # the number is in the file, but in another detector's row
        _eval03_row(_Text(text), "hybrid gemma3:4b", "0.249 (243/977) [0.223, 0.277]")


def test_direction():
    assert _direction(0.5, (0.4, 0.6)) == "yes"
    assert _direction(0.4, (0.4, 0.6)) == "yes"
    assert _direction(0.39, (0.4, 0.6)) == "no (below)"
    assert _direction(0.61, (0.4, 0.6)) == "no (above)"


# --- A6 review of 2026-12-01 ------------------------------------------------------------------------------

def test_a_record_without_a_label_is_benign_everywhere():
    """E2 used `label == BENIGN`, T4 and the metrics `(label or BENIGN)`: one rule now, as the metrics."""
    from ptyxiaki.eval.eval04_summary import _is_benign

    assert _is_benign({"label": None}) and _is_benign({}) and _is_benign({"label": "BENIGN"})
    assert not _is_benign({"label": "SSH_BRUTEFORCE"})


def test_the_eval04_ml_driver_exits_2_on_a_missing_input(monkeypatch, tmp_path, capsys):
    """Before the fix only `MlError` was caught: a missing manifest (CompareError) gave a traceback."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts" / "eval" / "eval04_ml.py"
    spec = importlib.util.spec_from_file_location("eval04_ml", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "MANIFEST", str(tmp_path / "missing.manifest.jsonl"))
    assert module.main() == 2
    assert capsys.readouterr().err.startswith("error: ")
