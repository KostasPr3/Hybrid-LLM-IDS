"""Tests for the detector CLI wiring (python -m ptyxiaki.detect.rules)."""

import json

import pytest
from helpers import records_for, tcp_packet

from ptyxiaki.detect.rules.__main__ import main, read_jsonl

WINDOW = 2.0


@pytest.fixture
def records_file(tmp_path):
    """A JSONL file of real extractor records containing one obvious port scan."""
    records = records_for([tcp_packet(0.1 + i * 0.001, dport=1 + i) for i in range(60)], WINDOW)
    path = tmp_path / "records.jsonl"
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
    return path


def test_records_path_prints_alerts_to_stdout_and_the_summary_to_stderr(records_file, capsys):
    assert main(["--records", str(records_file), "--whitelist", ""]) == 0

    captured = capsys.readouterr()
    alerts = [json.loads(line) for line in captured.out.splitlines()]
    assert [alert["attack_type"] for alert in alerts] == ["PORT_SCAN"]
    assert "alerts_fired: 1" in captured.err


def test_a_malformed_record_is_skipped_not_fatal(records_file, capsys):
    with records_file.open("a", encoding="utf-8") as handle:
        handle.write("{not json at all\n")

    assert main(["--records", str(records_file), "--whitelist", ""]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 1


def test_an_unknown_rule_in_the_thresholds_file_exits_nonzero(tmp_path, records_file, capsys):
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text('{"port_scna": {"min_unique_ports": 5}}', encoding="utf-8")

    assert main(["--records", str(records_file), "--thresholds", str(thresholds)]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_read_jsonl_skips_blank_lines(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text('{"a": 1}\n\n{"a": 2}\n', encoding="utf-8")

    assert list(read_jsonl(str(path))) == [{"a": 1}, {"a": 2}]


def test_a_thresholds_file_with_a_wrong_typed_value_exits_nonzero(tmp_path, records_file, capsys):
    """A hand-edited config must not produce a traceback."""
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text('{"port_scan": {"min_unique_ports": "20"}}', encoding="utf-8")

    assert main(["--records", str(records_file), "--thresholds", str(thresholds)]) == 2
    assert "error:" in capsys.readouterr().err


def test_a_missing_thresholds_file_exits_nonzero(tmp_path, records_file, capsys):
    assert main(["--records", str(records_file), "--thresholds", str(tmp_path / "nope.json")]) == 2
    assert "error:" in capsys.readouterr().err


def test_a_thresholds_file_that_is_not_json_exits_nonzero(tmp_path, records_file, capsys):
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text("{not json", encoding="utf-8")

    assert main(["--records", str(records_file), "--thresholds", str(thresholds)]) == 2
    assert "error:" in capsys.readouterr().err


def test_a_fractional_window_is_refused(records_file, capsys):
    """Timestamps are written to whole seconds, so two 0.5 s windows would
    share a ts and any consumer reading them back would merge them."""
    assert main(["--records", str(records_file), "--window-seconds", "0.5"]) == 2
    assert "whole number of seconds" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["nan", "inf"])
def test_a_non_finite_window_is_refused_not_a_traceback(records_file, capsys, value):
    """int() raises on nan and inf, and nan < 1 is False, so both used to crash."""
    assert main(["--records", str(records_file), "--window-seconds", value]) == 2
    assert "whole number of seconds" in capsys.readouterr().err


def test_a_json_line_that_is_not_an_object_is_skipped_not_fatal(records_file, capsys):
    with records_file.open("a", encoding="utf-8") as handle:
        handle.write("[1, 2]\nnull\n42\n")

    assert main(["--records", str(records_file), "--whitelist", ""]) == 0
    captured = capsys.readouterr()
    assert len(captured.out.splitlines()) == 1
    assert "records_invalid: 3" in captured.err


def test_logging_reaches_stderr_on_every_call(records_file, capsys):
    """basicConfig is a no-op after the first call unless force=True, which
    left later runs logging into an earlier, closed stream."""
    main(["--records", str(records_file), "--whitelist", ""])
    capsys.readouterr()

    main(["--records", str(records_file), "--whitelist", "", "--verbose"])

    assert "loaded 6 rules" in capsys.readouterr().err


def test_a_whitelisted_source_is_reported_on_stderr(records_file, capsys):
    """The alert is not emitted, but the operator still sees it happened."""
    assert main(["--records", str(records_file), "--whitelist", "192.168.56.10"]) == 0

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "whitelisted source 192.168.56.10" in captured.err
    assert "alerts_whitelisted: 1" in captured.err


def test_a_record_missing_its_identity_does_not_stop_the_run(records_file, capsys):
    """One truncated JSONL line used to raise KeyError out of the whole run."""
    with records_file.open("a", encoding="utf-8") as handle:
        handle.write('{"features": {"unique_ports": 50}}\n')

    assert main(["--records", str(records_file), "--whitelist", ""]) == 0

    captured = capsys.readouterr()
    assert len(captured.out.splitlines()) == 1
    assert "records_invalid: 1" in captured.err
