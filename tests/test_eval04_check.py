"""Phase 5D N9: the VM-stop check of the eval-04 capture (scripts/eval/eval04_check.py).

The cases come from the A2 dry runs: f2b, where the client did not run for 369 s (a technical failure), and f2d,
where the client wrote `TM: Giving up catch-up` lines while it ran without a stop (listed, not a failure).
"""

import importlib.util
import json
from pathlib import Path

import pytest

from ptyxiaki.eval.timeutil import parse_iso, to_iso

_PATH = Path(__file__).resolve().parents[1] / "scripts" / "eval" / "eval04_check.py"
_SPEC = importlib.util.spec_from_file_location("eval04_check", _PATH)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)

START = parse_iso("2026-11-26T21:26:42Z")
END = parse_iso("2026-11-26T21:28:42Z")
OPENED = "00:00:08.195827 Log opened 2026-11-26T21:20:58.000000Z\n"  # elapsed 0 = 21:20:49.804173Z


def _record(ts: float, src: str) -> dict:
    return {"ts": to_iso(ts), "window_end": to_iso(ts + 2), "src_ip": src}


def _windows(start: float, end: float, srcs=("192.168.56.51", "192.168.56.20")) -> list[dict]:
    return [_record(t, s) for t in range(int(start), int(end), 2) for s in srcs]


def test_a_full_run_passes():
    assert check.check_windows(_windows(START - 2, END + 2), START, END) == []


def test_a_gap_between_windows_fails():
    records = [r for r in _windows(START - 2, END + 2) if not START + 20 <= parse_iso(r["ts"]) < START + 30]
    failures = check.check_windows(records, START, END)
    assert len(failures) == 1 and failures[0].startswith("gap:")


def test_a_window_without_the_pool_fails():
    records = [r for r in _windows(START - 2, END + 2)
               if not (parse_iso(r["ts"]) == START + 40 and r["src_ip"] == "192.168.56.51")]
    failures = check.check_windows(records, START, END)
    assert failures == [f"window {to_iso(START + 40)}: no record of the pool .41-.51"]


def test_windows_that_do_not_cover_the_run_fail():
    failures = check.check_windows(_windows(START + 10, END + 2), START, END)
    assert any("do not cover the run" in f for f in failures)


def test_the_f2b_stop_fails_although_it_is_logged_after_the_run():
    lines = [OPENED,
             "00:13:06.067811 TM: Not bothering to attempt catching up a 369 305 143 621 ns lag; new total: 1\n",
             "00:13:06.067835 VMMDev: vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive. "
             "Last heartbeat received 369 seconds ago\n"]
    failures, listed, span = check.scan_vbox_log(lines, START, END)  # the lines are at 21:33:56Z, after END
    assert len(failures) == 2 and listed == []
    assert span[1] > END


def test_a_giving_up_line_is_listed_not_a_failure():
    lines = [OPENED, "00:07:30.000000 TM: Giving up catch-up attempt at a 60 006 449 666 ns lag; new total: 6\n"]
    failures, listed, _ = check.scan_vbox_log(lines, START, END)
    assert failures == [] and len(listed) == 1


@pytest.mark.parametrize("line", [
    "00:01:00.000000 TM: Not bothering to attempt catching up a 1 500 000 000 ns lag; new total: 1\n",  # 1.5 s
    "00:30:00.000000 VMMDev: vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive. "
    "Last heartbeat received 10 seconds ago\n",  # long after the run
    "00:03:00.000000 VMMDev: vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive. "
    "Last heartbeat received 10 seconds ago\n",  # before the run
])
def test_short_lags_and_stops_outside_the_run_pass(line):
    failures, _, _ = check.scan_vbox_log([OPENED, line], START, END)
    assert failures == []


def test_a_log_without_its_opening_line_is_reported(tmp_path, capsys):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text(json.dumps({"part": "N", "t_start": to_iso(START), "t_end": to_iso(END)}) + "\n",
                        encoding="utf-8")
    log = tmp_path / "VBox.log"
    log.write_text("00:00:01.000000 nothing\n", encoding="utf-8")
    assert check.main(["vboxlog", str(manifest), str(log)]) == 1
    assert "unreadable" in capsys.readouterr().out


def test_the_cli_passes_and_fails_on_the_windows(tmp_path):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text(json.dumps({"part": "N", "t_start": to_iso(START), "t_end": to_iso(END)}) + "\n",
                        encoding="utf-8")
    good = tmp_path / "good.jsonl"
    good.write_text("".join(json.dumps(r) + "\n" for r in _windows(START - 2, END + 2)), encoding="utf-8")
    assert check.main(["windows", str(good), str(manifest)]) == 0
    bad = tmp_path / "bad.jsonl"
    bad.write_text("".join(json.dumps(r) + "\n" for r in _windows(START - 2, END + 2, ("192.168.56.20",))),
                   encoding="utf-8")
    assert check.main(["windows", str(bad), str(manifest)]) == 1
