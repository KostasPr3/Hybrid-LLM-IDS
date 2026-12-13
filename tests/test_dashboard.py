"""Phase 4B dashboard (spec B1, D3, D7, D13, D14, D16): data layer, live tail, metrics = T1, safe rendering."""

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from ptyxiaki.dashboard import soc
from ptyxiaki.dashboard.palette import DARK, LIGHT
from ptyxiaki.dashboard.soc_charts import (
    LANE_PX,
    MARK_GAP_PX,
    lanes,
    overview_timeline,
    topology,
)

ROOT = Path(__file__).resolve().parents[1]
A7 = soc.RUNS["a7-demo"]
has_a7 = pytest.mark.skipif(not (ROOT / A7.alerts).exists(), reason="experiments/hybrid/a7 not present")


@pytest.fixture(scope="module")
def a7(request):
    import os

    old = os.getcwd()
    os.chdir(ROOT)
    try:
        return soc.load_run(A7)
    finally:
        os.chdir(old)


# --- fixed semantics (D16) ----------------------------------------------------------------------

def test_severity_comes_from_the_route_only():
    assert soc.severity("CLEAR_ATTACK") == soc.severity("CONFIRM") == "ΥΨΗΛΗ"
    assert soc.severity("ESCALATE") == "ΜΕΣΑΙΑ"
    assert soc.severity(None) is None and soc.severity("CLEAR_BENIGN") is None


def test_mitre_constants_live_in_one_place():
    assert soc.MITRE == {"SSH_BRUTEFORCE": "T1110", "PORT_SCAN": "T1046", "SYN_FLOOD": "T1498",
                         "UDP_FLOOD": "T1498", "ICMP_FLOOD": "T1498", "HTTP_FLOOD": "T1499"}


def test_zone_text_formats_only_the_exact_form():
    assert soc.zone_text("http_flood=48.5 in [45, 78)") == "http_flood=48,5 ∈ [45, 78)"
    assert soc.zone_text("http_flood=48.5 in [45, 78) **x**") is None
    assert soc.zone_text(None) is None


# --- the a7 replay = T8 (spec D3) -------------------------------------------------------------------

@has_a7
def test_a7_kpis_match_t8(a7):
    k = soc.kpis(a7, a7.end)
    assert (k.alerts, k.high, k.medium) == (17, 0, 17)  # every A7 alert is ESCALATE, whatever its "severity" field
    assert [(n, round(v, 1)) for n, v in k.mttd_parts] == [("SSH", 15.2), ("HTTP", 7.0)]
    assert [(n, round(v, 1)) for n, v in k.ttb_parts] == [("SSH", 15.5), ("HTTP", 7.3)]
    assert round(k.queue_p95_s, 1) == 3.6 and k.llm_calls == 29 and k.llm_dropped == 0
    t8 = (ROOT / "experiments/hybrid/a7/t8.md").read_text(encoding="utf-8")
    assert "| 15.2 | LLM |" in t8 and "| 7.0 | LLM |" in t8


@has_a7
def test_a7_incidents_two_attacks_and_four_without_an_attack(a7):
    found = soc.incidents(a7, a7.end)
    assert sum(i.in_manifest for i in found) == 2
    assert [i.ip for i in found if not i.in_manifest] == ["192.168.56.40"] * 4


@has_a7
def test_a7_blocks_merge_refreshes_and_keep_the_ttl(a7):
    assert len(a7.blocks) == 6  # 6 block_applied, 11 refreshes folded in
    assert all(b.end - b.start >= 120 for b in a7.blocks)
    mid = a7.blocks[0].start + 10
    assert soc.node_state(a7, a7.blocks[0].ip, mid) == "blocked"
    assert soc.node_state(a7, "192.168.56.20", mid) == "protected"


@has_a7
def test_replay_shows_nothing_after_the_replay_time(a7):
    t = soc.epoch("2026-11-02T14:30:41Z")
    assert all(a.t <= t for a in soc.alerts_until(a7, t))
    assert soc.kpis(a7, t).alerts == 13
    first = a7.alerts[0]
    assert soc.alert_status(a7, first, first.t - 1) == "Σε εφαρμογή"


@has_a7
def test_notes_and_events_hold_no_llm_text(a7):
    for alert in a7.alerts:
        assert alert.reason and alert.reason not in soc.note(alert)
    assert all(e.tag in soc.TAGS for e in a7.events)
    for e in a7.events:
        assert not any(a.reason and a.reason in e.message for a in a7.alerts)


# --- charts ---------------------------------------------------------------------------------------

def test_lanes_never_put_two_marks_closer_than_the_gap():
    marks = [{"host": "h", "t": float(t)} for t in (0, 0.5, 1, 1.5, 2, 40)]
    placed = lanes(marks, seconds_per_px=1.0)
    for a in placed:
        for b in placed:
            if a is not b and a["dy"] == b["dy"]:
                assert abs(a["t"] - b["t"]) >= MARK_GAP_PX or len({m["dy"] for m in placed}) == 5
    assert {m["dy"] for m in placed} <= {0, LANE_PX, -LANE_PX, 2 * LANE_PX, -2 * LANE_PX}


@has_a7
def test_overview_charts_build_in_both_themes(a7):
    from datetime import datetime, timezone

    dt = lambda t: datetime.fromtimestamp(t, timezone.utc)
    for pal in (DARK, LIGHT):
        chart = overview_timeline(["h"], {}, [], [], [{"host": "h", "t": 1.0, "when": dt(a7.start), "kind": "false",
                                                        "ip": "x", "attack_type": "y", "zone": "z", "verdict": "v"}],
                                  dt(a7.end), (dt(a7.start), dt(a7.end)), pal)
        spec = json.dumps(chart.to_dict(), ensure_ascii=False)
        assert '"type": "utc"' in spec and "τώρα" in spec
        topology([{"ip": "192.168.56.10", "short": ".10", "state": "blocked", "caption": "attacker · blocked"}],
                 pal).to_dict()


# --- the live tail (spec D5, B1) ------------------------------------------------------------------------

def test_tail_missing_empty_half_line_bad_json_and_truncate(tmp_path):
    path = tmp_path / "alerts.jsonl"
    tail = soc.LiveTail(path)
    assert tail.poll() == [] and "δεν υπάρχει" in tail.warning
    path.write_text("")
    assert tail.poll() == [] and tail.warning is None
    with open(path, "a", encoding="utf-8") as handle:
        handle.write('{"a": 1}\nnot json\n{"b": 2')  # a bad line and a half-written last line
    assert tail.poll() == [{"a": 1}] and tail.bad == 1
    with open(path, "a", encoding="utf-8") as handle:
        handle.write('}\n14:24:56.935 {"c": 3}\n')
    assert tail.poll() == [{"a": 1}, {"b": 2}, {"c": 3}]
    path.write_text('{"d": 4}\n')  # truncated and rewritten
    assert tail.poll() == [{"d": 4}] and tail.resets == 1


def test_tail_memory_is_bounded(tmp_path):
    path = tmp_path / "big.jsonl"
    path.write_text("".join(json.dumps({"i": i}) + "\n" for i in range(5000)))
    tail = soc.LiveTail(path, max_lines=100, chunk=4096)
    for _ in range(100):
        tail.poll()
    assert len(tail.lines) == 100 and tail.lines[-1] == {"i": 4999}


def test_live_source_survives_garbage(tmp_path):
    (tmp_path / "alerts.jsonl").write_text('{"src_ip": "x", "ts": "nope"}\n{"src_ip": "192.168.56.10", '
                                          '"ts": "bad", "window_end": "bad"}\n[1, 2]\n')
    (tmp_path / "mitigation.jsonl").write_text('{"event": "block_applied", "ip": "192.168.56.10", "t_applied": "x"}\n')
    (tmp_path / "hybrid-log.jsonl").write_text('{"src_ip": "192.168.56.10", "outcome": "decided", "logged_at": []}\n')
    (tmp_path / "stats.json").write_text("{not json")
    run = soc.LiveSource(tmp_path).load()
    assert run.alerts == [] and run.blocks == [] and run.live
    assert any("stats.json" in w for w in run.warnings)


# --- metrics = T1 of the eval-03 summary (spec B1, D3) ----------------------------------------------------

SUMMARY = ROOT / "experiments/evaluation-4a-eval03-summary.md"
has_eval03 = pytest.mark.skipif(not (ROOT / "data/evaluation/eval-03.labelled.jsonl").exists(),
                                reason="data/evaluation/eval-03 not present (gitignored)")


@has_eval03
def test_dashboard_numbers_are_the_t1_lines_of_the_summary():
    import os

    from ptyxiaki.dashboard import results

    old = os.getcwd()
    os.chdir(ROOT)
    try:
        data = results.eval03_detectors()
    finally:
        os.chdir(old)
    text = SUMMARY.read_text(encoding="utf-8")
    t1 = text[text.index("## T1 —"):text.index("### T1u")]
    rows = {}
    for line in t1.splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) > 6 and cells[1] == "eval-03":
            rows[cells[0]] = tuple(int(c) for c in cells[2:6])
    assert set(rows) == set(data.detectors)
    for name, detector in data.detectors.items():
        b = results.card(detector, "eval-03").counts
        assert (b.tp, b.fp, b.fn, b.tn) == rows[name], name


# --- D7: text from logs or the LLM is never markdown or HTML -------------------------------------------

EVIL = "<script>alert(1)</script> **bold** [link](http://x) :red[x]"


def _alert_card_app():
    from ptyxiaki.dashboard import ui

    ui.alert_card(0, "ΜΕΣΑΙΑ", "HTTP_FLOOD", "T1499", "Blocked", "blocked", "192.168.56.40", "client", "14:00:00",
                  "<script>alert(1)</script> **bold** [link](http://x) :red[x]", False,
                  "<script>alert(1)</script> **bold** [link](http://x) :red[x]", false_pill=True)


def test_untrusted_text_is_shown_as_plain_text():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_function(_alert_card_app)
    app.run()
    assert not app.exception
    assert EVIL in [t.value for t in app.text]
    for md in app.markdown:
        assert "<script>" not in md.value and "**bold**" not in md.value
    assert any("ψευδής" in str(getattr(b, "value", "")) or "ψευδής" in str(b.proto) for b in app.get("badge")) \
        or any("ψευδής" in md.value for md in app.markdown)


def test_static_css_and_html_hold_no_data_placeholders():
    folder = ROOT / "src/ptyxiaki/dashboard"
    for name in ("style.css", "theme-dark.css", "theme-light.css", "legend-timeline.html"):
        text = (folder / name).read_text(encoding="utf-8")
        assert not re.search(r"\{[a-z_]+\}|%s|\{\{", text), name


# --- the evaluation page, D4 (Recall–FPR = T1, eval-01/02, confusion, zones, «Γιατί;», a7) -----------------------

DEV_SUMMARY = ROOT / "experiments/evaluation-4a-dev-summary.md"
SUMMARY_3B = ROOT / "experiments/evaluation-3b-summary.md"
has_dev = pytest.mark.skipif(not (ROOT / "data/evaluation/eval-01.labelled.jsonl").exists(),
                             reason="data/evaluation/eval-01/02 not present (gitignored)")


def _t1_cells(path: Path) -> dict[tuple[str, str], list[str]]:
    text = path.read_text(encoding="utf-8")
    t1 = text[text.index("## T1 —"):text.index("### T1")]
    rows = {}
    for line in t1.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) > 9 and cells[1].startswith("eval-"):
            rows[(cells[0], cells[1])] = cells
    return rows


def _in_root(build):
    import os

    old = os.getcwd()
    os.chdir(ROOT)
    try:
        return build()
    finally:
        os.chdir(old)


@pytest.fixture(scope="module")
def eval03():
    from ptyxiaki.dashboard import results

    return _in_root(results.eval03_detectors)


@pytest.fixture(scope="module")
def dev():
    from ptyxiaki.dashboard import results

    return _in_root(results.dev_detectors)


@has_eval03
def test_recall_fpr_points_are_the_t1_cells_of_eval03_for_every_layout(eval03):
    from ptyxiaki.dashboard import results

    t1 = _t1_cells(SUMMARY)
    points = results.recall_fpr_points(eval03)
    assert {p.name for p in points} == {name for name, _ in t1}
    for p in points:
        cells = t1[(p.name, "eval-03")]
        b = p.counts
        # recall [95% CI] and FPR [95% CI] exactly as the summary prints them (compare.rate)
        assert cells[7] == f"{b.recall:.3f} ({b.tp}/{b.tp + b.fn}) [{p.recall_ci[0]:.3f}, {p.recall_ci[1]:.3f}]", p.name
        assert cells[9] == f"{b.fpr:.3f} ({b.fp}/{b.fp + b.tn}) [{p.fpr_ci[0]:.3f}, {p.fpr_ci[1]:.3f}]", p.name


@has_dev
def test_eval01_02_layouts_are_the_t1_lines_of_the_dev_and_3b_summaries(dev):
    from ptyxiaki.dashboard import results

    t1 = {**_t1_cells(SUMMARY_3B), **_t1_cells(DEV_SUMMARY)}
    for capture in ("eval-01", "eval-02"):
        points = results.recall_fpr_points(dev[capture])
        assert len(points) == 11
        for p in points:
            cells = t1[(p.name, capture)]
            b = p.counts
            assert tuple(int(c) for c in cells[2:6]) == (b.tp, b.fp, b.fn, b.tn), (p.name, capture)
            assert cells[7].startswith(f"{b.recall:.3f} ") and cells[9].startswith(f"{b.fpr:.3f} "), (p.name, capture)


@has_eval03
def test_confusion_matrix_has_seven_classes_and_agrees_with_the_binary_counts(eval03):
    from ptyxiaki.dashboard import results

    for name, detector in eval03.detectors.items():
        classes, matrix = results.confusion(detector, "eval-03")
        size = 8 if name.startswith("suricata") else 7  # + ATTACK_OTHER, as in the summary's detail
        assert classes[0] == "BENIGN" and len(classes) == size and all(len(row) == size for row in matrix)
        b = results.card(detector, "eval-03").counts
        assert matrix[0][0] == b.tn and sum(matrix[0][1:]) == b.fp
        assert sum(row[0] for row in matrix[1:]) == b.fn and sum(sum(row[1:]) for row in matrix[1:]) == b.tp, name


@has_eval03
def test_why_reads_the_hybrid_row_and_the_zone_band(eval03):
    from ptyxiaki.dashboard import results

    name = "hybrid gemma3:4b"
    outcomes = results.decision_outcomes(eval03.capture, eval03.detectors[name])
    assert sum(o == results.MISSED for o in outcomes.values()) == 12  # = FN of T1
    false = next(i for i, o in outcomes.items() if o == results.FALSE_ALARM)
    w = results.why(eval03, name, false)
    assert w.label == "BENIGN" and w.predicted != "BENIGN" and w.outcome == results.FALSE_ALARM
    assert w.route in ("ESCALATE", "CONFIRM", "CLEAR_ATTACK") and w.decided_by
    assert {rule for rule, *_ in w.zones} == {"ssh_bruteforce", "http_flood"}
    rules = results.why(eval03, "rules", false)
    assert rules.reason is None and rules.decided_by == "κανόνες"


def test_zone_band_edges_follow_the_frozen_semantics():
    from ptyxiaki.dashboard import results

    zone = _in_root(results.zones).zones["http_flood"]  # [45, 78), threshold 78, confirm 98
    assert results.zone_band(44.9, zone).startswith("κάτω")
    assert results.zone_band(45, zone).startswith("ESCALATE") and results.zone_band(77.9, zone).startswith("ESCALATE")
    assert results.zone_band(78, zone).startswith("CONFIRM") and results.zone_band(98, zone) == "CLEAR_ATTACK"


@has_dev
def test_source_series_uses_the_rule_values_and_compare_leaves_out_filtered_sources(dev):
    from ptyxiaki.dashboard import results
    from ptyxiaki.detect.hybrid.zones import ZONE_VALUES

    data = dev["eval-01"]
    series = _in_root(lambda: results.source_series(data.capture.records, "192.168.56.40"))
    assert series and all(row["http_flood"] == ZONE_VALUES["http_flood"](data.capture.records[row["key"]])
                          for row in series)
    episodes, decisions, _parts, hosts = results.compare_rows(
        data.capture, ("A", data.detectors["rules"]), ("B", data.detectors["hybrid gemma3:4b"]))
    assert hosts == ["A · .10 attacker", "A · .40 client", "B · .10 attacker", "B · .40 client"]
    assert len({d["key"] for d in decisions}) == len(decisions)
    assert all(d["host"] in hosts for d in decisions) and all(e["host"] in hosts for e in episodes)


@has_dev
def test_d4_charts_build_in_both_themes(dev):
    from ptyxiaki.dashboard import charts, results

    data = dev["eval-02"]
    z = _in_root(results.zones).zones
    series = _in_root(lambda: results.source_series(
        data.capture.records, "192.168.56.10", results.decision_outcomes(data.capture, data.detectors["rules"])))
    for pal in (DARK, LIGHT):
        spec = json.dumps(charts.recall_fpr(results.recall_fpr_points(data), "rules", "gemma3:4b", pal).to_dict(),
                          ensure_ascii=False)
        assert "Κανόνες" in spec and "0,870 (60/69)" in spec  # rules eval-02 recall 60/69, the decimal comma in the tooltip
        charts.confusion_heatmap(*results.confusion(data.detectors["rules"], "eval-02"), pal).to_dict()
        charts.source_series(series, [], "packet_rate", "πακέτα / s", pal).to_dict()
        assert '"type": "utc"' in json.dumps(
            charts.source_series(series, [], "ssh_bruteforce", "SSH", pal, zone=z["ssh_bruteforce"]).to_dict())


def test_a7_records_are_optional(tmp_path, monkeypatch):
    from ptyxiaki.dashboard import results

    monkeypatch.chdir(tmp_path)
    assert results.a7_records() is None  # spec T3: "δεν υπάρχουν δεδομένα", never a crash


@has_a7
def test_every_a7_counter_has_a_greek_label(a7):
    for name in a7.summary:
        assert soc.counter_label(name) != "Μετρητής του detector", name
    assert soc.counter_value(530.0) == "530" and soc.counter_value(788.1) == "788,1"


# --- review of 03/11/2026: each test failed before its fix ------------------------------------------------

def test_an_operator_unblock_ends_the_block_on_every_page():
    # Review finding 1: `unblocked` was ignored, so the IP stayed "blocked" until its TTL ran out.
    ip = "192.168.56.40"
    mitigation = [{"event": "block_applied", "ip": ip, "attack_type": "HTTP_FLOOD", "t_applied": 1000.0, "ttl": 600},
                  {"event": "unblocked", "ip": ip, "t_applied": 1030.0}]
    run = soc.build_run("live", [], mitigation, [], [], {}, [], live=True)
    assert [(b.start, b.end) for b in run.blocks] == [(1000.0, 1030.0)]
    assert soc.node_state(run, ip, 1100.0) == "normal" and soc.active_blocks(run, 1100.0) == []
    assert soc.node_state(run, ip, 1010.0) == "blocked"
    assert not any(e.tag == "BLOCK_EXPIRED" for e in run.events)  # the UNBLOCKED event says it, no TTL expiry


def test_a_selected_row_follows_its_alert_when_rows_change():
    # Review finding 5: the selected position pointed at another alert after a refresh, or past the end.
    ids = ["c", "b", "a"]
    assert soc.stable_pick(ids, [1], None) == "b"
    assert soc.stable_pick(["d", "c", "b", "a"], [], "b") == "b"  # new rows: the widget is new, the pick stays
    assert soc.stable_pick(["a"], [5], "x") == "a"  # out of range and gone: the first row, never IndexError
    assert soc.stable_pick([], [0], "x") is None


def test_reject_text_states_the_detectors_silence():
    assert "10′" in soc.reject_text(3, "192.168.56.40", 600)
    assert "1′" in soc.reject_text(3, "192.168.56.40", 60) and "10′" not in soc.reject_text(3, "192.168.56.40", 60)
    assert "45 s" in soc.reject_text(3, "192.168.56.40", 45)
    assert "δεν σιγούν" in soc.reject_text(3, "192.168.56.40", 0)


@has_eval03
def test_recall_fpr_names_of_two_layouts_at_the_same_recall_do_not_overlap(eval03):
    # Review finding 7: both names sat at the same offset, on top of each other at recall 0,919.
    from ptyxiaki.dashboard import charts, results

    spec = charts.recall_fpr(results.recall_fpr_points(eval03), "hybrid gemma3:4b", "hybrid gemini-3.8-flash",
                             DARK).to_dict()
    named = [layer["mark"] for layer in spec["layer"]
             if isinstance(layer.get("mark"), dict) and layer["mark"].get("type") == "text" and "dy" in layer["mark"]]
    assert len(named) == 2 and named[0]["dy"] * named[1]["dy"] < 0  # one above its point, one below


# --- final review of 03/11/2026 -----------------------------------------------------------------------------

def test_two_alerts_of_one_window_get_different_row_ids():
    # Final review finding 1: `ip|window_end|t` was shared by two alerts of one window, so «Γιατί;» opened the first.
    ids = soc.unique_ids(["a|1|1|SYN_FLOOD", "a|1|1|SYN_FLOOD", "b|2|2|PORT_SCAN"])
    assert len(set(ids)) == 3 and ids[0] == "a|1|1|SYN_FLOOD"
    assert soc.stable_pick(ids, [1], None) == ids[1] and ids.index(ids[1]) == 1


def test_deselecting_a_row_in_the_same_table_drops_the_remembered_pick():
    # Final review finding 6: an empty selection of the SAME widget is a deselect, not a refresh.
    assert soc.stable_pick(["c", "b", "a"], [], "b", fresh=False) == "c"
    assert soc.stable_pick(["d", "c", "b", "a"], [], "b", fresh=True) == "b"


# --- the replay clock (amendment of 03/11/2026) -------------------------------------------------------------

def _replay_files(tmp_path, offset):
    base = soc.epoch("2026-11-02T14:00:00Z")
    (tmp_path / "manifest.jsonl").write_text(json.dumps(
        {"attack_type": "HTTP_FLOOD", "src_ip": "192.168.56.10", "t_start": "2026-11-02T14:00:00Z",
         "t_end": "2026-11-02T14:00:30Z"}) + "\n")
    (tmp_path / "alerts.jsonl").write_text(json.dumps(
        {"src_ip": "192.168.56.10", "ts": "2026-11-02T14:00:04Z", "window_end": "2026-11-02T14:00:06Z",
         "attack_type": "HTTP_FLOOD", "evidence": {"route": "ESCALATE"}}) + "\n")
    wall = base + offset
    (tmp_path / "mitigation.jsonl").write_text(json.dumps(
        {"event": "block_applied", "ip": "192.168.56.10", "attack_type": "HTTP_FLOOD", "window_end": "2026-11-02T14:00:06Z",
         "t_alert": wall + 6.5, "t_applied": wall + 7.0, "ttl": 120}) + "\n")
    (tmp_path / "hybrid-log.jsonl").write_text("")
    (tmp_path / "stats.json").write_text(json.dumps({"v": 1, "traffic_offset": offset, "counters": {}}))
    return base


def test_a_replay_shows_its_traffic_times_on_the_runs_clock(tmp_path, monkeypatch):
    offset = 86400.0 * 2 + 3725.0
    base = _replay_files(tmp_path, offset)
    # A live run ends at time.time(): pin it 60 s into the shifted replay, or the test fails once the wall clock
    # passes 2026-11-04 16:02 UTC (it did on 04/11).
    monkeypatch.setattr(soc, "time", SimpleNamespace(time=lambda: base + offset + 60))
    run = soc.LiveSource(tmp_path, tmp_path / "manifest.jsonl").load()
    assert run.traffic_offset == offset
    assert run.episodes[0].t_start == base + offset and run.alerts[0].window_start == base + 4 + offset
    assert run.alerts[0].in_episode
    k = soc.kpis(run, base + offset + 60)
    assert [(n, round(v, 1)) for n, v in k.ttb_parts] == [("HTTP", 7.0)]  # attack -> block with the same offset
    detail = soc.incident_details(run, base + offset + 60)[0]
    assert detail.first_block is not None and detail.block_state == "ενεργό"
    assert run.end - run.start < 3600  # one run, not two days apart
    assert soc.shifted_label("LIVE · b3", run.traffic_offset) == \
        "LIVE · b3 · χρόνοι κίνησης μετατοπισμένοι κατά +2 ημ. 01:02:05"


def test_without_an_offset_nothing_moves_and_bad_offsets_are_ignored(tmp_path):
    base = _replay_files(tmp_path, 0.0)
    (tmp_path / "stats.json").write_text('{"v": 1, "counters": {}}')
    run = soc.LiveSource(tmp_path, tmp_path / "manifest.jsonl").load()
    assert run.traffic_offset is None and run.episodes[0].t_start == base
    assert soc.shifted_label("LIVE · b3", None) == "LIVE · b3"
    for bad in ('"x"', "Infinity", "1e12", "true"):
        assert soc.traffic_offset(json.loads('{"traffic_offset": ' + bad + "}")) is None
    assert soc.offset_text(-12.4) == "−00:00:12"


# --- B3 attempt 1 (04/11): bugs 2-4 --------------------------------------------------------------

B3 = ROOT / "experiments" / "dashboard" / "b3"
A7_MANIFEST = ROOT / "experiments" / "hybrid" / "a7" / "a7-demo.manifest.jsonl"
has_b3 = pytest.mark.skipif(not (B3 / "alerts.jsonl").exists() or not A7_MANIFEST.exists(),
                            reason="experiments/dashboard/b3 not present")


@has_b3
def test_live_mttd_with_approve_is_the_pendings_creation_like_t8s_t_alert():
    # Bug 3: with --llm-block approve the mitigation log holds block_pending (no t_alert), so T8 found no
    # detection and the MTTD tile said "— χωρίς manifest". The user's definition (04/11): with approve the
    # decision time is the pending's creation (`t` of its first block_pending), as t_alert is with auto, on the
    # MTTD tile and on Περιστατικά alike; the window end stays a secondary line. B3 #1: 11.5 / 7.1 s.
    run = soc.LiveSource(B3, A7_MANIFEST).load()
    assert len(run.episodes) == 2 and not run.warnings
    k = soc.kpis(run, run.end)
    assert [n for n, _ in k.mttd_parts] == ["SSH", "HTTP"]
    assert [round(v, 1) for _, v in k.mttd_parts] == [11.5, 7.1]
    found = {d.incident.attack_type: d for d in soc.incident_details(run, run.end) if d.incident.in_manifest}
    for name, kind in (("SSH", "SSH_BRUTEFORCE"), ("HTTP", "HTTP_FLOOD")):
        d = found[kind]
        assert dict(k.mttd_parts)[name] == pytest.approx(d.first_alert.t - d.incident.start)
    assert round(found["SSH_BRUTEFORCE"].first_alert.window_end - found["SSH_BRUTEFORCE"].incident.start, 1) == 7.0
    assert round(found["HTTP_FLOOD"].first_alert.window_end - found["HTTP_FLOOD"].incident.start, 1) == 3.0
    assert k.ttb_parts == [] and k.blocks == []  # no block in B3: the tile says so (κανένα block), not "χωρίς manifest"


def test_a_pendings_creation_is_the_alerts_time_else_t_alert_else_the_window_end():
    line = {"ts": "2026-11-02T14:25:34Z", "window_end": "2026-11-02T14:25:36Z", "src_ip": "192.168.56.10",
            "attack_type": "SSH_BRUTEFORCE", "evidence": {"route": "ESCALATE"}}
    end = soc.safe_epoch(line["window_end"])
    pending = [{"event": "block_pending", "ip": "192.168.56.10", "window_end": line["window_end"], "t": end + 4.5,
                "refreshed": False},
               {"event": "block_pending", "ip": "192.168.56.10", "window_end": line["window_end"], "t": end + 9.0,
                "refreshed": True}]
    assert soc.build_run("x", [], pending, [], [line], {}, [], live=True).alerts[0].t == end + 4.5
    auto = [{"event": "block_applied", "ip": "192.168.56.10", "window_end": line["window_end"], "t_alert": end + 3.0,
             "t_applied": end + 3.3, "ttl": 120}]
    assert soc.build_run("x", [], auto, [], [line], {}, [], live=True).alerts[0].t == end + 3.0
    assert soc.build_run("x", [], [], [], [line], {}, [], live=True).alerts[0].t == end


# --- B3 attempt 2 (04/11): the Overview MTTD under --llm-block approve ----------------------------------------
# With approve, the worker stamps t_alert when the operator's "Ναι" hands the alert over, so T8's first event
# (block_applied) dates the detection at the approval: the Overview showed SSH 41.9 / HTTP 17.7 s while
# Περιστατικά showed +12.0 / +7.1 s. The user's definition (04/11): an episode's MTTD is the earlier of T8's
# first t_alert and the `t` of the first block_pending (refreshed: false) of its source within its span.

IP10 = "192.168.56.10"
T0 = "2026-11-02T14:00:00Z"


def _iso(base: float, s: float) -> str:
    return soc.datetime_utc(base + s).strftime("%Y-%m-%dT%H:%M:%SZ")


def _approve_files(tmp_path, alerts, mitigation):
    """One SSH episode of .10 at T0 (30 s); alerts as (window_start s); mitigation events with times in s from T0."""
    base = soc.epoch(T0)
    (tmp_path / "manifest.jsonl").write_text(json.dumps(
        {"attack_type": "SSH_BRUTEFORCE", "src_ip": IP10, "t_start": T0, "t_end": _iso(base, 30)}) + "\n")
    (tmp_path / "alerts.jsonl").write_text("".join(json.dumps(
        {"src_ip": IP10, "ts": _iso(base, s), "window_end": _iso(base, s + 2), "attack_type": "SSH_BRUTEFORCE",
         "rule": "ssh_bruteforce", "evidence": {"route": "ESCALATE"}}) + "\n" for s in alerts))
    lines = []
    for e in mitigation:
        e = dict(e, ip=IP10, attack_type="SSH_BRUTEFORCE", rule="ssh_bruteforce")
        if "w" in e:
            w = e.pop("w")
            e["window_start"], e["window_end"] = _iso(base, w), _iso(base, w + 2)
        for key in ("t", "t_alert", "t_applied"):
            if key in e:
                e[key] = base + e[key]
        lines.append(json.dumps(e) + "\n")
    (tmp_path / "mitigation.jsonl").write_text("".join(lines))
    (tmp_path / "hybrid-log.jsonl").write_text("")
    (tmp_path / "stats.json").write_text(json.dumps({"v": 1, "counters": {}}))
    return base


def _load(tmp_path, monkeypatch, base):
    monkeypatch.setattr(soc, "time", SimpleNamespace(time=lambda: base + 300))
    return soc.LiveSource(tmp_path, tmp_path / "manifest.jsonl").load()


def test_approve_mttd_is_the_pendings_creation_not_the_approval(tmp_path, monkeypatch):
    # pending (5 s) -> refresh x2 (8, 11 s) -> approve (30 s) -> block_applied with t_alert = the approval
    base = _approve_files(tmp_path, [1, 4, 7], [
        {"event": "block_pending", "id": 1, "w": 1, "refreshed": False, "t": 5.0},
        {"event": "block_pending", "id": 1, "w": 4, "refreshed": True, "t": 8.0},
        {"event": "block_pending", "id": 1, "w": 7, "refreshed": True, "t": 11.0},
        {"event": "pending_approved", "id": 1, "w": 7, "user": "kostas", "t": 30.0},
        {"event": "block_applied", "w": 7, "t_alert": 30.0, "t_applied": 30.3, "ttl": 120},
    ])
    run = _load(tmp_path, monkeypatch, base)
    k = soc.kpis(run, base + 300)
    assert [(n, round(v, 1)) for n, v in k.mttd_parts] == [("SSH", 5.0)]
    assert [(n, round(v, 1)) for n, v in k.ttb_parts] == [("SSH", 30.3)]  # attack -> block keeps the operator
    # every alert is dated by its own block_pending, not by the approval that blocked its window
    assert sorted(round(a.t - base, 1) for a in run.alerts) == [5.0, 8.0, 11.0]
    detail = soc.incident_details(run, base + 300)[0]
    assert round(detail.first_alert.t - detail.incident.start, 1) == 5.0


def test_approve_mttd_counts_a_first_pending_that_expired(tmp_path, monkeypatch):
    base = _approve_files(tmp_path, [1, 40], [
        {"event": "block_pending", "id": 1, "w": 1, "refreshed": False, "t": 5.0},
        {"event": "pending_expired", "id": 1, "w": 1, "t": 125.0},
        {"event": "block_pending", "id": 2, "w": 40, "refreshed": False, "t": 44.0},
        {"event": "pending_approved", "id": 2, "w": 40, "user": "kostas", "t": 60.0},
        {"event": "block_applied", "w": 40, "t_alert": 60.0, "t_applied": 60.2, "ttl": 120},
    ])
    k = soc.kpis(_load(tmp_path, monkeypatch, base), base + 300)
    assert [(n, round(v, 1)) for n, v in k.mttd_parts] == [("SSH", 5.0)]


def test_a_rules_block_before_the_first_pending_is_the_detection(tmp_path, monkeypatch):
    # CONFIRM / CLEAR_ATTACK block at once even with approve: T8's t_alert then comes first
    base = _approve_files(tmp_path, [1, 4], [
        {"event": "block_applied", "w": 1, "t_alert": 3.0, "t_applied": 3.2, "ttl": 120},
        {"event": "block_pending", "id": 1, "w": 4, "refreshed": False, "t": 6.0},
    ])
    k = soc.kpis(_load(tmp_path, monkeypatch, base), base + 300)
    assert [(n, round(v, 1)) for n, v in k.mttd_parts] == [("SSH", 3.0)]


def test_a_pending_outside_the_span_or_after_the_replay_time_does_not_count(tmp_path, monkeypatch):
    base = _approve_files(tmp_path, [-20, 200], [
        {"event": "block_pending", "id": 1, "w": -20, "refreshed": False, "t": -16.0},  # before t_start
        {"event": "block_pending", "id": 2, "w": 200, "refreshed": False, "t": 204.0},  # after t_end + 60 s
    ])
    run = _load(tmp_path, monkeypatch, base)
    assert soc.kpis(run, base + 300).mttd_parts == []
    base = _approve_files(tmp_path, [1], [{"event": "block_pending", "id": 1, "w": 1, "refreshed": False, "t": 5.0}])
    run = _load(tmp_path, monkeypatch, base)
    assert soc.kpis(run, base + 4).mttd_parts == []  # the replay has not reached the pending yet
    assert [(n, round(v, 1)) for n, v in soc.kpis(run, base + 5).mttd_parts] == [("SSH", 5.0)]


B3_2 = ROOT / "experiments" / "dashboard" / "b3-2"
has_b3_2 = pytest.mark.skipif(not (B3_2 / "alerts.jsonl").exists() or not A7_MANIFEST.exists(),
                              reason="experiments/dashboard/b3-2 not present")


@has_b3_2
def test_b3_attempt2_overview_mttd_matches_the_incidents_page():
    run = soc.LiveSource(B3_2, A7_MANIFEST).load()
    assert len(run.episodes) == 2 and not run.warnings
    k = soc.kpis(run, run.end)
    assert [(n, round(v, 1)) for n, v in k.mttd_parts] == [("SSH", 12.0), ("HTTP", 7.1)]
    assert [(n, round(v, 1)) for n, v in k.ttb_parts] == [("SSH", 42.1), ("HTTP", 18.0)]
    found = {d.incident.attack_type: d for d in soc.incident_details(run, run.end) if d.incident.in_manifest}
    for name, kind in (("SSH", "SSH_BRUTEFORCE"), ("HTTP", "HTTP_FLOOD")):
        assert dict(k.mttd_parts)[name] == pytest.approx(found[kind].first_alert.t - found[kind].incident.start)


def _results_app():
    import streamlit as st

    from ptyxiaki.dashboard.page_results import results_page

    pages = {"evaluation": st.Page(results_page, title="Αξιολόγηση", url_path="results", default=True)}
    st.session_state["pages"] = pages
    st.session_state["nav_slot"] = st.sidebar.container()
    st.navigation(list(pages.values()), position="hidden").run()


@pytest.mark.parametrize("capture", ["eval-03", "eval-01", "eval-02"])
def test_evaluation_page_warns_when_the_evaluation_data_is_not_on_this_machine(tmp_path, monkeypatch, capture):
    # Bug 2: on the Defender (no data/evaluation/) the page died with CompareError: manifest ... not found.
    from streamlit.testing.v1 import AppTest

    monkeypatch.chdir(tmp_path)
    app = AppTest.from_function(_results_app, default_timeout=30)
    app.run()
    if capture != "eval-03":
        app.selectbox(key="capture").set_value(capture).run()
    assert not app.exception
    assert any("Δεν υπάρχουν δεδομένα αξιολόγησης σε αυτό το μηχάνημα" in w.value for w in app.warning)


def _overview_app():
    from types import SimpleNamespace

    import streamlit as st

    from ptyxiaki.dashboard import pages_soc
    from ptyxiaki.dashboard.page_overview import overview_page

    st.session_state["args"] = SimpleNamespace(live_dir=st.session_state["test_dir"], manifest=None, console=True)
    pages = {"overview": st.Page(overview_page, title="Επισκόπηση", default=True),
             "response": st.Page(pages_soc.response_page, title="Απόκριση", url_path="response")}
    st.session_state["pages"] = pages
    st.session_state["nav_slot"] = st.sidebar.container()
    st.navigation(list(pages.values()), position="hidden").run()


def test_overview_pending_card_links_to_the_response_page_with_the_console_on(tmp_path, monkeypatch):
    # Bug 4: with --console the card said "μόνο σε συνδεδεμένη κονσόλα (--console)"; it now points to Απόκριση.
    import time
    from types import SimpleNamespace

    from streamlit.testing.v1 import AppTest

    from ptyxiaki.dashboard import frame

    live = tmp_path / "live"
    (live / "console" / "requests").mkdir(parents=True)
    now = time.time()
    pending = {"id": 3, "ip": "192.168.56.40", "attack_type": "HTTP_FLOOD", "route": "ESCALATE", "zone": None,
               "created": now - 2, "expires": now + 118}
    (live / "console" / "pending.json").write_text(json.dumps({"v": 1, "updated": now, "pending": [pending],
                                                               "silenced": [], "blocks": []}), encoding="utf-8")
    (live / "stats.json").write_text(json.dumps({"v": 1, "heartbeat": now, "counters": {}}), encoding="utf-8")

    def stop(_seconds):
        import streamlit as st

        st.stop()

    monkeypatch.setattr(frame, "time", SimpleNamespace(time=time.time, sleep=stop))
    app = AppTest.from_function(_overview_app, default_timeout=30)
    app.session_state["test_dir"] = str(live)
    app.run()  # no operator logged in in this session
    assert not app.exception
    texts = [c.value for c in app.caption]
    assert not any("μόνο σε συνδεδεμένη κονσόλα" in x for x in texts)
    links = [e for e in app.get("page_link") if "Απόκριση" in str(e.proto)]
    assert links, "the pending card has no link to Απόκριση"
