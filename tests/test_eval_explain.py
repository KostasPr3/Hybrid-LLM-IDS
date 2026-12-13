"""Phase 3B E6: the automatic reason check, the sample and the blind rating sheet.

All inputs are synthetic; the evaluation captures and predictions are never read here.
"""

import csv

import pytest

from ptyxiaki.eval.explain import (
    SHEET_HEADERS,
    Item,
    _item_row,
    build_sheet,
    check_reason,
    draw_sample,
    outcome,
    render_features,
    write_csv,
)


def features(**overrides):
    base = {
        "packet_count": 370, "packet_rate": 185.0, "window_seconds": 2.0, "syn_count": 448, "ack_count": 307,
        "syn_ack_ratio": 0.07692307692307693, "unique_ports": 3, "conns_per_ip": 3,
        "protocol_counts": {"tcp": 367, "udp": 0, "icmp": 3}, "new_conns": 60,
        "new_conns_per_port": {"80": 59, "22": 1}, "completed_conns_per_port": {"80": 59, "22": 1},
        "http_requests": 59, "recent_horizon_seconds": 60.0,
        "recent_new_conns_per_port": {"80": 59, "22": 6}, "recent_completed_conns_per_port": {"22": 6},
    }
    base.update(overrides)
    return base


def flags(reason, truncated=False, **overrides):
    result = check_reason(reason, features(**overrides), truncated)
    return result.wrong_field, result.wrong_number


@pytest.mark.parametrize("reason", [
    "syn_count 448, ack_count 307, unique_ports 3: a busy client.",
    "syn_count ~450 with new_conns 60",          # rounded to tens
    "syn_ack_ratio 0.077 is low",                # the prompt's 3 decimals
    "syn_ack_ratio 0.07",                        # truncated to the written decimals
    "packet_rate 185 and http_requests=59",
    "completed_conns_per_port 22:1, 80:59",       # pair list bound to one field
    "recent_completed_conns_per_port {\"22\": 6} within 60 s",
    "6 completed SSH connections in 60 s to port 22",
    "SYN_FLOOD unlikely: 60 new_conns all completed",
    "syn_count over 400",                         # comparison
    "udp 0, icmp 3, tcp 367",
    "99% tcp",                                    # protocol share 367/370
    "recent_completed_conns 6 on port 22",        # short per-port name
    "recent_completed_conns_per_port 22 is 6: repeated SSH logins.",
    "new_conns is 60 with 448 syn_ack replies",   # syn_ack is a name for syn_count (user decision)
    "recent_new_conns_per_port for port 22 is 6 and 80 is 59",
])
def test_correct_reasons_are_not_flagged(reason):
    assert flags(reason) == (False, False)


@pytest.mark.parametrize("reason", [
    "completed_conns 0: nothing completed",       # the sum of an empty dict is 0
])
def test_empty_dict_sums_to_zero(reason):
    assert flags(reason, completed_conns_per_port={}) == (False, False)


@pytest.mark.parametrize("reason, field, number", [
    ("syn_count 900 indicates a flood", False, True),
    ("syn_count 500", False, True),               # 448 rounds to 450, not 500
    ("completed_conns_per_port 22:3", False, True),
    ("new_conns_per_port 443:59", False, True),
    ("port 443 probed", False, True),             # an unbound port that is not in the record
    ("syn_rate 5 is high", True, True),           # not a feature; 5 then checked against the whole record
    ("traffic from 192.168.56.10", False, True),
    ("ack_count 60", False, True),                # a constant bound to a field is checked
    ("http_requests over 100", False, True),
    ("syn_ack 94 replies", False, True),          # the alias is checked against syn_count
    ("recent_new_conns_per_port 22 is 59: repeated SSH logins.", False, True),  # 59 is port 80's count
    ("recent_new_conns_per_port 22 is 6 and 80 is 6", False, True),
    ("packet_count 100", False, True),            # 100 would need 370 rounded to hundreds: one significant figure
    ("ack_count 310", False, False),              # 307 rounded to tens
])
def test_wrong_reasons_are_flagged(reason, field, number):
    wrong_field, wrong_number = flags(reason)
    assert wrong_field is field
    assert wrong_number is number


def test_unknown_field_number_falls_back_to_the_pool():
    assert flags("syn_rate 448") == (True, False)
    assert flags("syn_rate 5") == (True, True)


def test_cut_number_at_the_end_of_a_truncated_reason_is_not_checked():
    assert flags("syn_count 448 and ack_count 30", truncated=True) == (False, False)
    assert flags("syn_count 448 and ack_count 30", truncated=False) == (False, True)


def test_approximation_word_allows_five_percent():
    assert flags("packet_count about 380") == (False, False)
    assert flags("packet_count 380") == (False, True)


def test_outcome_is_binary():
    assert outcome("SYN_FLOOD", "PORT_SCAN") == "TP"
    assert outcome("SYN_FLOOD", "BENIGN") == "FN"
    assert outcome("BENIGN", "UDP_FLOOD") == "FP"
    assert outcome("BENIGN", "BENIGN") == "TN"


def make_items(model, kind, count, parsed=True):
    items = []
    for n in range(count):
        record = {"ts": f"2026-10-17T11:{n // 60:02d}:{n % 60:02d}Z", "window_end": "x", "src_ip": "192.168.56.10",
                  "features": features()}
        row = {"label_pred": "BENIGN" if kind in ("FN", "TN") else "SYN_FLOOD", "reason": f"syn_count 448 #{n}",
               "parse_ok": parsed, "confidence": 0.9}
        true_label = "BENIGN" if kind in ("FP", "TN") else "SYN_FLOOD"
        items.append(Item(model, "eval-01", record, row, true_label, row["label_pred"], kind))
    return items


def test_sample_caps_each_outcome_and_is_deterministic():
    def build():
        return (make_items("a", "FP", 100) + make_items("a", "FN", 5) + make_items("a", "FN", 3, parsed=False)
                + make_items("a", "TP", 50) + make_items("a", "TN", 20) + make_items("b", "FP", 10)
                + make_items("b", "TP", 12))

    first = draw_sample(build(), ["a", "b"])
    second = draw_sample(build(), ["a", "b"])
    assert [(i.model, i.reason) for i in first] == [(i.model, i.reason) for i in second]
    counts = {(m, k): sum(1 for i in first if i.model == m and i.outcome == k) for m in "ab" for k in ("FP", "FN", "TP")}
    assert counts == {("a", "FP"): 40, ("a", "FN"): 5, ("a", "TP"): 30, ("b", "FP"): 10, ("b", "FN"): 0,
                      ("b", "TP"): 12}
    assert [i.sample_id for i in first] == [f"R{n:03d}" for n in range(1, len(first) + 1)]
    assert [i.model for i in first] != sorted(i.model for i in first)  # shuffled across models


def test_record_rendering_has_no_address_or_label():
    text = render_features(features())
    assert "192.168" not in text and "SYN_FLOOD" not in text
    assert "syn_ack_ratio: 0.077" in text
    assert "completed_conns_per_port: 80:59, 22:1" in text
    assert "protocol_counts: tcp 367, udp 0, icmp 3" in text


def test_sheet_is_blind(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    sample = draw_sample(make_items("gemma3:4b", "FP", 3) + make_items("gemini-3.8-flash", "TP", 3),
                         ["gemma3:4b", "gemini-3.8-flash"])
    path = tmp_path / "sheet.xlsx"
    assert build_sheet(sample, "# Οδηγός\n\n| a | b |\n|---|---|\n| 1 | 2 |\n", path) == 6
    book = openpyxl.load_workbook(path)
    assert book.sheetnames == ["Οδηγός", "Πεδία", "Βαθμολόγηση"]
    glossary = [row[0].value for row in book["Πεδία"].iter_rows(min_row=3)]
    assert glossary[0] == "Fields of a record (all counts are for the current window unless the name starts with recent_):"
    assert any(line.startswith("- syn_count: TCP packets with the SYN flag set, SYN-ACK replies included.") for line in glossary)
    assert book.active.title == "Βαθμολόγηση"
    sheet = book["Βαθμολόγηση"]
    assert tuple(cell.value for cell in sheet[1]) == SHEET_HEADERS
    text = " ".join(str(cell.value) for row in sheet.iter_rows() for cell in row if cell.value is not None)
    for leak in ("gemma", "gemini", "192.168", "TP", "FP", "2026-10-17"):
        assert leak not in text
    assert sheet.data_validations.dataValidation[0].formula1 == '"Σ,Μ,Ε"'

    key = tmp_path / "key.csv"
    write_csv([_item_row(item) for item in sample], ("id", "model", "outcome"), key)
    with open(key, encoding="utf-8") as handle:
        assert {row["model"] for row in csv.DictReader(handle)} == {"gemma3:4b", "gemini-3.8-flash"}


def graded_rows():
    rows = []
    for n, (model, kind, grade, comment) in enumerate([
        ("gemma3:4b", "FP", "H", "ACK υψηλό."), ("gemma3:4b", "FP", "H", "ack  υψηλό"), ("gemma3:4b", "TP", "C", ""),
        ("gemma3:4b", "FN", "P", ""), ("gemini-3.8-flash", "TP", "C", ""), ("gemini-3.8-flash", "FP", "P", "αγνοεί UDP"),
    ], 1):
        rows.append({"id": f"R{n:03d}", "model": model, "outcome": kind, "grade": grade, "comment": comment,
                     "true_label": "BENIGN", "label_pred": "SYN_FLOOD", "record": "syn_count: 448\nack_count: 307",
                     "reason": f"syn_count 448 #{n}", "wrong_number": "0", "wrong_field": "0"})
    return rows


def test_comments_are_counted_after_trimming_and_folding():
    from ptyxiaki.eval.explain import comment_key

    assert comment_key(" ACK υψηλό. ") == comment_key("ack  υψηλό")
    assert comment_key("αγνοεί UDP") != comment_key("ACK υψηλό")


def test_examples_are_one_h_and_p_per_model_then_one_c():
    from ptyxiaki.eval.explain import pick_examples

    picked = pick_examples(graded_rows(), ["gemma3:4b", "gemini-3.8-flash"])
    assert [(r["model"], r["grade"]) for r in picked] == [
        ("gemma3:4b", "H"), ("gemma3:4b", "P"), ("gemini-3.8-flash", "P"), (picked[-1]["model"], "C")]
    assert picked == pick_examples(list(reversed(graded_rows())), ["gemma3:4b", "gemini-3.8-flash"])


def test_join_key_refuses_a_sheet_that_does_not_match():
    from ptyxiaki.eval.explain import join_key

    key = [{"id": "R001", "model": "a", "label_pred": "BENIGN"}]
    assert join_key([{"id": "R001", "label_pred": "BENIGN", "grade": "C"}], key)[0]["model"] == "a"
    with pytest.raises(ValueError):
        join_key([{"id": "R002", "label_pred": "BENIGN", "grade": "C"}], key)
    with pytest.raises(ValueError):
        join_key([{"id": "R001", "label_pred": "SYN_FLOOD", "grade": "C"}], key)


def test_report_counts_grades_comments_and_flags():
    from collections import Counter

    from ptyxiaki.eval.explain import render_report

    checks = [{"model": "gemma3:4b", "outcome": "FP", "wrong_number": "1", "wrong_field": "0"},
              {"model": "gemma3:4b", "outcome": "TN", "wrong_number": "0", "wrong_field": "0"}]
    lines = render_report(graded_rows(), checks, Counter({("gemini-3.8-flash", "TN"): 3}),
                          ["gemma3:4b", "gemini-3.8-flash"], {"sheet": "s", "key": "k", "check": "c"})
    text = "\n".join(lines)
    assert "| gemma3:4b | FP | 2 | 0.000 (0/2) [0.000, 0.658] | 0.000 (0/2) [0.000, 0.658] | 1.000 (2/2) [0.342, 1.000] |" in text
    assert "| ACK υψηλό. | 2 | H 2 | gemma3:4b 2 | FP 2 | R001, R002 |" in text
    assert "| gemma3:4b | FP | 1 | 1.000 (1/1)" in text
    assert "| gemini-3.8-flash | all | 0 | n/a (0/0) | n/a (0/0) | n/a (0/0) | 3 |" in text


def test_section_replaces_itself_or_goes_before_the_detail():
    from ptyxiaki.eval.explain import SECTION, splice_section

    summary = "# S\n\n## T5\n\nx\n\n## Detail per detector (E3.1, after the filter)\n\ny\n"
    first = splice_section(summary.replace(" (E3.1, after the filter)", ""), [SECTION, "", "one", ""])
    assert first == "# S\n\n## T5\n\nx\n\n" + SECTION + "\n\none\n\n## Detail per detector\n\ny\n"
    assert splice_section(first, [SECTION, "", "two", ""]) == first.replace("one", "two")


def test_grades_are_read_from_the_rating_tab(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    from ptyxiaki.eval.explain import read_grades

    sample = draw_sample(make_items("gemma3:4b", "FP", 2), ["gemma3:4b"])
    path = tmp_path / "sheet.xlsx"
    build_sheet(sample, "# Οδηγός\n", path)
    book = openpyxl.load_workbook(path)
    with pytest.raises(ValueError):
        read_grades(path)
    book["Βαθμολόγηση"]["E2"], book["Βαθμολόγηση"]["E3"], book["Βαθμολόγηση"]["F3"] = "Σ", "Ε", " ACK υψηλό "
    book.save(path)
    assert [(r["id"], r["grade"], r["comment"]) for r in read_grades(path)] == [
        ("R001", "C", ""), ("R002", "H", "ACK υψηλό")]
