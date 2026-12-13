"""Phase 2C.1 spec R4: the committed lab captures give the same alerts as before.

tests/data/lab_alerts_golden.json was written by the detector before Phase 2C.1
changed any code (tests/data/regenerate_lab_alerts.py). None of the lab runs is
an HTTP flood or an SSH brute force, so the new rules must stay silent on all
of them, and every alert of the four baseline rules must be unchanged.
"""

import json

import pytest

from lab_alerts import GOLDEN_PATH, REPO, alerts_for, lab_inputs

NEW_RULES = {"http_flood", "ssh_bruteforce"}


def _golden() -> dict:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def test_the_golden_file_covers_every_committed_lab_capture():
    assert sorted(_golden()) == sorted(path.relative_to(REPO).as_posix() for path in lab_inputs())


@pytest.mark.parametrize("path", lab_inputs(), ids=lambda path: path.name)
def test_lab_alerts_are_unchanged(path):
    assert alerts_for(path) == _golden()[path.relative_to(REPO).as_posix()]


@pytest.mark.parametrize("path", lab_inputs(), ids=lambda path: path.name)
def test_the_new_rules_are_silent_on_the_lab_captures(path):
    fired = {alert["rule"] for alert in alerts_for(path)["candidates"]}
    assert not fired & NEW_RULES
