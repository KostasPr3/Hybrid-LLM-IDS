"""The zone-consistency report (scripts/hybrid/zone_consistency.py): the rule on one hybrid row."""

import importlib.util
from pathlib import Path

import pytest

from ptyxiaki.detect.hybrid.zones import load_zones

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def zc():
    spec = importlib.util.spec_from_file_location("zone_consistency", REPO / "scripts" / "hybrid" / "zone_consistency.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _record(http_requests, ssh):
    return {"features": {"window_seconds": 2.0, "http_requests": http_requests,
                         "recent_completed_conns_per_port": {"22": ssh}}}


def _row(route, label, reason="ssh_bruteforce=5 in [3, 9)"):
    return {"route": route, "route_reason": reason, "label_pred": label, "confidence": 0.8, "alerts": [{"x": 1}]}


def test_zones_of_record_cover_escalate_and_confirm(zc):
    zones = load_zones()
    assert zc.zones_of_record(zones, _record(0, 5)) == {"ssh_bruteforce"}
    assert zc.zones_of_record(zones, _record(0, 10)) == {"ssh_bruteforce"}       # CONFIRM [9, 12)
    assert zc.zones_of_record(zones, _record(0, 12)) == set()                    # CLEAR_ATTACK
    assert zc.zones_of_record(zones, _record(96, 3)) == {"ssh_bruteforce", "http_flood"}


def test_zones_of_reason(zc):
    assert zc.zones_of_reason("ssh_bruteforce=5 in [3, 9)") == {"ssh_bruteforce"}
    assert zc.zones_of_reason("http_flood=80 in [78, 98); ssh_bruteforce=10 in [9, 12)") == {"http_flood",
                                                                                              "ssh_bruteforce"}
    assert zc.zones_of_reason("") == set()


@pytest.mark.parametrize("route, label, names, kept", [
    ("ESCALATE", "HTTP_FLOOD", {"ssh_bruteforce"}, False),    # the E7 case: SSH zone, web answer
    ("ESCALATE", "SSH_BRUTEFORCE", {"ssh_bruteforce"}, True),
    ("CONFIRM", "PORT_SCAN", {"http_flood"}, False),
    ("ESCALATE", "SSH_BRUTEFORCE", {"ssh_bruteforce", "http_flood"}, True),
    ("ESCALATE", "BENIGN", {"http_flood"}, True),
    ("CLEAR_ATTACK", "SYN_FLOOD", set(), True),                # CLEAR routes never change
])
def test_consistent_row(zc, route, label, names, kept):
    row = _row(route, label)
    out = zc.consistent_row(row, names)
    if kept:
        assert out is row
    else:
        assert out["label_pred"] == "BENIGN" and out["alerts"] == [] and out["confidence"] is None
        assert out["route"] == route and row["label_pred"] == label  # the input is not mutated
