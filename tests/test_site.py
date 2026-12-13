"""Phase 5C spec C3: network profiles, and the proof that the lab default is unchanged.

Records come from the real extractor (house rule). The lab profile must be the very sets the
evaluation filter has always used, and `report` without `--site` must give the same bytes as
before and as `--site lab`; the CIC-IDS2017 profile must actually change the filter.
"""

import json

import pytest

from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS, DEFAULT_WHITELIST
from ptyxiaki.eval import rule_baseline
from ptyxiaki.eval.site import LAB, SiteError, load_site
from tests.helpers import ATTACKER_IP, VICTIM_IP, records_for, tcp_packet

T0 = 1_700_000_000.0


def test_lab_is_the_default_and_uses_the_filter_constants():
    assert load_site(None) is LAB and load_site("lab") is LAB
    assert LAB.protected_hosts is DEFAULT_PROTECTED_HOSTS
    assert LAB.whitelist is DEFAULT_WHITELIST
    # The evaluation filter's defaults are still the lab sets.
    assert rule_baseline.evaluation_filter().protected_hosts == DEFAULT_PROTECTED_HOSTS
    assert rule_baseline.evaluation_filter().whitelist == DEFAULT_WHITELIST


def test_cicids2017_profile_loads():
    site = load_site("cicids2017")
    assert site.protected_hosts == {"192.168.10.3", "192.168.10.50", "192.168.10.51"}
    assert site.whitelist == frozenset()
    assert site.nat_address == "172.16.0.1"
    assert site.in_home_net("192.168.10.14") and not site.in_home_net("172.16.0.1")


@pytest.mark.parametrize("content, message", [
    ("[]", "JSON object"),
    ('{"name": "lab", "protected_hosts": [], "whitelist": []}', "reserved"),
    ('{"name": "x", "whitelist": []}', "protected_hosts"),
    ('{"name": "x", "protected_hosts": ["not-an-ip"], "whitelist": []}', "bad address"),
    ('{"name": "x", "protected_hosts": [], "whitelist": [], "home_net": ["10.0.0.0/33"]}', "home_net"),
])
def test_a_bad_profile_is_refused(tmp_path, content, message):
    path = tmp_path / "site.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SiteError, match=message):
        load_site(str(path))


def test_a_missing_profile_is_refused():
    with pytest.raises(SiteError, match="not found"):
        load_site("no-such-site")


def _victim_scan_capture(tmp_path):
    """A port scan *from* the lab Victim .20, plus the attacker's: the protected set decides the first."""
    packets = [tcp_packet(T0 + 0.01 * port, src=VICTIM_IP, dst=ATTACKER_IP, dport=port) for port in range(1, 60)]
    packets += [tcp_packet(T0 + 0.01 * port, src=ATTACKER_IP, dst=VICTIM_IP, dport=port) for port in range(1, 60)]
    records = records_for(packets)
    for record in records:
        record["label"] = "PORT_SCAN" if record["src_ip"] == ATTACKER_IP else "BENIGN"
    path = tmp_path / "cap.labelled.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def test_report_without_site_is_the_lab_report_byte_for_byte(tmp_path):
    from ptyxiaki.eval.__main__ import main

    labelled = _victim_scan_capture(tmp_path)
    outputs = {}
    for name, extra in {"default": [], "lab": ["--site", "lab"], "cic": ["--site", "cicids2017"]}.items():
        out = tmp_path / f"{name}.md"
        assert main(["report", str(labelled), "-o", str(out), *extra]) == 0
        outputs[name] = out.read_text(encoding="utf-8")
    assert outputs["default"] == outputs["lab"]
    # Lab: the Victim's scan is reply-shaped from a protected host and dropped, so no benign window fires.
    assert "Overall FPR (benign windows that fired / all benign windows): 0.000 (0/1)" in outputs["default"]
    # CIC-IDS2017: .20 is not protected there, so the same window now fires.
    assert "Overall FPR (benign windows that fired / all benign windows): 1.000 (1/1)" in outputs["cic"]


def test_report_refuses_an_unknown_site(tmp_path, capsys):
    from ptyxiaki.eval.__main__ import main

    labelled = _victim_scan_capture(tmp_path)
    assert main(["report", str(labelled), "--site", "no-such-site"]) == 2
    assert "not found" in capsys.readouterr().err
