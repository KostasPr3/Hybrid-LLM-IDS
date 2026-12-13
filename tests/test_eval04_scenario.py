"""Phase 5D (eval-04): the scenario's realistic generator, the new part names, and the labels of the pool.

`benign.generator: "realistic"` starts realistic.sh with the options of `benign.realistic`; without it every
scenario reads and runs exactly as before (tests/test_eval_scenario.py and test_eval03_scenario.py are
unchanged). The labeller is unchanged: these tests only show that the pool addresses come out BENIGN and that
the single-attacker guard still holds.
"""

import copy
import json
import re

import pytest

from ptyxiaki.eval import scenario as sc
from ptyxiaki.eval.label import (
    Episode,
    LabelError,
    label_for_record,
    label_records,
    load_manifest,
    load_parts,
)
from ptyxiaki.eval.timeutil import to_iso

PARTS = [{"name": "N", "from_s": 0, "to_s": 300}, {"name": "F1", "from_s": 300, "to_s": 480},
         {"name": "F2", "from_s": 480, "to_s": 660}, {"name": "B1", "from_s": 660, "to_s": 840},
         {"name": "B2", "from_s": 840, "to_s": 1200}, {"name": "A", "from_s": 1200, "to_s": 1800}]
BASE = {
    "seed": 20261124,
    "benign": {"duration_s": 1800, "generator": "realistic"},
    "parts": PARTS,
    "episodes": [{"type": "PORT_SCAN", "at_s": 1210, "args": {"ports": "1-1000"}},
                 {"type": "SSH_BRUTEFORCE", "at_s": 1500, "duration_s": 60, "args": {"tasks": 4}}],
}


def _scenario(**benign):
    raw = copy.deepcopy(BASE)
    raw["benign"].update(benign)
    return raw


def test_the_realistic_scenario_reads_with_the_new_part_names():
    scenario = sc.parse_scenario(_scenario())
    assert [p.name for p in scenario.parts] == ["N", "F1", "F2", "B1", "B2", "A"]
    assert [p.from_s for p in scenario.parts] == [0, 300, 480, 660, 840, 1200]
    argv = sc.benign_command(scenario)
    assert argv == ["ptyxiaki-traffic-agent", "realistic.sh", "--target", "192.168.56.20", "--duration", "1800",
                    "--seed", "20261124"]  # the defaults are realistic.sh's own


def test_the_realistic_options_become_flags():
    options = {"f2_users": 24, "crowd_think": [0.2, 0.8], "dns_burst": [10, 30], "monitor_src": "192.168.56.51",
               "only": ["browse", "udp", "f2"]}
    argv = sc.benign_command(sc.parse_scenario(_scenario(realistic=options)))
    assert argv[8:] == ["--f2-users", "24", "--crowd-think-min", "0.2", "--crowd-think-max", "0.8",
                        "--dns-burst-min", "10", "--dns-burst-max", "30", "--monitor-src", "192.168.56.51",
                        "--only", "browse,udp,f2"]


def test_a_scenario_without_generator_is_unchanged():
    raw = copy.deepcopy(BASE)
    raw["benign"] = {"duration_s": 1800, "web_users": 10}
    argv = sc.benign_command(sc.parse_scenario(raw))
    assert argv[1] == "background.sh" and argv[-2:] == ["--web-users", "10"]
    raw["benign"]["generator"] = "background"
    assert sc.benign_command(sc.parse_scenario(raw)) == argv


@pytest.mark.parametrize(("change", "message"), [
    ({"generator": "tcpreplay"}, "benign.generator"),
    ({"web_users": 10}, "background.sh option"),
    ({"heavy": {"from_s": 900}}, "background.sh option"),
    ({"realistic": {"rate": 5}}, "unknown key"),
    ({"realistic": {"proxy_src": "192.168.56.40"}}, "benign pool"),
    ({"realistic": {"backup_src": "192.168.56.10"}}, "benign pool"),
    ({"realistic": {"monitor_src": "192.168.56.45"}}, "outside .41-.48"),
    ({"realistic": {"proxy_src": "192.168.56.50"}}, "distinct"),
    ({"realistic": {"b1_files": 13}}, "b1_files"),
    ({"realistic": {"f2_users": 0}}, "f2_users"),
    ({"realistic": {"crowd_think": [1.0, 0.2]}}, "above max"),
    # The bounds of realistic.sh (Cowork review of 2026-11-24), so a scenario that parses also runs.
    ({"realistic": {"crowd_think": [0.04, 1.0]}}, "crowd_think must be a number in [0.05, 60]"),
    ({"realistic": {"crowd_think": [0.2, 61]}}, "crowd_think must be a number in [0.05, 60]"),
    ({"realistic": {"dns_rate": [0.2, 50.5]}}, "dns_rate must be a number in [0, 50]"),
    ({"realistic": {"dns_rate": [3, 2]}}, "above max"),
    ({"realistic": {"dns_rate": [0, 2]}}, "dns_rate min must be > 0"),
    ({"realistic": {"dns_burst": 30}}, "[min, max]"),
    ({"realistic": {"only": ["browse", "ssh"]}}, "only"),
    ({"realistic": {"only": []}}, "only"),
    ({"realistic": {"f1_at_s": 310}}, "part named F1"),  # the event must start at its part
    ({"realistic": {"f2_len_s": 200}}, "part named F2"),  # and end inside it
    ({"realistic": {"b2_at_s": 760}}, "part named B2"),
])
def test_bad_realistic_benign_is_refused(change, message):
    with pytest.raises(sc.ScenarioError, match=message.replace("[", r"\[").replace("]", r"\]")
                       .replace(".", r"\.")):
        sc.parse_scenario(_scenario(**change))


def test_backups_closer_than_120_s_are_refused():
    raw = _scenario(realistic={"b1_at_s": 660, "b2_at_s": 770})
    raw["parts"][3:5] = [{"name": "B1", "from_s": 660, "to_s": 770}, {"name": "B2", "from_s": 770, "to_s": 1200}]
    with pytest.raises(sc.ScenarioError, match=">= 120 s apart"):
        sc.parse_scenario(raw)
    raw["benign"]["realistic"]["only"] = ["browse", "b2"]  # one job alone has no gap to keep
    sc.parse_scenario(raw)


def test_an_event_that_does_not_fit_is_refused_without_parts():
    raw = _scenario(duration_s=600)
    del raw["parts"]
    raw["episodes"] = []
    with pytest.raises(sc.ScenarioError, match="does not fit"):
        sc.parse_scenario(raw)
    raw["benign"]["realistic"] = {"only": ["browse", "monitor", "udp"]}  # an A2 dry run of the streams alone
    assert sc.benign_command(sc.parse_scenario(raw))[-2:] == ["--only", "browse,monitor,udp"]


def test_an_episode_from_the_benign_pool_is_refused():
    raw = _scenario()
    raw["episodes"][0]["src"] = "192.168.56.49"
    with pytest.raises(sc.ScenarioError, match="benign pool"):
        sc.parse_scenario(raw)


def test_the_dry_run_manifest_has_the_parts_and_the_episodes(tmp_path):
    scenario = sc.parse_scenario(_scenario())
    path = tmp_path / "eval-04.manifest.jsonl"
    sc.write_manifest(sc.dry_run(scenario, t0=1_800_000_000.0), str(path), sc.part_entries(scenario, 1_800_000_000.0))
    assert [p.name for p in load_parts(str(path))] == ["N", "F1", "F2", "B1", "B2", "A"]
    assert [(e.attack_type, e.src_ip) for e in load_manifest(str(path))] == [
        ("PORT_SCAN", "192.168.56.10"), ("SSH_BRUTEFORCE", "192.168.56.10")]


def _record(src: str, ts: float) -> dict:
    return {"src_ip": src, "ts": to_iso(ts), "window_end": to_iso(ts + 2), "features": {"window_seconds": 2.0}}


def test_the_pool_is_benign_while_the_attacker_is_labelled(tmp_path):
    t0 = 1_800_000_000.0
    episodes = [Episode("SSH_BRUTEFORCE", "192.168.56.10", t0 + 1500, t0 + 1560)]
    records = [_record(src, t0 + 1520) for src in [*sc.BENIGN_POOL, "192.168.56.10", "192.168.56.40"]]
    labels = {r["src_ip"]: r["label"] for r in label_records(records, episodes)}
    assert labels.pop("192.168.56.10") == "SSH_BRUTEFORCE"
    assert set(labels.values()) == {"BENIGN"}  # every pool address and .40, during the attack too


def test_the_single_attacker_guard_still_holds():
    t0 = 1_800_000_000.0
    episodes = [Episode("HTTP_FLOOD", "192.168.56.10", t0, t0 + 60), Episode("SSH_BRUTEFORCE", "192.168.56.10", t0, t0 + 60)]
    with pytest.raises(LabelError, match="one attacker"):
        label_for_record(_record("192.168.56.10", t0 + 10), episodes)
    assert label_for_record(_record("192.168.56.49", t0 + 10), episodes) == "BENIGN"


def test_the_runner_starts_realistic_on_the_client():
    scenario = sc.parse_scenario(_scenario(realistic={"only": ["browse"]}))
    spawned, ran = [], []

    class Proc:
        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    clock = [0.0]
    runner = sc.ScenarioRunner(scenario=scenario, name="eval-04", attacker_host="a", client_host="c",
                               remote_exec=lambda h, argv, k: ran.append(argv) or 0,
                               remote_spawn=lambda h, argv, k: spawned.append((h, argv)) or Proc(),
                               sleep=lambda s: clock.__setitem__(0, clock[0] + s), now=lambda: clock[0],
                               confirm=lambda prompt: "", emit=lambda m: None, probe_internet=lambda: False)
    runner.run()
    assert spawned == [("c", ["ptyxiaki-traffic-agent", "realistic.sh", "--target", "192.168.56.20", "--duration",
                              "1800", "--seed", "20261124", "--only", "browse"])]
    assert [argv[1] for argv in ran] == ["port_scan.sh", "ssh_bruteforce.sh"]


def test_scenario_json_round_trip(tmp_path):
    path = tmp_path / "eval-04.json"
    path.write_text(json.dumps(_scenario(realistic={"f2_users": 20})), encoding="utf-8")
    assert sc.load_scenario(str(path)).benign["realistic"] == {"f2_users": 20}


# --- A6 review of 2026-12-01 ------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [["0.2", 2], [None, 1], [0.2, "2"], [True, 2]])
def test_a_pair_with_a_non_number_is_a_scenario_error(value):
    """Before the fix the `min <= max` comparison ran first and raised a raw TypeError."""
    with pytest.raises(sc.ScenarioError, match="dns_rate must be a number"):
        sc.parse_scenario(_scenario(realistic={"dns_rate": value}))


@pytest.mark.parametrize("value, text", [(0.00001, "0.00001"), (1e-7, "0.0000001"), (0.2, "0.2"), (2.0, "2.0"),
                                         (2, "2")])
def test_a_small_rate_becomes_a_flag_the_agent_accepts(value, text):
    """`str(1e-05)` is `1e-05`, which the agent's and realistic.sh's `is_num` refuse in the live run."""
    argv = sc.benign_command(sc.parse_scenario(_scenario(realistic={"dns_rate": [value, 2.0]})))
    flag = argv[argv.index("--dns-rate-min") + 1]
    assert flag == text
    assert re.fullmatch(r"[0-9]+([.][0-9]+)?", flag)
