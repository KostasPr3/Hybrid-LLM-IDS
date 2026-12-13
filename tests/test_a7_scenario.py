"""Phase 4A A7: the committed live-demo scenario `scenarios/a7-demo.json` (runbook `experiments/hybrid/a7-runbook.md`).

The schedule rules of the runbook are checked here, so a later edit cannot
quietly break them:

- the SSH brute force has low parallelism (hydra -t <= 2): in eval-03 the rules
  missed -t 1 and -t 2 (T4s), the hybrid caught both;
- the HTTP flood's rate is inside the frozen ESCALATE band of `http_flood`
  (below the rule's threshold), as the 74 rps episode of eval-03;
- the HTTP flood starts after the SSH block has expired: SSH end + the 60 s
  memory of `recent_completed_conns_per_port` (zone windows, so LLM blocks,
  can come that late) + the block TTL of the runbook (`--block-ttl 120`) + a
  30 s margin;
- the benign client runs from the start to after the HTTP flood's 60 s tail.
"""

from pathlib import Path

from ptyxiaki.detect.hybrid.zones import load_zones
from ptyxiaki.eval.scenario import dry_run, load_scenario

REPO = Path(__file__).resolve().parent.parent
A7 = REPO / "scenarios" / "a7-demo.json"
BLOCK_TTL_S = 120  # --block-ttl in experiments/hybrid/a7-runbook.md
MEMORY_S = 60
MARGIN_S = 30


def _episodes():
    scenario = load_scenario(str(A7))
    return scenario, {e.attack_type: e for e in scenario.episodes}


def test_two_episodes_from_the_attacker_only():
    scenario, by_type = _episodes()
    assert [e.attack_type for e in scenario.episodes] == ["SSH_BRUTEFORCE", "HTTP_FLOOD"]
    assert {e.src for e in scenario.episodes} == {"192.168.56.10"}
    assert scenario.victim == "192.168.56.20" and not scenario.parts


def test_ssh_has_low_parallelism():
    _, by_type = _episodes()
    assert int(by_type["SSH_BRUTEFORCE"].args["tasks"]) <= 2


def test_http_rate_is_in_the_frozen_escalate_band():
    _, by_type = _episodes()
    zone = load_zones().zones["http_flood"]
    assert zone.escalate_min <= int(by_type["HTTP_FLOOD"].args["rate"]) < zone.threshold


def test_http_starts_after_the_ssh_block_expired():
    _, by_type = _episodes()
    ssh, http = by_type["SSH_BRUTEFORCE"], by_type["HTTP_FLOOD"]
    ssh_end = ssh.at_s + ssh.effective_duration()
    assert http.at_s >= ssh_end + MEMORY_S + BLOCK_TTL_S + MARGIN_S


def test_benign_covers_both_episodes_and_the_tail():
    scenario, by_type = _episodes()
    http = by_type["HTTP_FLOOD"]
    assert scenario.episodes[0].at_s >= 60  # a minute of benign traffic (and the loaded model) before the first attack
    assert scenario.benign["duration_s"] >= http.at_s + http.effective_duration() + MEMORY_S


def test_dry_run_targets_the_victim():
    scenario, _ = _episodes()
    entries = dry_run(scenario)
    assert [e.attack_type for e in entries] == ["SSH_BRUTEFORCE", "HTTP_FLOOD"]
