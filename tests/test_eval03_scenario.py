"""Phase 4A, eval-03 (spec H10, H13 amendment): the committed scenario, parts, heavy benign, labeller.

`scenarios/eval-03.json` is option A of 2026-10-28 (900 s). Its schedule rules
are checked here, so a later edit cannot quietly break them:

- every HTTP or SSH episode has >= 70 s before it without a TCP episode of the
  attacker that leaves memory on ports 22/80 (port scan, SYN flood, HTTP, SSH):
  `recent_completed_conns_per_port["80"]` stays > 5 for ~58 s after an HTTP
  flood (measured 2026-10-28);
- after every SSH episode the attacker is silent for >= 70 s;
- the M/K boundary is 10 s after the last SSH episode ends (its tail windows,
  1-3 s, finding of 2D, stay in M), and the heavy benign part starts there.
"""

import json
from pathlib import Path

import pytest

from ptyxiaki.eval.label import (
    Episode,
    LabelError,
    label_records,
    load_manifest,
    load_parts,
    part_for_record,
)
from ptyxiaki.eval.scenario import (
    ScenarioError,
    benign_command,
    dry_run,
    load_scenario,
    main,
    parse_scenario,
    part_entries,
)
from ptyxiaki.eval.timeutil import parse_iso, to_iso

REPO = Path(__file__).resolve().parent.parent
EVAL03 = REPO / "scenarios" / "eval-03.json"

#: Episode types whose TCP traffic leaves memory on the ports the zones read (22, 80).
TCP_MEMORY = {"PORT_SCAN", "SYN_FLOOD", "HTTP_FLOOD", "SSH_BRUTEFORCE"}
GAP_S = 70


@pytest.fixture(scope="module")
def eval03():
    return load_scenario(str(EVAL03))


def _span(episode):
    return episode.at_s, episode.at_s + episode.effective_duration()


def test_eval03_shape(eval03):
    assert eval03.seed == 20261030 and eval03.benign["duration_s"] == 900
    assert [(p.name, p.from_s, p.to_s) for p in eval03.parts] == [("S", 0, 290), ("M", 290, 745), ("K", 745, 900)]
    by_part = {p.name: [e for e in eval03.episodes if p.from_s <= e.at_s < p.to_s] for p in eval03.parts}
    assert sorted(e.attack_type for e in by_part["S"]) == sorted(
        ["PORT_SCAN", "SYN_FLOOD", "HTTP_FLOOD", "UDP_FLOOD", "ICMP_FLOOD", "SSH_BRUTEFORCE"])
    assert [e.args["rate"] for e in by_part["M"] if e.attack_type == "HTTP_FLOOD"] == [60, 74, 82, 92]
    assert all(e.args["keepalive"] == "on" for e in eval03.episodes if e.attack_type == "HTTP_FLOOD")
    assert [e.args["tasks"] for e in eval03.episodes if e.attack_type == "SSH_BRUTEFORCE"] == [4, 1, 2]
    assert by_part["K"] == []  # no attack in the heavier benign part


def test_eval03_gaps_before_http_and_ssh(eval03):
    for episode in eval03.episodes:
        if episode.attack_type not in ("HTTP_FLOOD", "SSH_BRUTEFORCE"):
            continue
        start = episode.at_s
        for other in eval03.episodes:
            if other is episode or other.attack_type not in TCP_MEMORY:
                continue
            if other.attack_type == "HTTP_FLOOD" and episode.attack_type == "HTTP_FLOOD":
                continue  # HTTP after HTTP: the zone reads the rate, which has no memory
            _, end = _span(other)
            assert not (start - GAP_S < end <= start), f"{other.attack_type} ends {start - end}s before {episode}"


def test_eval03_silence_after_ssh(eval03):
    for episode in eval03.episodes:
        if episode.attack_type != "SSH_BRUTEFORCE":
            continue
        _, end = _span(episode)
        later = [e.at_s for e in eval03.episodes if e.at_s >= end]
        assert all(at >= end + GAP_S for at in later), f"traffic within {GAP_S}s after SSH at {episode.at_s}"


def test_eval03_part_k_starts_after_the_last_ssh_tail(eval03):
    last_ssh_end = max(_span(e)[1] for e in eval03.episodes if e.attack_type == "SSH_BRUTEFORCE")
    k = eval03.parts[-1]
    assert k.name == "K" and k.from_s == last_ssh_end + 10
    assert eval03.parts[0].to_s == _span(next(e for e in eval03.episodes if e.at_s == 220))[1] + 10
    assert eval03.benign["heavy"]["from_s"] == k.from_s


def test_eval03_benign_command_has_the_heavy_flags(eval03):
    argv = benign_command(eval03)
    flags = dict(zip(argv[2::2], argv[3::2]))
    assert flags["--duration"] == "900" and flags["--web-users"] == "10" and flags["--ssh-every"] == "120"
    assert {k: v for k, v in flags.items() if k.startswith("--heavy")} == {
        "--heavy-from": "745", "--heavy-burst-users": "6", "--heavy-burst-len": "20", "--heavy-burst-every": "40",
        "--heavy-ssh-every": "75", "--heavy-ssh-wrong": "5"}


def test_eval03_window_budget(eval03):
    """Option A: about 1,100 windows (H13 amendment). .40 and .20 one window per 2 s each, .30 ~3 per minute."""
    duration = eval03.benign["duration_s"]
    attacker = 155  # Σ ~70 as eval-01, M HTTP ~44, t1 ~20, t2 ~21
    assert 1085 <= duration * 1.05 + attacker <= 1115


def test_dry_run_cli_writes_the_parts_first(tmp_path, capsys):
    manifest = tmp_path / "eval-03.manifest.jsonl"
    assert main([str(EVAL03), "eval-03", "--dry-run", "--manifest", str(manifest)]) == 0
    lines = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines()]
    assert [line.get("part") for line in lines[:3]] == ["S", "M", "K"]
    assert len(lines) == 3 + 12 and all("attack_type" in line for line in lines[3:])
    assert parse_iso(lines[2]["t_end"]) == 900.0
    assert "part K: [745s, 900s)" in capsys.readouterr().out


def test_live_runner_writes_the_parts_before_any_episode(tmp_path, eval03):
    from test_eval_scenario import _runner

    manifest = tmp_path / "m.jsonl"
    runner, _clock, _proc = _runner(eval03, manifest_path=str(manifest))
    runner.run()
    lines = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines()]
    assert [line["part"] for line in lines[:3]] == ["S", "M", "K"]
    assert parse_iso(lines[1]["t_start"]) == 1000.0 + 290  # the stub clock's t0 + from_s
    assert len(lines) == 15


# --- validation ----------------------------------------------------------------------------------

def _scenario(**changes):
    raw = json.loads(EVAL03.read_text(encoding="utf-8"))
    for key, value in changes.items():
        if key == "heavy":
            raw["benign"]["heavy"] = value
        else:
            raw[key] = value
    return raw


@pytest.mark.parametrize("parts, message", [
    ([{"name": "S", "from_s": 0, "to_s": 290}, {"name": "M", "from_s": 300, "to_s": 900}], "not contiguous"),
    ([{"name": "S", "from_s": 0, "to_s": 800}], "cover"),
    ([{"name": "S", "from_s": 0, "to_s": 290}, {"name": "S", "from_s": 290, "to_s": 900}], "unique"),
    ([{"name": "S x", "from_s": 0, "to_s": 900}], "name must be"),
    ([{"name": "S", "from_s": 0, "to_s": 900, "extra": 1}], "exactly name"),
    ([], "non-empty"),
])
def test_bad_parts_are_refused(parts, message):
    with pytest.raises(ScenarioError, match=message):
        parse_scenario(_scenario(parts=parts))


def test_an_episode_across_a_part_boundary_is_refused():
    parts = [{"name": "S", "from_s": 0, "to_s": 240}, {"name": "M", "from_s": 240, "to_s": 745},
             {"name": "K", "from_s": 745, "to_s": 900}]
    with pytest.raises(ScenarioError, match="SSH_BRUTEFORCE at 220s .* not inside one part"):
        parse_scenario(_scenario(parts=parts))


@pytest.mark.parametrize("heavy, message", [
    ({"from_s": 745, "ssh_every_s": 30}, "ssh_every_s"),
    ({"from_s": 745, "ssh_every_s": 64}, "ssh_every_s"),  # background.sh would run it at 65 s
    ({"from_s": 745, "ssh_wrong": 6}, "ssh_wrong"),
    ({"from_s": 745, "burst_len_s": 40, "burst_every_s": 40}, "shorter than"),
    ({"from_s": 745, "colour": 1}, "unknown key"),
    ({"burst_users": 6}, "from_s"),
    ({"from_s": 900}, "before the end"),
    ({"from_s": 700}, "not the start of a part"),
])
def test_bad_heavy_is_refused(heavy, message):
    with pytest.raises(ScenarioError, match=message):
        parse_scenario(_scenario(heavy=heavy))


def test_without_heavy_and_parts_nothing_changes():
    raw = json.loads((REPO / "scenarios" / "eval-01.json").read_text(encoding="utf-8"))
    scenario = parse_scenario(raw)
    assert scenario.parts == () and not any(flag.startswith("--heavy") for flag in benign_command(scenario))
    assert part_entries(scenario, 0.0) == []


# --- labeller: parts -----------------------------------------------------------------------------

def _record(ts: float, src: str = "192.168.56.40") -> dict:
    return {"ts": to_iso(ts), "window_end": to_iso(ts + 2), "src_ip": src, "features": {"window_seconds": 2.0}}


def test_records_get_the_part_of_their_window_middle(tmp_path, eval03, capsys):
    manifest = tmp_path / "m.jsonl"
    entries = dry_run(eval03, t0=1000.0)
    manifest.write_text("".join(line.to_json() + "\n" for line in (*part_entries(eval03, 1000.0), *entries)),
                        encoding="utf-8")
    parts, episodes = load_parts(str(manifest)), load_manifest(str(manifest))
    assert capsys.readouterr().err == ""  # part lines are not warned about
    assert [p.name for p in parts] == ["S", "M", "K"] and len(episodes) == 12
    records = [_record(990.0), _record(1000.0), _record(1288.0), _record(1289.0), _record(1742.0),
               _record(1897.0), _record(1899.0)]
    labelled = label_records(records, episodes, parts)
    # Middles: 1289 is in S, 1290 is the S/M boundary (M); 1900 is the end of K, outside every part.
    assert [r["part"] for r in labelled] == [None, "S", "S", "M", "M", "K", None]
    assert all(r["label"] == "BENIGN" for r in labelled)  # the client is never an episode source


def test_without_part_lines_records_get_no_part(tmp_path):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text(json.dumps({"attack_type": "SYN_FLOOD", "src_ip": "192.168.56.10",
                                    "t_start": to_iso(1000.0), "t_end": to_iso(1020.0)}) + "\n", encoding="utf-8")
    labelled = label_records([_record(1000.0, "192.168.56.10")], load_manifest(str(manifest)),
                             load_parts(str(manifest)))
    assert labelled == [{**_record(1000.0, "192.168.56.10"), "label": "SYN_FLOOD"}]


def test_a_bad_part_line_is_refused(tmp_path):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text(json.dumps({"part": "S", "t_start": to_iso(10.0), "t_end": to_iso(5.0)}) + "\n",
                        encoding="utf-8")
    with pytest.raises(LabelError, match="bad time range"):
        load_parts(str(manifest))
    assert part_for_record(_record(1.0), []) is None
    assert Episode  # imported for the label API surface


def test_the_heavy_ssh_minimum_is_the_gap_background_sh_enforces():
    """Review 2026-11-02 #5: a value the script would silently raise to SSH_MIN_GAP is refused instead."""
    import re

    from ptyxiaki.eval.scenario import HEAVY_FLAGS

    script = (REPO / "scripts" / "benign" / "background.sh").read_text(encoding="utf-8")
    gap = int(re.search(r"^SSH_MIN_GAP=(\d+)$", script, re.MULTILINE).group(1))
    assert HEAVY_FLAGS["ssh_every_s"][1] == gap
    from ptyxiaki.eval.scenario import BACKGROUND_SSH_EVERY_S, SSH_MIN_GAP_S

    assert SSH_MIN_GAP_S == gap
    assert BACKGROUND_SSH_EVERY_S == int(re.search(r"^SSH_EVERY=(\d+)$", script, re.MULTILINE).group(1))
    parse_scenario(_scenario(heavy={"from_s": 745, "ssh_every_s": gap}))  # the minimum itself is allowed


def _with_ssh(benign_every=None, heavy_every=None, heavy=True):
    raw = _scenario()
    if benign_every is None:
        raw["benign"].pop("ssh_every_s", None)
    else:
        raw["benign"]["ssh_every_s"] = benign_every
    if not heavy:
        raw["benign"].pop("heavy")
    elif heavy_every is None:
        raw["benign"]["heavy"].pop("ssh_every_s", None)
    else:
        raw["benign"]["heavy"]["ssh_every_s"] = heavy_every
    return raw


@pytest.mark.parametrize("benign_every, heavy_every", [
    (30, None),   # heavy without its own value: background.sh uses benign.ssh_every_s in the heavy part
    (30, 75),     # with heavy, background.sh raises every pause to SSH_MIN_GAP, the S/M ones too
])
def test_the_ssh_pause_background_sh_will_use_is_checked(benign_every, heavy_every):
    """Review of 2026-11-02 #3: the value the script ends up with, not only an explicit heavy value."""
    with pytest.raises(ScenarioError, match="SSH_MIN_GAP"):
        parse_scenario(_with_ssh(benign_every, heavy_every))


@pytest.mark.parametrize("benign_every, heavy_every, heavy", [
    (None, None, True),   # both from background.sh's default, 120 s
    (65, None, True),
    (120, 75, True),      # eval-03 itself
    (30, None, False),    # without heavy the script never raises a pause
])
def test_ssh_pauses_the_script_keeps_are_allowed(benign_every, heavy_every, heavy):
    parse_scenario(_with_ssh(benign_every, heavy_every, heavy))
