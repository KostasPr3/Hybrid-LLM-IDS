"""Phase 4A T7: scores per part of eval-03 (`eval.parts`), on a small synthetic labelled capture.

Records come from the real extractor; the labeller gives them their label and
`part` from a manifest with part lines, as on eval-03. Every detector row of
T7 is built by its real scorer: the rules and rules-low (H8) in process, an
LLM-only predictions file, the hybrid synthesized from it (H1b and the H1
ablation), and a Suricata eve file.

The capture, in traffic seconds (parts S [98, 106), M [106, 128), K [128, 140)):

- S: an SSH episode 100-104 of the attacker; its window at 100 s has 5
  completed connections (ESCALATE, below the rule threshold 9, above the H8
  threshold 3). A client window at 104 s.
- M: an SSH episode 108-124; windows at 110 s (10, CONFIRM) and 120 s
  (13, CLEAR_ATTACK). A client window at 114 s.
- K: three client windows (130, 132, 134 s), no attack.

The LLM answers HTTP_FLOOD on the attacker's ESCALATE window (wrong class, and
outside its SSH zone, so H1b rejects it and H1 keeps it), SSH_BRUTEFORCE on
the other attacker windows, and HTTP_FLOOD on the client's window at 130 s
(a false positive in K, which the hybrid never sees: the window is
CLEAR_BENIGN).
"""

import gzip
import json

import pytest
from helpers import (
    ATTACKER_IP,
    INNOCENT_IP,
    VICTIM_IP,
    records_for,
    ssh_bruteforce_packets,
    tcp_packet,
)

from ptyxiaki.detect.hybrid.__main__ import main as hybrid_main
from ptyxiaki.detect.hybrid.zones import load_zones
from ptyxiaki.detect.llm.offline import file_sha256
from ptyxiaki.detect.llm.prompt import FROZEN_PROMPT_HASH
from ptyxiaki.eval.compare import (
    CompareError,
    SuricataRun,
    add_pooled,
    load_capture,
    score_llm,
    score_rules,
    score_suricata,
)
from ptyxiaki.eval.hybrid_compare import (
    H1,
    H1B,
    HybridRun,
    rules_low_thresholds,
    score_hybrid,
)
from ptyxiaki.eval.label import label_records, load_manifest, load_parts
from ptyxiaki.eval.parts import episode_part, part_scores, record_parts, t7_lines
from ptyxiaki.eval.timeutil import to_iso

OPTIONS = {"temperature": 0, "seed": 42, "num_ctx": 8192, "num_predict": 96}
PARTS = (("S", 98.0, 106.0), ("M", 106.0, 128.0), ("K", 128.0, 140.0))
EPISODES = ((100.0, 104.0), (108.0, 124.0))


def _write_jsonl(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(json.dumps(line) + "\n")


def _ssh_burst(start, attempts):
    return ssh_bruteforce_packets(start, attempts, 1.5 / attempts)


def _client(t, sport):
    return tcp_packet(t, src=INNOCENT_IP, dst=VICTIM_IP, dport=443, sport=sport, flags="S")


def _answer(record):
    if record["src_ip"] == ATTACKER_IP:
        return "HTTP_FLOOD" if record["ts"] == to_iso(100.0) else "SSH_BRUTEFORCE"
    return "HTTP_FLOOD" if record["ts"] == to_iso(130.0) else "BENIGN"


def _llm_row(record):
    return {"ts": record["ts"], "window_end": record["window_end"], "src_ip": record["src_ip"],
            "label_pred": _answer(record), "confidence": 0.9, "reason": "r", "parse_ok": True,
            "transient_error": False, "error": None, "skipped_filtered": False, "latency_ms": 100.0,
            "prompt_hash": FROZEN_PROMPT_HASH, "model": "gemma3:4b", "backend": "ollama", "options": OPTIONS,
            "usage": {"prompt_eval_count": 10, "eval_count": 5}}


def _eve(seconds, src, signature):
    return {"event_type": "alert", "timestamp": f"{to_iso(seconds)[:-1]}.250000+0000", "src_ip": src,
            "alert": {"signature": signature, "category": "Attempted Information Leak", "signature_id": 1}}


@pytest.fixture
def capture(tmp_path):
    packets = (_ssh_burst(100.05, 5) + _ssh_burst(110.05, 5) + _ssh_burst(120.05, 3)
               + [_client(t, 50000 + i) for i, t in enumerate((104.5, 114.5, 130.5, 132.5, 134.5))])
    manifest = tmp_path / "eval-09.manifest.jsonl"
    _write_jsonl(manifest, [*({"part": name, "t_start": to_iso(a), "t_end": to_iso(b)} for name, a, b in PARTS),
                            *({"attack_type": "SSH_BRUTEFORCE", "src_ip": ATTACKER_IP, "t_start": to_iso(a),
                               "t_end": to_iso(b)} for a, b in EPISODES)])
    packets.sort(key=lambda packet: float(packet.time))
    records = label_records(records_for(packets), load_manifest(str(manifest)), load_parts(str(manifest)))
    labelled = tmp_path / "eval-09.labelled.jsonl"
    _write_jsonl(labelled, records)

    llm = tmp_path / "eval-09.ollama.gemma3-4b.predictions.jsonl"
    header = {"header": True, "created": "2026-10-30T00:00:00Z", "input": str(labelled),
              "input_sha256": file_sha256(labelled), "prompt_hash": FROZEN_PROMPT_HASH, "backend": "ollama",
              "model": "gemma3:4b", "thinking": None, "options": OPTIONS}
    _write_jsonl(llm, [header, {"run": True}, *(_llm_row(r) for r in records)])
    hybrid = tmp_path / "eval-09.hybrid.predictions.jsonl"
    assert hybrid_main(["synthesize", "--input", str(labelled), "--llm", str(llm), "-o", str(hybrid),
                        "--allow-uncommitted"]) == 0
    eve = tmp_path / "eval-09" / "eve-alerts.json.gz"
    eve.parent.mkdir()
    with gzip.open(eve, "wt", encoding="utf-8") as handle:
        for event in (_eve(121, ATTACKER_IP, "ET SCAN Potential SSH Scan"), _eve(131, INNOCENT_IP, "ET INFO x")):
            handle.write(json.dumps(event) + "\n")
    return load_capture(labelled), tmp_path


@pytest.fixture
def detectors(capture):
    loaded, directory = capture
    template = str(directory / "{capture}")
    found = [score_rules([loaded]), score_rules([loaded], "rules-low (H8)", rules_low_thresholds(load_zones())),
             score_llm("gemma3:4b", template + ".ollama.gemma3-4b.predictions.jsonl", [loaded],
                       require_committed=False)]
    for variant in (H1B, H1):
        found.append(score_hybrid(HybridRun("hybrid gemma3:4b", template + ".hybrid.predictions.jsonl"), [loaded],
                                  require_committed=False, variant=variant).detector)
    found.append(score_suricata(SuricataRun("suricata", str(directory / "{capture}" / "eve-alerts.json.gz"), True),
                                [loaded]))
    for detector in found:
        add_pooled(detector)
    return {d.name: d for d in found}


def _summary(rows):
    """Per part: (recall hits, attack windows), (FP, BENIGN windows), client (FP, BENIGN), ttd_s per episode."""
    return {r.part: ((r.binary.tp, r.binary.tp + r.binary.fn), (r.binary.fp, r.binary.fp + r.binary.tn), r.client,
                     [e.ttd_s for e in r.episodes]) for r in rows}


def test_the_capture_has_its_parts_and_episodes(capture):
    loaded, _ = capture
    assert [p.name for p in loaded.parts] == ["S", "M", "K"]
    parts = record_parts(loaded)
    assert [(r["src_ip"], r["label"], part) for r, part in zip(loaded.records, parts)] == [
        (ATTACKER_IP, "SSH_BRUTEFORCE", "S"), (INNOCENT_IP, "BENIGN", "S"), (ATTACKER_IP, "SSH_BRUTEFORCE", "M"),
        (INNOCENT_IP, "BENIGN", "M"), (ATTACKER_IP, "SSH_BRUTEFORCE", "M"), (INNOCENT_IP, "BENIGN", "K"),
        (INNOCENT_IP, "BENIGN", "K"), (INNOCENT_IP, "BENIGN", "K")]


def test_every_detector_row_is_split_by_part(capture, detectors):
    loaded, _ = capture
    got = {name: _summary(part_scores(d, loaded, INNOCENT_IP)) for name, d in detectors.items()}
    # Rules (threshold 9): the 5-connection window of S is missed; M detected from its window at 110 s.
    assert got["rules"] == {"S": ((0, 1), (0, 1), (0, 1), [None]), "M": ((2, 2), (0, 1), (0, 1), [4.0]),
                            "K": ((0, 0), (0, 3), (0, 3), [])}
    # H8 (threshold 3) also fires on the window of S.
    assert got["rules-low (H8)"]["S"] == ((1, 1), (0, 1), (0, 1), [2.0])
    # LLM-only: the wrong class in S is a binary TP but not a detection of the episode; the client FP is in K.
    assert got["gemma3:4b"] == {"S": ((1, 1), (0, 1), (0, 1), [None]), "M": ((2, 2), (0, 1), (0, 1), [4.0]),
                                "K": ((0, 0), (1, 3), (1, 3), [])}
    # H1b rejects HTTP_FLOOD on an SSH-zone window; H1 keeps it. Neither sees the client's CLEAR_BENIGN windows.
    assert got["hybrid gemma3:4b"]["S"] == ((0, 1), (0, 1), (0, 1), [None])
    assert got["hybrid gemma3:4b H1 (ablation)"]["S"] == ((1, 1), (0, 1), (0, 1), [None])
    for name in ("hybrid gemma3:4b", "hybrid gemma3:4b H1 (ablation)"):
        assert got[name]["M"] == ((2, 2), (0, 1), (0, 1), [4.0]) and got[name]["K"][1] == (0, 3)
    # Suricata: the SSH scan alert at 121 s detects M at 122 s; ATTACK_OTHER on the client in K.
    assert got["suricata"] == {"S": ((0, 1), (0, 1), (0, 1), [None]), "M": ((1, 2), (0, 1), (0, 1), [14.0]),
                               "K": ((0, 0), (1, 3), (1, 3), [])}


def test_parts_add_up_to_the_whole_capture(capture, detectors):
    loaded, _ = capture
    for detector in detectors.values():
        rows = part_scores(detector, loaded, INNOCENT_IP)
        assert sum(r.windows for r in rows) == len(loaded.records)
        assert sum(len(r.episodes) for r in rows) == len(detector.episodes[loaded.name])
        whole = detector.filtered[loaded.name]
        assert sum(r.binary.fp for r in rows) == sum(
            1 for t, p in zip(whole.y_true, whole.y_pred) if t == "BENIGN" and p != "BENIGN")


def test_t7_lines(capture, detectors):
    loaded, _ = capture
    lines = t7_lines([loaded], list(detectors.values()), INNOCENT_IP)
    text = "\n".join(lines)
    assert "| eval-09 | K | gemma3:4b | 3 | n/a (0/0) | 0.333 (1/3) [0.061, 0.792] | 1 | " in text
    assert "| eval-09 | S | rules-low (H8) | 2 | 1.000 (1/1) [0.207, 1.000] | " in text
    assert "| eval-09 | M | suricata | 3 | 0.500 (1/2) " in text and text.count("| eval-09 | K |") == len(detectors)
    assert "eval-09: 0 windows outside every part" in text
    header = next(line for line in lines if line.startswith("| capture | part | episode |"))
    assert header.endswith("| rules | rules-low (H8) | gemma3:4b | hybrid gemma3:4b | "
                           "hybrid gemma3:4b H1 (ablation) | suricata |")
    assert (f"| eval-09 | S | SSH_BRUTEFORCE {to_iso(100.0)}–00:01:44Z | missed | 2.0 | missed | missed | missed | "
            "missed |") in lines
    assert f"| eval-09 | M | SSH_BRUTEFORCE {to_iso(108.0)}–00:02:04Z | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 14.0 |" in lines


def test_a_window_outside_every_part_is_only_counted(capture, detectors):
    loaded, _ = capture
    loaded.records[-1] = {**loaded.records[-1], "part": None}
    rows = part_scores(detectors["rules"], loaded, INNOCENT_IP)
    assert [r.windows for r in rows] == [2, 3, 2]
    assert "eval-09: 1 windows outside every part" in "\n".join(t7_lines([loaded], [detectors["rules"]],
                                                                         INNOCENT_IP))


def test_a_capture_without_parts_is_refused(capture, detectors):
    loaded, _ = capture
    records = loaded.records
    loaded.records = [{k: v for k, v in r.items() if k != "part"} for r in records]
    with pytest.raises(CompareError, match="no record has a `part`"):
        record_parts(loaded)
    loaded.records = [{**r, "part": "X"} for r in records]
    with pytest.raises(CompareError, match=r"parts the manifest does not have: \['X'\]"):
        record_parts(loaded)
    loaded.records, loaded.parts = records, []
    with pytest.raises(CompareError, match="no part lines"):
        part_scores(detectors["rules"], loaded, INNOCENT_IP)


def test_an_episode_belongs_to_the_part_of_its_middle(capture, detectors):
    loaded, _ = capture
    first, second = detectors["rules"].episodes[loaded.name]
    assert episode_part(first, loaded.parts) == "S" and episode_part(second, loaded.parts) == "M"
    assert episode_part(first, loaded.parts[1:]) is None
