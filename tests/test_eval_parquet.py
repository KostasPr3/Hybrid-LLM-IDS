"""Phase 2D Parquet round-trip tests (spec R10).

Records from the real extractor are written to Parquet and read back; the
result must equal the input exactly (dict key order aside), and `label` and
`src_macs` must survive in particular.
"""

from ptyxiaki.eval import BENIGN
from ptyxiaki.eval.label import Episode, label_records
from ptyxiaki.eval.parquet import read_parquet, write_parquet
from tests.helpers import (
    ATTACKER_IP,
    INNOCENT_IP,
    VICTIM_IP,
    on_wire,
    records_for,
    tcp_session,
)


def _records():
    packets = []
    for i, start in enumerate([1000.5, 1002.5, 1004.5]):
        for pkt in tcp_session(start, dport=80, sport=40000 + i, src=ATTACKER_IP, dst=VICTIM_IP,
                               payloads=[b"GET / HTTP/1.1\r\n\r\n"]):
            packets.append(on_wire(pkt, "08:00:27:aa:aa:aa", pkt.time))
    for i, start in enumerate([1000.5, 1002.5]):
        for pkt in tcp_session(start, dport=80, sport=50000 + i, src=INNOCENT_IP, dst=VICTIM_IP,
                               payloads=[b"GET / HTTP/1.1\r\n\r\n"]):
            packets.append(on_wire(pkt, "08:00:27:bb:bb:bb", pkt.time))
    return records_for(packets)


def test_roundtrip_equals_input(tmp_path):
    records = _records()
    assert records  # not empty
    path = str(tmp_path / "x.parquet")
    rows = write_parquet(records, path)
    assert rows == len(records)
    assert read_parquet(path) == records


def test_label_and_macs_preserved(tmp_path):
    records = _records()
    episode = Episode("HTTP_FLOOD", ATTACKER_IP, 1002.0, 1010.0)
    labelled = label_records(records, [episode])
    path = str(tmp_path / "labelled.parquet")
    write_parquet(labelled, path)
    back = read_parquet(path)

    assert back == labelled
    # Labels survive as strings, both classes present.
    labels = {r["label"] for r in back}
    assert labels == {BENIGN, "HTTP_FLOOD"}
    # src_macs survives as a non-empty list for the attacker rows.
    attacker_macs = [r["src_macs"] for r in back if r["src_ip"] == ATTACKER_IP]
    assert attacker_macs and all(m == ["08:00:27:aa:aa:aa"] for m in attacker_macs)
