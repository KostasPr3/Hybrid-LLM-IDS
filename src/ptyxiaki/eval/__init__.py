"""Phase 2D: mixed-traffic evaluation - labelling, Parquet export, metrics.

This package turns an evaluation capture (extractor JSONL) plus a ground-truth
manifest into a labelled dataset, exports it to Parquet, and measures any
decision layer (the rule baseline here, the LLM and hybrid in Phase 3B) against
the labels with one shared metrics function.

The seven classes every record and every prediction fall into: the six attack
types the rules emit, plus BENIGN for everything else (benign client traffic,
Victim replies, and any attacker window outside an episode). BENIGN is first so
it is column/row 0 of the confusion matrix.
"""

BENIGN = "BENIGN"

# The attack types, in a fixed order. This order is also the tie-break for a
# window that raises more than one alert of equal confidence (spec A3) and the
# column order of the confusion matrix.
ATTACK_TYPES = (
    "PORT_SCAN",
    "SYN_FLOOD",
    "UDP_FLOOD",
    "ICMP_FLOOD",
    "HTTP_FLOOD",
    "SSH_BRUTEFORCE",
)

CLASSES = (BENIGN, *ATTACK_TYPES)

#: Map each attack class to its lab traffic script (spec A5). The orchestrator
#: never runs anything outside this table.
TYPE_TO_SCRIPT = {
    "PORT_SCAN": "port_scan.sh",
    "SYN_FLOOD": "syn_flood.sh",
    "UDP_FLOOD": "udp_flood.sh",
    "ICMP_FLOOD": "icmp_flood.sh",
    "HTTP_FLOOD": "http_flood.sh",
    "SSH_BRUTEFORCE": "ssh_bruteforce.sh",
}
