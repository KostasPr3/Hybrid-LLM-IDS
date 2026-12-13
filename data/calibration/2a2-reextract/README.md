# 2A.2 calibration set, re-extracted (Phase 3A)

The five Phase 2A.2 lab runs of 2026-09-26 (`baseline`, `port_scan`,
`syn_flood`, `udp_flood`, `icmp_flood`), extracted again from their PCAPs with
the current extractor. The original files at the top of `data/calibration/`
were written before Phase 2C.1, so they lack the connection features
(`new_conns`, `*_conns_per_port`, `http_requests`, `recent_*`) and the
top-level `src_macs`. The LLM detector renders every record with the same
fields, so its few-shot examples for PORT_SCAN, UDP_FLOOD and ICMP_FLOOD, and
its calibration smoke test, come from this directory instead (3A spec D8, as
amended 2026-10-18). The original files stay untouched: the 2A.2 calibration
report depends on them.

This is still the **calibration** set. Nothing here is an evaluation capture.

## How to produce it (on the Defender)

The PCAPs are on the Defender in `~/captures/`. Any Defender checkout at or
after main `866dfd8` has the current extractor (Phase 3A does not change it).

    cd ~/ptyxiaki
    git log -1 --format='%h %s'          # record this commit below
    mkdir -p data/calibration/2a2-reextract
    for name in baseline port_scan syn_flood udp_flood icmp_flood; do
        .venv/bin/python -m ptyxiaki.features.extractor --pcap ~/captures/$name.pcap \
            > data/calibration/2a2-reextract/$name.jsonl \
            2> ~/captures/reextract_$name.log
    done
    wc -l data/calibration/2a2-reextract/*.jsonl
    sha256sum ~/captures/{baseline,port_scan,syn_flood,udp_flood,icmp_flood}.pcap

Expected line counts, the same as the original files: baseline 42,
port_scan 4, syn_flood 12, udp_flood 12, icmp_flood 12. No root is needed:
`--pcap` reads a file and opens no interface.

Then, on Windows (Git Bash, from the repository root):

    scp 'kostas@192.168.56.30:ptyxiaki/data/calibration/2a2-reextract/*.jsonl' data/calibration/2a2-reextract/
    .venv/Scripts/python.exe -m pytest tests/test_llm_prompt.py -rs

That test file checks that each re-extracted file has the same windows, in the
same order, with the same Phase 1 feature values as the original file, that
every record now has all the features, and that the few-shot selection in the
header of `src/ptyxiaki/detect/llm/prompts/v1.txt` still equals
`select_examples(seed)`. Its skipped "re-extract pending" tests must now run
and pass. If the header check fails, the windows differ from the original
files: stop and look before changing the header. Then commit the five
`.jsonl` files and fill in the table below.

## Provenance

| File | Windows | PCAP SHA-256 | Defender commit |
|---|---|---|---|
| `baseline.jsonl` | 42 | `2726cf99bddb25420e7db894915264d69aaa14d1fb1c258d3a258846886bd406` | `866dfd8` |
| `port_scan.jsonl` | 4 | `927c13b0eb252ec4f82ce0db0071ede67dd568fe4ededac4f820d67a96a394f0` | `866dfd8` |
| `syn_flood.jsonl` | 12 | `39ef2ed39e9d7dbe67262190b9249e5af5e719db99426b3d026e3490a6899bb5` | `866dfd8` |
| `udp_flood.jsonl` | 12 | `46424d5059cbe95c681dab862b75f85ab193d27510ec7bbf99119275ff7a8690` | `866dfd8` |
| `icmp_flood.jsonl` | 12 | `dcfb75bc86fb06b9426a551cb148c816e7e20f3c528aae5d797904308387328f` | `866dfd8` |

Re-extracted on: 2026-10-19. The hashes are also in `pcap-sha256.txt`
(output of the `sha256sum` command above).
