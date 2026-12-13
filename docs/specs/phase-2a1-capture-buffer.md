# Phase 2A.1 spec: live capture must not drop packets on a burst

Status: ready for implementation · Author: planning session (Cowork) · Date: 2026-09-25
Branch: `phase-2a1-capture-buffer` off `main`. Small fix plus measurement. Don't widen the scope.

## 1. What was measured on the Defender VM (2026-09-25)

Traffic: `nmap -sS -p 1-1000 192.168.56.20` from the Attacker (`192.168.56.10`). It takes 0.67 s,
about 3000 pkt/s including the Victim's replies. The reference is tcpdump on the same interface
with the same BPF filter, running at the same time.

| Capture | Attacker packets seen (of 1001) |
|---|---|
| tcpdump (reference), 0 kernel drops | 1001 |
| detector `--iface`, Scapy default socket, runs 1–4 | 166, 165, 227, 173 |
| detector `--pcap` on tcpdump's file | 1001 |
| detector `--iface`, **Scapy socket receive buffer raised to 16 MiB** | **648 + 353 = 1001** (the scan straddled two windows) |

Rules, extractor and windowing are correct. Only live capture loses packets, silently and
consistently: 75–90% of this burst.

## 2. Root cause (verified in Scapy 2.7.0 source and on the VM)

`scapy/arch/linux/__init__.py`, in `L2Socket.__init__` (inherited by `L2ListenSocket`):
after `bind()`, Scapy calls `setsockopt(SOL_SOCKET, SO_RCVBUF, conf.bufsize)` with
`conf.bufsize = 2**16`. The kernel doubles that value, so the capture socket always gets a
**128 KiB** receive buffer. The system default (`net.core.rmem_default`) is ignored, which is
why raising it via `sysctl` alone changed nothing (measured: 173 packets). About 170 small
packets fit in 128 KiB. A burst fills the buffer faster than Python drains it, and the kernel
drops the rest without any error.

`SO_RCVBUF` is also capped by `net.core.rmem_max` (default 212992). `SO_RCVBUFFORCE`
(value 33 on Linux; **not** exported by Python's `socket` module) bypasses that cap for
processes with `CAP_NET_ADMIN`. The capture already runs as root. Verified: with
`rmem_max=212992`, `SO_RCVBUF=16 MiB` → 425984 effective; `SO_RCVBUFFORCE=16 MiB` → 33554432.

## 3. Requirements

1. **`capture/sniffer.py::capture_packets()` gets `rcvbuf_bytes: int = 16 * 2**20`.**
   Create the Scapy listen socket yourself (`L2ListenSocket(iface=..., filter=...)`, so the
   filter/promisc behaviour stays unchanged). *After* construction, set
   `setsockopt(SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, rcvbuf_bytes)`. Pass the socket to
   `AsyncSniffer(opened_socket=...)`. If `SO_RCVBUFFORCE` raises `PermissionError`, fall back to
   `SO_RCVBUF` and log a WARNING that says the effective size is capped by
   `net.core.rmem_max`. Do **not** use `conf.bufsize`: it's global mutable state and capped by
   `rmem_max`. Name the constant (`SO_RCVBUFFORCE = 33`) with a comment explaining why it's
   hard-coded.
2. **Log the effective buffer at startup** (INFO): read back `getsockopt(SOL_SOCKET, SO_RCVBUF)`.
   Linux reports twice the requested value, and the log line should say so.
3. **Count kernel drops, like tcpdump does.** Before the capture socket closes, read
   `getsockopt(SOL_PACKET=263, PACKET_STATISTICS=6, 8)` → `struct.unpack("II", ...)` =
   `(tp_packets, tp_drops)`. Reading it **resets** the counters, so if it's read more than once,
   accumulate the values. Expose the totals to callers, e.g. a small stats object or a
   callback; the design is the implementer's choice. The detector summary (stderr) gains
   `capture_kernel_packets` and `capture_kernel_drops`, and so does the extractor CLI `--iface` path.
   **A run with `capture_kernel_drops > 0` must be visibly marked in the summary**
   (e.g. `WARNING: kernel dropped N packets - results undercount the traffic`).
4. **CLI flag** `--rcvbuf-mb` (int, default 16) on both `detect.rules` and `features.extractor`.
5. **Don't change** the windowing, rules or filters. The tick path was verified live:
   an alert is emitted ~0.6 s after `window_end` without Ctrl+C.
6. **Tests.** Unit-test the socket setup with a fake socket (monkeypatch): `SO_RCVBUFFORCE` is
   requested with the right size, the fallback path logs the warning, and drop-counter
   accumulation sums two reads correctly. Don't open raw sockets in pytest.

## 4. Documentation fixes (same branch)

- `CLAUDE.md`, Phase 2A note: replace "the live run went well" with the measured facts from
  §1 and the fix. Record the live tick as verified (alert at `window_end + ~0.6 s`).
- `CLAUDE.md` / `docs/`: a **how to run live** note. When the detector runs under `sudo`
  straight to the terminal, alerts appeared on screen only at Ctrl+C, although timestamped
  output (piped) proved they were emitted on time. The likely cause is sudo's pty relay on
  Ubuntu 26.04; this wasn't root-caused. Recommend piping, e.g. the timestamping loop:
  `... 2>&1 | while IFS= read -r l; do echo "$(date -u +%T.%N | cut -c1-12) $l"; done`.
- New known limitation (for the thesis): under a burst the buffer turns loss into **delay**.
  In the verified run, the first window's alert came out at `window_end + 0.74 s`, which
  was backlog drain time. That's a latency cost, not a correctness one.

## 5. Acceptance (live, on the Defender VM, with the user)

With `rmem_max` **at its default** (reboot the VM, or set it back to 212992) so that the
`SO_RCVBUFFORCE` path is what's being tested:
- detector `--iface enp0s8 --bpf "host 192.168.56.10 and host 192.168.56.20" --cooldown 0`
  against the same `nmap` run, with tcpdump capturing in parallel;
- the sum of `packet_count` over the attacker's alerts equals tcpdump's count for the attacker (1001);
- the summary shows `capture_kernel_drops: 0` and the startup log shows the ~32 MiB effective buffer;
- `pytest` is green.

Merge to `main` only after this live check passes.
