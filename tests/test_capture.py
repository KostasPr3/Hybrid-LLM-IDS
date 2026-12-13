"""Tests for the capture socket setup in capture/sniffer.py.

No raw socket is ever opened: the Scapy listen socket and AsyncSniffer are
replaced by fakes, which is all these tests need to check what the sniffer
asks the kernel for.
"""

import logging
import socket
import struct
from collections import Counter

import pytest

import ptyxiaki.capture.sniffer as sniffer
from ptyxiaki.capture.sniffer import (
    PACKET_STATISTICS,
    SO_RCVBUFFORCE,
    SOL_PACKET,
    CaptureStats,
    capture_packets,
    capture_summary_lines,
    read_kernel_stats,
    set_receive_buffer,
)
from ptyxiaki.detect.rules.__main__ import main, print_summary
from ptyxiaki.detect.rules.engine import RuleEngine
from ptyxiaki.detect.rules.filters import AlertFilter


class FakeRawSocket:
    """Stands in for the AF_PACKET socket, recording every option set on it."""

    def __init__(self, deny_force: bool = False, kernel_reads: list[tuple[int, int]] | None = None):
        self.deny_force = deny_force
        self.kernel_reads = list(kernel_reads or [])
        self.options: list[tuple[int, int, int]] = []
        self.rcvbuf = 0

    def setsockopt(self, level: int, option: int, value: int) -> None:
        if self.deny_force and option == SO_RCVBUFFORCE:
            raise PermissionError("Operation not permitted")
        self.options.append((level, option, value))
        # Linux doubles the request and reports the doubled value.
        self.rcvbuf = value * 2

    def getsockopt(self, level: int, option: int, buflen: int | None = None):
        if (level, option) == (socket.SOL_SOCKET, socket.SO_RCVBUF):
            return self.rcvbuf
        if (level, option) == (SOL_PACKET, PACKET_STATISTICS):
            return struct.pack("II", *self.kernel_reads.pop(0))
        raise AssertionError(f"unexpected getsockopt({level}, {option})")


def test_the_buffer_is_forced_past_rmem_max_with_the_requested_size():
    raw = FakeRawSocket()

    effective = set_receive_buffer(raw, 16 * 2**20)

    assert raw.options == [(socket.SOL_SOCKET, SO_RCVBUFFORCE, 16 * 2**20)]
    assert effective == 32 * 2**20


def test_without_cap_net_admin_it_falls_back_and_says_the_buffer_is_capped(caplog):
    raw = FakeRawSocket(deny_force=True)

    with caplog.at_level(logging.WARNING, logger="ptyxiaki.capture.sniffer"):
        set_receive_buffer(raw, 16 * 2**20)

    assert raw.options == [(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 2**20)]
    assert "rmem_max" in caplog.text


def test_kernel_counters_are_added_up_because_each_read_resets_them():
    raw = FakeRawSocket(kernel_reads=[(700, 40), (301, 2)])
    stats = CaptureStats()

    read_kernel_stats(raw, stats)
    read_kernel_stats(raw, stats)

    assert (stats.kernel_packets, stats.kernel_drops) == (1001, 42)


def test_a_lossless_run_has_no_warning_and_a_lossy_one_is_marked():
    clean = capture_summary_lines(CaptureStats(kernel_packets=1001, kernel_drops=0))
    lossy = capture_summary_lines(CaptureStats(kernel_packets=1001, kernel_drops=835))

    assert clean == ["capture_kernel_packets: 1001", "capture_kernel_drops: 0"]
    assert lossy[-1] == "WARNING: kernel dropped 835 packets - results undercount the traffic"


def test_capture_packets_hands_its_own_socket_to_the_sniffer_and_reads_the_drops_before_closing(monkeypatch):
    """The wiring: filter on our socket, buffer set, counters read, socket closed."""
    events: list[str] = []
    raw = FakeRawSocket(kernel_reads=[(1001, 0)])

    class FakeListenSocket:
        def __init__(self, iface, filter):
            self.iface, self.filter, self.ins = iface, filter, raw

        def close(self):
            events.append("close")

    class FakeAsyncSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.running = False
            FakeAsyncSniffer.instance = self

        def start(self):
            events.append("start")
            self.kwargs["started_callback"]()

    real_read = sniffer.read_kernel_stats

    def recording_read(raw_socket, stats):
        events.append("read_stats")
        real_read(raw_socket, stats)

    monkeypatch.setattr(sniffer.conf, "L2listen", FakeListenSocket)
    monkeypatch.setattr(sniffer, "AsyncSniffer", FakeAsyncSniffer)
    monkeypatch.setattr(sniffer, "read_kernel_stats", recording_read)
    stats = CaptureStats()

    assert list(capture_packets("enp0s8", "tcp", rcvbuf_bytes=4 * 2**20, stats=stats)) == []

    listen_socket = FakeAsyncSniffer.instance.kwargs["opened_socket"]
    assert (listen_socket.iface, listen_socket.filter) == ("enp0s8", "tcp")
    assert "filter" not in FakeAsyncSniffer.instance.kwargs
    assert (socket.SOL_SOCKET, SO_RCVBUFFORCE, 4 * 2**20) in raw.options
    assert stats == CaptureStats(kernel_packets=1001, kernel_drops=0, effective_rcvbuf=8 * 2**20)
    assert events == ["start", "read_stats", "close"]


def test_the_detector_summary_carries_the_capture_counters(capsys):
    engine = RuleEngine([], 2.0)

    print_summary(engine, AlertFilter(), Counter(), CaptureStats(kernel_packets=1001, kernel_drops=3))

    err = capsys.readouterr().err
    assert "capture_kernel_packets: 1001" in err
    assert "capture_kernel_drops: 3" in err
    assert "WARNING: kernel dropped 3 packets" in err


@pytest.mark.parametrize("value", ["0", "-1", "2048", "4096"])
def test_a_buffer_size_outside_what_setsockopt_takes_is_refused(value, capsys):
    """2048 MiB and up overflow setsockopt's C int and used to crash with a traceback."""
    assert main(["--iface", "enp0s8", "--rcvbuf-mb", value]) == 2
    assert "--rcvbuf-mb must be between 1 and 2047" in capsys.readouterr().err
