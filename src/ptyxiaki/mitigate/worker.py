"""Run blocks on a background thread, so mitigation never stalls detection.

One block over SSH costs a round trip, and a failing one costs its retries
(up to ~31 s with the enforcing host down). Done inline, that time would stop
the detector from reading its records while an attack is under way. The
worker takes alerts off a queue in order and hands each to the Firewall.

`close()` drains the queue, but only until a deadline: with the enforcing
host unreachable, draining fifty queued alerts would hold shutdown for
minutes. Alerts still queued when the deadline passes are not attempted;
each is recorded as `block_abandoned` (ERROR log, event, counter, summary
warning), so nothing is dropped silently. The block in progress at the
deadline always finishes.
"""

import logging
import queue
import threading
import time
from collections.abc import Callable

from ptyxiaki.detect.rules.engine import Alert
from ptyxiaki.mitigate.firewall import Firewall

logger = logging.getLogger(__name__)

# How long close() keeps attempting queued blocks before abandoning the rest.
DEFAULT_DRAIN_SECONDS = 15.0

_STOP = object()


class MitigationWorker:
    def __init__(
        self,
        firewall: Firewall,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.firewall = firewall
        self.clock = clock
        self.monotonic = monotonic
        self._drain_deadline: float | None = None
        self._queue: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name="mitigation", daemon=True)
        self._thread.start()

    def submit(self, alert: Alert) -> None:
        """Queue one alert, stamped with the time it was handed over (t_alert)."""
        self._queue.put((alert, self.clock()))

    def close(self, drain_seconds: float = DEFAULT_DRAIN_SECONDS) -> None:
        """Attempt queued blocks for up to `drain_seconds`, abandon (and report) the rest, stop."""
        self._drain_deadline = self.monotonic() + drain_seconds
        self._queue.put(_STOP)
        self._thread.join()

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                return
            alert, t_alert = item
            try:
                deadline = self._drain_deadline
                if deadline is not None and self.monotonic() > deadline:
                    self.firewall.abandon(alert, t_alert, "shutdown drain deadline passed")
                    continue
                self.firewall.block(alert, t_alert)
            except Exception:  # noqa: BLE001 - one bad alert must not end mitigation
                # Firewall.block reports its own failures; this is a bug, and
                # still counted, so the summary cannot claim a clean run.
                self.firewall.stats["blocks_failed"] += 1
                logger.exception("mitigation of %s crashed", getattr(alert, "src_ip", alert))
