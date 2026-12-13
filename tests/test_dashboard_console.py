"""Phase 4B console actions under the live refresh (B3 attempt 1, bug 1).

The live page reruns itself every ~2 s (`frame.finish`). In the B3 run of
04/11 the operator's "Έγκριση block" / "Απόρριψη" / "Unblock" did nothing:
no request file, no audit. These tests drive the real Απόκριση page with
AppTest and let the timer fire between the operator's clicks, as it does in
the lab.
"""

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ptyxiaki.dashboard import frame

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

IP = "192.168.56.40"


def _response_app():
    from types import SimpleNamespace

    import streamlit as st

    from ptyxiaki.dashboard import pages_soc

    st.session_state["args"] = SimpleNamespace(live_dir=st.session_state["test_dir"], manifest=None, console=True)
    pages = {"response": st.Page(pages_soc.response_page, title="Απόκριση", url_path="response", default=True)}
    st.session_state["pages"] = pages
    st.session_state["nav_slot"] = st.sidebar.container()
    st.navigation(list(pages.values()), position="hidden").run()


class Timer:
    """`frame.finish` sleeps, then reruns: let `ticks` timer reruns happen, then stop the script."""

    def __init__(self) -> None:
        self.ticks = 0
        self.sleeps = 0

    def sleep(self, _seconds: float) -> None:
        self.sleeps += 1
        if self.ticks > 0:
            self.ticks -= 1
            return  # finish() goes on to st.rerun(): the timer's full-page rerun
        import streamlit as st

        st.stop()


@pytest.fixture
def console(tmp_path, monkeypatch):
    live = tmp_path / "live"
    (live / "console" / "requests").mkdir(parents=True)
    now = time.time()
    pending = {"id": 7, "ip": IP, "rule": "http_flood", "attack_type": "HTTP_FLOOD", "route": "ESCALATE",
               "zone": None, "confidence": 0.9, "reason": "many requests", "window_start": now - 5,
               "window_end": now - 4, "created": now - 3, "expires": now + 117, "refreshed": 0}
    state = {"v": 1, "updated": now, "pending": [pending], "silenced": [],
             "blocks": [{"ip": "192.168.56.10", "until": now + 300}], "pending_ttl": 120.0, "silence": 600.0}
    (live / "console" / "pending.json").write_text(json.dumps(state), encoding="utf-8")
    (live / "stats.json").write_text(json.dumps({"v": 1, "heartbeat": now, "counters": {}}), encoding="utf-8")
    timer = Timer()
    monkeypatch.setattr(frame, "time", SimpleNamespace(time=time.time, sleep=timer.sleep))
    app = AppTest.from_function(_response_app, default_timeout=30)
    app.session_state["test_dir"] = str(live)
    app.session_state["console_user"] = "kostas"
    app.session_state["last_action"] = now
    app.run()
    assert not app.exception
    return SimpleNamespace(app=app, timer=timer, requests=live / "console" / "requests")


def _requests(folder: Path) -> list[dict]:
    return [json.loads(p.read_bytes()) for p in sorted(folder.glob("*.json"))]


def _buttons(app) -> set[str]:
    return {b.key for b in app.button if b.key}


@pytest.mark.parametrize("button, action", [("approve-7", "approve"), ("reject-7", "reject"),
                                            ("unblock-192.168.56.10", "unblock")])
def test_a_console_action_survives_the_live_refresh(console, button, action):
    app, timer = console.app, console.timer
    assert button in _buttons(app)
    timer.ticks = 1  # the 2 s timer fires once after the click
    app.button(key=button).click().run()
    assert not app.exception
    assert f"yes-{action}" in _buttons(app), "the confirmation closed on the timer's rerun"
    timer.ticks = 1  # and once more after the "Ναι"
    app.button(key=f"yes-{action}").click().run()
    assert not app.exception
    sent = _requests(console.requests)
    assert [r["action"] for r in sent] == [action] and sent[0]["user"] == "kostas"
    assert f"yes-{action}" not in _buttons(app)  # the dialog is closed once the request is written


def test_no_closes_the_confirmation_without_a_request(console):
    app, timer = console.app, console.timer
    timer.ticks = 1
    app.button(key="approve-7").click().run()
    timer.ticks = 1
    app.button(key="no-approve").click().run()
    assert not app.exception
    assert "yes-approve" not in _buttons(app)
    timer.ticks = 1
    app.run()
    assert "yes-approve" not in _buttons(app) and _requests(console.requests) == []


def test_no_timer_rerun_while_the_confirmation_is_open(console):
    app, timer = console.app, console.timer
    timer.ticks, timer.sleeps = 5, 0
    app.button(key="approve-7").click().run()
    assert timer.sleeps == 0 and timer.ticks == 5  # finish() drew the dialog and did not sleep / rerun
    app.run()  # any later run (a click elsewhere): still open, still no refresh
    assert "yes-approve" in _buttons(app) and timer.sleeps == 0
    timer.ticks = 0
    app.button(key="no-approve").click().run()
    assert timer.sleeps == 1  # closed: the refresh is back


# --- "Ναι" on a pending that expired while the dialog was open: the detector refuses it --------------

def _live_server(live: Path, clock):
    from ptyxiaki.detect.rules.engine import Alert
    from ptyxiaki.mitigate.approval import (
        ApprovalMitigationWorker,
        ApprovalQueue,
        ConsoleServer,
        PlainConsoleDir,
    )
    from ptyxiaki.mitigate.firewall import Firewall
    from ptyxiaki.mitigate.runner import DryRunRunner

    firewall = Firewall(DryRunRunner(), sleep=lambda s: None)
    worker = ApprovalMitigationWorker(firewall)
    queue = ApprovalQueue(120, 600, clock=clock)
    server = ConsoleServer(PlainConsoleDir(str(live / "console")), queue, worker, firewall, clock=clock)
    queue.add(Alert(ts="2026-11-02T14:24:34Z", window_end="2026-11-02T14:24:36Z", src_ip=IP, rule="http_flood",
                    attack_type="HTTP_FLOOD", severity="high", confidence=0.8,
                    evidence={"detector": "llm", "route": "ESCALATE", "route_reason": "http_flood=48.5 in [45, 78)"},
                    description="test", src_macs=("08:00:27:00:00:40",)))
    server.write_pending()
    return server, worker


def test_yes_on_an_expired_pending_is_refused_and_the_page_says_so(console, tmp_path):
    app, timer = console.app, console.timer
    live = console.requests.parent.parent
    clock = SimpleNamespace(now=time.time())
    server, worker = _live_server(live, lambda: clock.now)
    try:
        (live / "console" / "pending.json").unlink()
        server.write_pending()  # pending #1 of .40, written by the real console server
        app.run()
        app.button(key="approve-1").click().run()
        assert "yes-approve" in _buttons(app)
        clock.now += 121
        server.poll()  # the pending expires while the operator reads the dialog
        app.run()
        assert "approve-1" not in _buttons(app) and "yes-approve" in _buttons(app)  # the dialog stays
        app.button(key="yes-approve").click().run()
        assert [r["action"] for r in _requests(console.requests)] == ["approve"]  # the request is still sent
        server.poll()
        audit = [json.loads(x) for x in (live / "console" / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
        assert [(a["action"], a["id"], a["result"], a["reason"]) for a in audit] == [("approve", 1, "refused", "expired")]
        timer.ticks = 0
        app.run()
        assert not app.exception
        errors = [e.value for e in app.error]
        assert any("ο detector το αρνήθηκε" in e and "έληξε" in e for e in errors), errors
        assert server.stats["console_refused"] == 1 and server.approvals.stats["pending_approved"] == 0
    finally:
        worker.close()


# --- review of bcd5d7b..a7d8dce, items 1 and 2: the open confirmation and time ---------------------

def _dialog_app():
    """What a click inside the open dialog runs in the browser: the dialog fragment alone.

    `frame()` does not run, so neither does the page's idle check; AppTest always reruns the whole script,
    so the page tests above cannot show this.
    """
    import streamlit as st

    from ptyxiaki.dashboard import actions
    from ptyxiaki.dashboard.console import ConsoleClient
    from ptyxiaki.dashboard.frame import Context

    ctx = Context(run=None, t=0.0, pal=None, live=True, console=ConsoleClient(st.session_state["test_dir"]))
    actions.show_confirm(ctx)


@pytest.fixture
def dialog(tmp_path):
    live = tmp_path / "live"
    (live / "console" / "requests").mkdir(parents=True)
    now = time.time()
    app = AppTest.from_function(_dialog_app, default_timeout=30)
    app.session_state["test_dir"] = str(live)
    app.session_state["console_user"] = "kostas"
    app.session_state["last_action"] = now
    app.session_state["console_confirm"] = {"action": "approve", "text": f"Μπλοκάρισμα {IP}; (εκκρεμές #7)",
                                            "pending_id": 7, "ip": None, "t": now}
    app.run()
    assert not app.exception and "yes-approve" in _buttons(app)
    return SimpleNamespace(app=app, requests=live / "console" / "requests")


def test_yes_in_the_dialog_alone_sends_the_request(dialog):
    app = dialog.app
    app.button(key="yes-approve").click().run()
    assert not app.exception
    sent = _requests(dialog.requests)
    assert [(r["action"], r["user"]) for r in sent] == [("approve", "kostas")]


def test_yes_after_the_idle_timeout_logs_out_and_sends_nothing(dialog):
    """Item 1: the operator opened the dialog and left; 10' later someone at the same browser clicks "Ναι"."""
    from ptyxiaki.dashboard import auth

    app = dialog.app
    app.session_state["last_action"] = time.time() - auth.IDLE_SECONDS - 1
    app.button(key="yes-approve").click().run()
    assert not app.exception
    assert _requests(dialog.requests) == []
    assert "console_user" not in app.session_state  # logged out, as the page's own check would do
    assert "yes-approve" not in _buttons(app)  # the dialog is closed


def test_yes_on_a_confirmation_older_than_a_minute_sends_nothing(dialog):
    """Item 2: a confirmation is good for 60 s; the login stays."""
    app = dialog.app
    ask = dict(app.session_state["console_confirm"])
    ask["t"] = time.time() - 61
    app.session_state["console_confirm"] = ask
    app.session_state["last_action"] = time.time()  # not idle
    app.button(key="yes-approve").click().run()
    assert not app.exception
    assert _requests(dialog.requests) == []
    assert "yes-approve" not in _buttons(app)
    assert app.session_state["console_user"] == "kostas"


def test_an_open_confirmation_expires_after_a_minute_and_the_refresh_resumes(console):
    """Item 2 on the page: an old "Unblock" must not lift a block the frozen page never showed."""
    app, timer = console.app, console.timer
    timer.sleeps = 0
    app.button(key="unblock-192.168.56.10").click().run()
    assert "yes-unblock" in _buttons(app) and timer.sleeps == 0
    ask = dict(app.session_state["console_confirm"])
    ask["t"] = time.time() - 61
    app.session_state["console_confirm"] = ask
    app.run()  # any run after the minute
    assert not app.exception
    assert "yes-unblock" not in _buttons(app) and timer.sleeps == 1  # closed, and the live refresh is back
    app.run()  # the refresh's rerun
    assert any("έληξε" in w.value for w in app.warning), [w.value for w in app.warning]
    assert _requests(console.requests) == []
