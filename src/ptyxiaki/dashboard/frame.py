"""The frame every SOC page shares (Phase 4B spec D5, D13, D16): source, replay time, top bar, navigation.

- Replay (no `--live-dir`): a recorded run (a7) with the replay slider, play /
  pause and the speed ×1 / ×5 / ×20 (spec D13). Read-only: no LLM call, no
  mitigation, the console locked.
- Live (`--live-dir`): the run's logs followed with `LiveTail`, refreshed every
  ~2 s; the time is the wall clock. With `--console` the operator can log in
  (spec D10); the actions go to the detector as requests (D9).
"""

from __future__ import annotations

import getpass
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import streamlit as st

from ptyxiaki.dashboard import auth, soc, ui
from ptyxiaki.dashboard.console import ConsoleClient
from ptyxiaki.dashboard.palette import Palette, palette
from ptyxiaki.dashboard.results import input_signature

RUN = "a7-demo"
SPEEDS = {"×1": 1, "×5": 5, "×20": 20}
TICK_SECONDS = 1.0
LIVE_REFRESH_SECONDS = 2.0
STALE_SECONDS = 6.0
NOTICE_KEY = "console_notice"  # a fixed text for the next run of the page (actions: a confirmation closed without a request)


@dataclass
class Context:
    run: soc.Run
    t: float
    pal: Palette
    live: bool
    console: ConsoleClient | None = None
    state: dict | None = None  # pending.json (live with --console)
    user: str | None = None  # the logged-in operator
    warnings: list[str] = field(default_factory=list)

    @property
    def pending(self) -> list[dict]:
        return list((self.state or {}).get("pending") or [])


@st.cache_resource(max_entries=2, show_spinner="Φόρτωση του run…")
def _replay_run(name: str, signature: tuple) -> soc.Run:  # signature: the cache key of spec D6
    return soc.load_run(soc.RUNS[name])


@st.cache_resource(max_entries=2)
def _live_source(folder: str, manifest: str | None) -> soc.LiveSource:
    return soc.LiveSource(folder, manifest)


@st.cache_resource(max_entries=2)
def _console_client(folder: str) -> ConsoleClient:
    return ConsoleClient(folder)


@st.cache_resource
def lockout() -> auth.Lockout:
    """One failure counter for the whole process (spec T6), shared by every session and tab."""
    return auth.Lockout()


def _dt(t: float) -> datetime:
    return datetime.fromtimestamp(t, timezone.utc)


def _replay_controls(run: soc.Run) -> float:
    start, end = int(run.start), int(run.end) + 1
    options = [soc.clock(s) for s in range(start, end + 1)]
    if "t_next" in st.session_state:  # set by the previous run while playing (the widget is not drawn yet here)
        st.session_state["t"] = st.session_state.pop("t_next")
    with st.container(key="replay", width=220):
        chosen = st.select_slider("Ώρα αναπαραγωγής", options=options, value=options[-1], key="t",
                                  bind="query-params", label_visibility="collapsed",
                                  help="Ώρα αναπαραγωγής (spec D13): ό,τι φαίνεται σταματά εδώ.")
    playing = st.session_state.get("playing", False)
    with st.container(key="play", width="content"):
        if st.button("", icon=":material/pause:" if playing else ":material/play_arrow:", key="play-button",
                     help="Παύση" if playing else "Αναπαραγωγή"):
            playing = not playing
            if playing and chosen == options[-1]:
                st.session_state["t_next"] = options[0]  # play from the start once at the end
            st.session_state["playing"] = playing
            st.rerun()
    with st.container(key="speed", width="content"):
        st.segmented_control("Ταχύτητα", list(SPEEDS), default="×1", key="speed-choice",
                             label_visibility="collapsed")
    day = _dt(run.start).date()
    hh, mm, ss = (int(x) for x in chosen.split(":"))
    t = datetime(day.year, day.month, day.day, hh, mm, ss, tzinfo=timezone.utc).timestamp()
    if t < run.start - 1:
        t += 86400
    st.session_state["_options"] = (options[0], options[-1])
    return t


def _ok(summary: dict, *keys: str) -> bool | None:
    values = [summary.get(k) for k in keys]
    if any(v is None for v in values):
        return None
    return all(v == 0 for v in values)


def chips(run: soc.Run, now: float) -> list[tuple[str, bool | None]]:
    s = run.summary
    model = run.model or (run.stats or {}).get("llm_model") or "LLM"
    if run.live:
        stats = run.stats or {}
        beat = soc.number(stats.get("heartbeat"))
        detector = None if beat is None else (now - beat) < STALE_SECONDS and not stats.get("stopped")
        loaded = stats.get("llm_loaded") if isinstance(stats.get("llm_loaded"), bool) else None
        return [("Detector", detector), (f"Ollama · {model}", loaded),
                ("Agent · Victim:2222", _ok(s, "ssh_master_restarts", "blocks_failed"))]
    return [("Detector", _ok(s, "capture_kernel_drops", "records_invalid")),
            (f"Ollama · {model}", _ok(s, "llm_backend_refused")),
            ("Agent · Victim:2222", _ok(s, "ssh_master_restarts", "blocks_failed"))]


def frame(slug: str) -> Context:
    """Draw the top bar and the navigation; return what the page shows."""
    args = st.session_state["args"]
    pal = palette(st.context.theme.type or "dark")
    live = bool(getattr(args, "live_dir", None))
    holder: dict = {}
    if live:
        source = _live_source(str(args.live_dir), getattr(args, "manifest", None))
        run = source.load()
        now = time.time()

        def extra() -> None:
            with st.container(key="topbar-clock", width="content"):
                st.text(f"{soc.clock(now)} UTC")

        ui.topbar(soc.shifted_label(f"LIVE · {run.name}", run.traffic_offset), "pending", None, chips(run, now),
                  extra=extra)
        t = now
    else:
        run = _replay_run(RUN, input_signature([p for p in soc.RUNS[RUN].paths() if p is not None]))

        def extra() -> None:
            holder["t"] = _replay_controls(run)
            with st.container(key="topbar-clock", width="content"):
                st.text(f"{soc.clock(holder['t'])} UTC")

        ui.topbar(f"REPLAY · {run.name}", "blocked", None, chips(run, run.end), extra=extra)
        t = holder["t"]

    ctx = Context(run, t, pal, live, warnings=list(run.warnings))
    if live and getattr(args, "console", False):
        ctx.console = _console_client(str(args.live_dir))
        ctx.state, problem = ctx.console.state()
        if problem:
            ctx.warnings.append(problem)
        ctx.user = session_user()
    notice = st.session_state.pop(NOTICE_KEY, None)
    if notice:
        ctx.warnings.insert(0, notice)
    found = soc.incidents(run, t)
    ui.nav(st.session_state["nav_slot"], st.session_state["pages"], slug,
           {"alerts": len(soc.alerts_until(run, t)), "incidents": len(found), "response": len(ctx.pending)})
    for warning in ctx.warnings[:4]:
        st.warning(warning, icon=":material/warning:")  # plain text: file names and fixed words only
    return ctx


def session_user() -> str | None:
    """The logged-in operator, after the idle check (spec T6: logout after 10 minutes without an action).

    The page calls it in `frame`, and the confirmation's "Ναι" again: that click reruns the dialog alone.
    """
    user = st.session_state.get("console_user")
    if user is None:
        return None
    if auth.idle_expired(st.session_state.get("last_action"), time.time()):
        st.session_state.pop("console_user", None)
        st.toast("Αποσύνδεση λόγω αδράνειας (10′).", icon=":material/logout:")
        return None
    return user


def touch() -> None:
    st.session_state["last_action"] = time.time()


def login_form() -> None:
    """The console login (spec D10). Only the hash is compared; the counter is shared by the whole process."""
    locked = lockout().locked_for()
    with st.form("login", border=True, enter_to_submit=True):
        st.markdown("#### Σύνδεση στην κονσόλα")
        password = st.text_input("Κωδικός", type="password")
        sent = st.form_submit_button("Σύνδεση", icon=":material/login:", disabled=locked > 0)
    if locked > 0:
        st.error(f"Η κονσόλα είναι κλειδωμένη για {soc.mmss(locked)} μετά από 5 αποτυχίες.", icon=":material/lock:")
        return
    if sent:
        try:
            record = auth.load_record()
        except auth.AuthError as exc:
            st.error(str(exc), icon=":material/key_off:")
            return
        outcome = lockout().attempt(password, record)
        if outcome == "ok":
            st.session_state["console_user"] = getpass.getuser()
            touch()
            st.rerun()
        elif outcome == "locked":
            st.error("Πέντε αποτυχίες: η κονσόλα κλείδωσε για 5′.", icon=":material/lock:")
        else:
            st.error("Λάθος κωδικός.", icon=":material/error:")


def finish(ctx: Context) -> None:
    """At the end of a page: advance the replay while playing, or refresh the live page (spec D5, D13).

    Live, an open confirmation is drawn here instead and the refresh waits until it closes (Ναι, Όχι, dismiss,
    or the first run after its minute, `actions.CONFIRM_SECONDS`).
    """
    if ctx.live:
        from ptyxiaki.dashboard import actions  # actions imports this module

        if actions.confirm_open() and actions.confirm_expired():
            actions.close_confirm(actions.EXPIRED_NOTICE)  # closed without a request; the refresh shows the notice
        if actions.confirm_open():  # no refresh while the operator confirms (B3 attempt 1, 04/11)
            actions.show_confirm(ctx)
            return
        time.sleep(LIVE_REFRESH_SECONDS)
        st.rerun()
    if st.session_state.get("playing"):
        _first, last = st.session_state.get("_options", (None, None))
        speed = SPEEDS.get(st.session_state.get("speed-choice") or "×1", 1)
        nxt = min(ctx.t + speed, ctx.run.end + 1)
        label = soc.clock(nxt)
        if nxt >= ctx.run.end:
            label = last or label
            st.session_state["playing"] = False
        st.session_state["t_next"] = label
        time.sleep(TICK_SECONDS)
        st.rerun()
