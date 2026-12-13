"""Shared page pieces of the dashboard (Phase 4B spec D7, D7a, D16): logo, navigation, top bar, tiles and cards.

D7: every text that can come from a log or from the LLM is shown with
`st.text`, never as markdown or HTML. Markdown here carries only the page's own
fixed labels, colour words from closed sets and symbols. The only HTML/CSS the
page injects is the static `style.css`, one static theme file and the static
legend; none of them holds data.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import streamlit as st

HERE = Path(__file__).parent
STYLE = HERE / "style.css"
STATIC = HERE / "static"
LEGEND = HERE / "legend-timeline.html"

#: Badge / markdown colour per semantic role (the theme's colours, `.streamlit/config.toml`).
ROLE_COLOR = {"attack": "red", "blocked": "orange", "pending": "blue", "false": "violet", "healthy": "green",
              "muted": "gray", "medium": "yellow", "high": "red"}
STATE_DOT = {True: "green", False: "red", None: "gray"}


def load_style(mode: str) -> None:
    """Inject the static CSS (spec D7a, D16): the layout file and the theme's variables."""
    st.html(STYLE)
    st.html(HERE / ("theme-light.css" if mode == "light" else "theme-dark.css"))


def logo(mode: str) -> None:
    st.logo(str(STATIC / f"logo-{'light' if mode == 'light' else 'dark'}.svg"), size="large")


# --- navigation (spec D16: eight items, the ones not built yet faint and disabled) ---------------

@dataclass(frozen=True)
class NavItem:
    slug: str
    label: str
    icon: str
    page: object | None = None  # an st.Page; None = not built yet


NAV = (
    NavItem("overview", "Επισκόπηση", ":material/dashboard:"),
    NavItem("alerts", "Ειδοποιήσεις", ":material/notifications:"),
    NavItem("incidents", "Περιστατικά", ":material/assignment:"),
    NavItem("hosts", "Hosts", ":material/computer:"),
    NavItem("response", "Απόκριση", ":material/shield:"),
    NavItem("health", "Υγεία", ":material/monitor_heart:"),
    NavItem("audit", "Ημερολόγιο", ":material/list:"),
    NavItem("evaluation", "Αξιολόγηση", ":material/bar_chart:"),
)


def nav(slot, pages: dict[str, object], active: str, badges: dict[str, int] | None = None) -> None:
    """Fill the sidebar slot with the navigation; `badges` are counts from validated data (ints only)."""
    badges = badges or {}
    with slot.container(key="nav", gap=None):
        for item in NAV:
            page = pages.get(item.slug)
            with st.container(horizontal=True, vertical_alignment="center", gap=None, key=f"navitem-{'on' if item.slug == active else 'off' if page is None else 'link'}-{item.slug}"):
                if page is not None:
                    st.page_link(page, label=item.label, icon=item.icon, width="stretch")
                else:
                    st.button(item.label, icon=item.icon, disabled=True, type="tertiary", width="stretch",
                              key=f"nav-off-{item.slug}")
                count = badges.get(item.slug)
                if isinstance(count, int) and count > 0:
                    st.badge(str(count), color="blue")


# --- top bar ---------------------------------------------------------------------------------------

def chip(index: int, label: str, ok: bool | None) -> None:
    """A health chip: a coloured dot (closed set) and a label shown as plain text."""
    with st.container(horizontal=True, vertical_alignment="center", gap=None, key=f"chip-{index}", width="content"):
        st.markdown(f":{STATE_DOT[ok]}[●]")
        st.text(label)


def topbar(pill: str, pill_role: str, clock: str | None, chips: list[tuple[str, bool | None]],
           extra: Callable[[], object] | None = None) -> object:
    """The mockup's top bar: mode pill, UTC clock, an optional control (the replay slider), health chips."""
    result = None
    with st.container(key="topbar", horizontal=True, vertical_alignment="center", gap="small"):
        with st.container(key="topbar-pill", width="content"):
            st.badge(pill, color=ROLE_COLOR[pill_role])
        if clock is not None:
            with st.container(key="topbar-clock", width="content"):
                st.text(clock)
        if extra is not None:
            result = extra()
        st.space("stretch")
        for index, (label, ok) in enumerate(chips):
            chip(index, label, ok)
    return result


# --- tiles and cards ---------------------------------------------------------------------------------

def tile(key: str, label: str, value: str, sub: str, tone: str = "plain") -> None:
    """A KPI tile of the overview (label, big mono value, mono sub-line); `tone` colours the value (closed set)."""
    with st.container(border=True, key=f"tile-{tone}-{key}"):
        st.text(label)
        st.text(value)
        st.text(sub)


def kpi(key: str, label: str, value: str, detail: str, help_text: str | None = None) -> None:
    with st.container(border=True, key=f"kpi-{key}"):
        st.metric(label, value, help=help_text)
        st.caption(detail)


def card(key: str, title: str, subtitle: str | None = None, legend: bool = False, height: int | str = "content"):
    """A titled section card; use as `with card(...):`. Title and subtitle are the page's own fixed labels."""
    box = st.container(border=True, key=f"card-{key}", height=height)
    with box:
        with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"cardhead-{key}"):
            st.markdown(f"#### {title}", width="content")
            if subtitle:
                st.caption(subtitle, width="content")
            if legend:
                st.space("stretch")
                st.html(LEGEND, width="content")
    return box


def health_row(index: int, label: str, value: str, ok: bool | None) -> None:
    with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"health-{index}"):
        st.markdown(f":{STATE_DOT[ok]}[●]")
        st.text(label)
        st.space("stretch")
        st.text(value)


def event_line(index: int, clock: str, tag: str, role: str, message: str) -> None:
    """One line of the event stream: time, TAG (a closed set, coloured by role), message as plain text."""
    with st.container(horizontal=True, vertical_alignment="center", gap="medium", key=f"ev-{index}", wrap=False):
        st.text(clock)
        with st.container(width=150, key=f"evtag-{index}"):
            st.markdown(f":{ROLE_COLOR[role]}[**{tag}**]")
        st.text(message)


def alert_card(index: int, severity: str | None, cls: str, mitre: str | None, status: str, status_role: str,
               ip: str, role: str, clock: str, zone_line: str, correct: bool, note: str,
               false_pill: bool = False, actions: Callable[[], None] | None = None, verdict: bool = True) -> None:
    """One card of the alert queue. `severity`, `cls`, `mitre`, `status` come from closed sets;
    the IP, zone and note are plain text (spec D7)."""
    with st.container(border=True, key=f"alert-{status_role}-{index}", gap="small"):
        with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"alerthead-{index}",
                          wrap=False):
            if severity is not None:
                st.badge(severity, color=ROLE_COLOR["high" if severity == "ΥΨΗΛΗ" else "medium"])
            st.markdown(f"**{cls}**", width="content")
            if mitre:
                st.badge(mitre, color="gray")
            st.space("stretch")
            st.badge(status, color=ROLE_COLOR[status_role])
            if false_pill:  # OFFLINE / REPLAY only: the manifest says there was no attack (D16, 03/11)
                st.badge("ψευδής", color="violet")
        with st.container(horizontal=True, gap="medium", key=f"alertip-{index}"):
            st.text(ip)
            st.text(role)
            st.text(clock)
        st.text(zone_line)
        if verdict:
            with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"alertnote-{index}"):
                st.markdown(":red[●] επίθεση στο manifest" if correct else ":violet[✕] χωρίς επίθεση στο manifest")
        if note:
            st.text(note)
        if actions is not None:
            actions()
