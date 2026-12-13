"""The dashboard's semantic colours (Phase 4B spec D7a, D16), the same in every chart, badge and table.

One colour per meaning, never per rank (the approved mockup's README,
`docs/specs/phase-4b-mockup/`): attack / correct detection red, blocked amber,
pending blue, false alarm / rejected violet, healthy / protected green.
Correct / false / pending is carried by the marker *symbol* as well
(● / ✕ / □), never by colour alone.

Dark is the mockup's palette as given. Light keeps the same roles; every text
colour is >= 4.5:1 on its surface and every mark >= 3:1 on the card (checked
on 2026-11-03; the same values are in `.streamlit/config.toml`).

No Streamlit import here: the tests and the chart builders use it directly.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Palette:
    mode: str
    attack: str  # marks: correct detection, attack
    benign: str
    blocked: str
    pending: str
    false_alarm: str
    healthy: str
    episode: str  # the manifest's attack bar
    surface: str  # the chart surface (the cards' background)
    text: str
    text2: str
    muted: str
    faint: str  # axis labels, the filtered sources
    grid: str
    node: str  # a topology node's neutral fill
    link: str
    blocked_fill: str
    blocked_text: str
    pending_fill: str
    pending_text: str
    healthy_fill: str
    healthy_text: str


DARK = Palette("dark", attack="#F05252", benign="#8B98A5", blocked="#F59E0B", pending="#60A5FA",
               false_alarm="#A78BFA", healthy="#34D399", episode="#5B1E22", surface="#121821", text="#E6EDF3",
               text2="#C9D4DF", muted="#8B98A5", faint="#7D8996", grid="#1F2A37", node="#161E2A", link="#2B3A4C",
               blocked_fill="#2A1508", blocked_text="#FBBF24", pending_fill="#0E2238", pending_text="#93C5FD",
               healthy_fill="#0E2A22", healthy_text="#6EE7B7")
LIGHT = Palette("light", attack="#D92D20", benign="#5F6B79", blocked="#D97706", pending="#2563EB",
                false_alarm="#7C3AED", healthy="#059669", episode="#F4C7C9", surface="#FFFFFF", text="#0F1720",
                text2="#2B3644", muted="#525E6C", faint="#5F6B79", grid="#D8DEE6", node="#EEF1F5", link="#C3CCD7",
                blocked_fill="#FEF0C7", blocked_text="#8A4B00", pending_fill="#DBEAFE", pending_text="#1D4ED8",
                healthy_fill="#D1FAE5", healthy_text="#047857")


def palette(mode: str | None) -> Palette:
    """The palette of the page's theme (`st.context.theme.type`); dark when unknown."""
    return LIGHT if mode == "light" else DARK
