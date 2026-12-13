"""Phase 4B dashboard (spec `docs/specs/phase-4b-dashboard.md`).

Run from the repo root (the theme is `.streamlit/config.toml` there):

    streamlit run src/ptyxiaki/dashboard/app.py
    streamlit run src/ptyxiaki/dashboard/app.py -- --live-dir ~/captures/<run> [--manifest M] [--console]

The SOC control panel of spec D16: "Επισκόπηση" (default, `/`; a recorded run
replayed in time, spec D13) and "Αξιολόγηση" (`/results`, the metric cards,
spec D4). The other six items of the navigation are shown faint and disabled
until they are built. Paths only from the start arguments, never from a field
in the page (spec D5). The page never runs as root (spec T6) and, with
`--console`, listens only on 127.0.0.1 (spec T6).
"""

from __future__ import annotations

import argparse
import os
import sys

import streamlit as st

from ptyxiaki.dashboard import ui

st.set_page_config(page_title="AI Firewall · SOC Console", page_icon=":material/shield:", layout="wide",
                   initial_sidebar_state="expanded")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="dashboard", add_help=False)
    parser.add_argument("--live-dir", help="the live run's folder (the detector's logs)")
    parser.add_argument("--manifest", help="optional manifest for the attack bars of the live page")
    parser.add_argument("--console", action="store_true", help="admin console (spec Part II)")
    return parser.parse_args(argv)


def refuse_root() -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        st.error("Η σελίδα δεν τρέχει ποτέ ως root (spec Τ6). Ξεκίνησέ τη χωρίς sudo.", icon=":material/gpp_bad:")
        st.stop()


def refuse_open_console(args: argparse.Namespace) -> None:
    """Spec D10 / T6: the console only on 127.0.0.1 (reached through the SSH tunnel), and only live."""
    if st.get_option("server.address") != "127.0.0.1":
        st.error("Η κονσόλα αρνείται να ξεκινήσει: το server.address πρέπει να είναι 127.0.0.1 (spec Τ6).",
                 icon=":material/gpp_bad:")
        st.stop()
    if not args.live_dir:
        st.error("Το --console θέλει και --live-dir (spec D10).", icon=":material/gpp_bad:")
        st.stop()


def main() -> None:
    refuse_root()
    try:
        args = parse_args(sys.argv[1:])
    except SystemExit:
        st.error("Άκυρα ορίσματα εκκίνησης· δες το docstring του app.py.", icon=":material/error:")
        st.stop()
    st.session_state["args"] = args
    mode = st.context.theme.type or "dark"
    ui.load_style(mode)
    ui.logo(mode)

    if args.console:
        refuse_open_console(args)

    from ptyxiaki.dashboard import pages_soc
    from ptyxiaki.dashboard.page_overview import overview_page
    from ptyxiaki.dashboard.page_results import results_page

    pages = {
        "overview": st.Page(overview_page, title="Επισκόπηση", icon=":material/dashboard:", default=True),
        "alerts": st.Page(pages_soc.alerts_page, title="Ειδοποιήσεις", url_path="alerts"),
        "incidents": st.Page(pages_soc.incidents_page, title="Περιστατικά", url_path="incidents"),
        "hosts": st.Page(pages_soc.hosts_page, title="Hosts", url_path="hosts"),
        "response": st.Page(pages_soc.response_page, title="Απόκριση", url_path="response"),
        "health": st.Page(pages_soc.health_page, title="Υγεία", url_path="health"),
        "audit": st.Page(pages_soc.audit_page, title="Ημερολόγιο", url_path="audit"),
        "evaluation": st.Page(results_page, title="Αξιολόγηση", icon=":material/bar_chart:", url_path="results"),
    }
    st.session_state["pages"] = pages
    # The navigation is drawn by each page into this slot (its badges depend on the page's replay time).
    st.session_state["nav_slot"] = st.sidebar.container()
    st.navigation(list(pages.values()), position="hidden").run()

main()
