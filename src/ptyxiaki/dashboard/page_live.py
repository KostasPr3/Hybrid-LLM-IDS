"""The "Ζωντανή ροή" page (Phase 4B spec D5). Skeleton: the header only, filled after the D7a review."""

from __future__ import annotations

import streamlit as st

from ptyxiaki.dashboard import ui


def live_page() -> None:
    ui.topbar("LIVE", "pending", None, [])
    args = st.session_state.get("args")
    if args is None or not args.live_dir:
        st.info("Η ζωντανή σελίδα διαβάζει μόνο τον φάκελο που δίνεται στην εκκίνηση: "
                "`streamlit run src/ptyxiaki/dashboard/app.py -- --live-dir ~/captures/<run>`.",
                icon=":material/sensors_off:")
