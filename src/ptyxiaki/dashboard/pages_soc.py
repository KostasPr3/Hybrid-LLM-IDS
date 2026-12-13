"""The SOC pages besides the overview (Phase 4B spec D4, D5, D11, D14, D15, D16).

Ειδοποιήσεις (the decision table), Περιστατικά (D14), Hosts, Απόκριση (Part II:
pendings, active blocks, unblock), Υγεία (D15) and Ημερολόγιο (the audit, D11).
All of them use the frame of `frame.py`: the same source (replay or live),
the same replay time and the same top bar. Tables carry log fields only as
cell values; free text is shown with `st.text` (spec D7).
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ptyxiaki.dashboard import actions, soc, ui
from ptyxiaki.dashboard.frame import finish, frame, login_form
from ptyxiaki.dashboard.page_overview import event_stream, health_rows, timeline_card

VERDICT = {True: "● επίθεση στο manifest", False: "✕ χωρίς επίθεση στο manifest"}
SHORT_VERDICT = {True: "● επίθεση", False: "✕ ψευδής"}


def _status(run: soc.Run, alert: soc.Alert, t: float) -> str:
    return soc.alert_status(run, alert, t)


# --- Ειδοποιήσεις ---------------------------------------------------------------------------------

def alerts_page() -> None:
    ctx = frame("alerts")
    run, t = ctx.run, ctx.t
    seen = list(reversed(soc.alerts_until(run, t)))
    with ui.card("alerts-table", "Ειδοποιήσεις", "πίνακας αποφάσεων · νεότερες πρώτα · κλικ σε γραμμή για «Γιατί;»"):
        with st.container(horizontal=True, gap="medium", key="alert-filters", vertical_alignment="bottom"):
            sources = st.multiselect("Πηγή", [soc.host_label(ip) for ip in soc.HOSTS], key="f-source",
                                     placeholder="όλες")
            classes = st.multiselect("Κλάση", sorted({a.attack_type for a in seen}), key="f-class",
                                     placeholder="όλες")
            only_false = st.toggle("Μόνο ψευδείς (χωρίς επίθεση στο manifest)", key="f-false")
        rows = [a for a in seen if (not sources or soc.host_label(a.ip) in sources)
                and (not classes or a.attack_type in classes) and (not only_false or not a.in_episode)]
        frame_ = pd.DataFrame([{
            "ώρα (UTC)": soc.clock(a.t), "πηγή": a.ip, "ρόλος": soc.ROLES.get(a.ip, ""), "κλάση": a.attack_type,
            "MITRE": soc.MITRE.get(a.attack_type, ""), "σοβαρότητα": soc.severity(a.route) or "",
            "route": a.route or "", "ζώνη": a.zone or "", "απόφαση από": a.decided_by,
            "confidence": "" if a.confidence is None else soc.dec(a.confidence, 2), "manifest": VERDICT[a.in_episode], "κατάσταση": _status(run, a, t),
        } for a in rows])
        ids = soc.unique_ids([f"{a.ip}|{a.window_end}|{a.t}|{a.attack_type}" for a in rows])
        table_key = soc.rows_key("alerts-df", ids)
        if frame_.empty:
            st.caption("Καμία ειδοποίηση με αυτά τα φίλτρα ως αυτή την ώρα.")
            event = None
        else:
            # Keyed by its rows: new alerts or a new filter give a new widget, never a stale position (review, 03/11).
            event = st.dataframe(frame_, hide_index=True, width="stretch", height=min(38 + 35 * len(rows), 420),
                                 on_select="rerun", selection_mode="single-row", key=table_key,
                                 column_config={"confidence": st.column_config.TextColumn(alignment="right"),
                                                "manifest": st.column_config.TextColumn(width="medium")})
        st.caption("MITRE ATT&CK: σταθερές του dashboard, να επιβεβαιωθούν στο attack.mitre.org (spec D16).")
    fresh = st.session_state.get("alerts-key") != table_key
    picked = soc.stable_pick(ids, event.selection.rows if event is not None else [], st.session_state.get("alerts-pick"),
                             fresh=fresh)
    st.session_state["alerts-pick"], st.session_state["alerts-key"] = picked, table_key
    if picked is not None:
        why_card(run, rows[ids.index(picked)], t)
    finish(ctx)


def why_card(run: soc.Run, alert: soc.Alert, t: float) -> None:
    with ui.card("why", "Γιατί;", f"{alert.ip} · {soc.clock(alert.t)} UTC"):
        left, right = st.columns(2, gap="medium")
        with left:
            for label, value in (("Κλάση", alert.attack_type), ("Κανόνας", alert.rule or "—"),
                                 ("Route", alert.route or "—"), ("Ζώνη", alert.zone or "—"),
                                 ("Απόφαση από", alert.decided_by),
                                 ("Confidence", "—" if alert.confidence is None else soc.dec(alert.confidence, 2)),
                                 ("Πραγματική ετικέτα (manifest)", VERDICT[alert.in_episode]),
                                 ("Κατάσταση", _status(run, alert, t)), ("Mitigation", soc.note(alert) or "—")):
                with st.container(horizontal=True, gap="medium", key=f"why-{label}", wrap=False):
                    st.text(label, width="content")
                    st.text(value, width="stretch", text_alignment="right")
        with right:
            st.caption("Αιτιολόγηση του LLM (μη έμπιστο κείμενο, εμφανίζεται όπως γράφτηκε)")
            st.text(alert.reason or "Δεν καταγράφηκε (απόφαση κανόνα ή χωρίς alert).")
            st.caption("Τα features του παραθύρου χρειάζονται τα records του run (data/lab/a7/, spec Τ3): "
                       "δεν υπάρχουν δεδομένα." if not run.live else "Live: τα features στο --records-log.")


# --- Περιστατικά ---------------------------------------------------------------------------------

def incidents_page() -> None:
    ctx = frame("incidents")
    details = soc.incident_details(ctx.run, ctx.t)
    with ui.card("incidents", "Περιστατικά", "ένα ανά επίθεση του manifest · ψευδείς: ανά IP με κενό > 60 s"):
        if not details:
            st.caption("Κανένα περιστατικό ως αυτή την ώρα.")
        cols = st.columns(3, gap="small")
        for index, d in enumerate(details):
            inc = d.incident
            with cols[index % 3]:
                with st.container(border=True, key=f"alert-{'blocked' if d.block_state == 'ενεργό' else 'muted'}-inc{index}",
                                  gap="small"):
                    with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"alerthead-i{index}",
                                      wrap=False):
                        st.markdown(f"**{inc.attack_type if inc.attack_type in soc.CLASSES else '?'}**", width="content")
                        if inc.attack_type in soc.MITRE:
                            st.badge(soc.MITRE[inc.attack_type], color="gray")
                        st.space("stretch")
                        st.badge("επίθεση" if inc.in_manifest else "ψευδής", color="red" if inc.in_manifest else "violet")
                    with st.container(horizontal=True, gap="medium", key=f"alertip-i{index}"):
                        st.text(inc.ip)
                        st.text(soc.ROLES.get(inc.ip, ""))
                    lines = [f"αρχή {soc.clock(inc.start)} · τέλος {soc.clock(inc.end)}"
                             + ("" if inc.in_manifest else " (αποφάσεις)")]
                    if d.first_alert is not None:
                        lines.append(f"πρώτη ανίχνευση {soc.clock(d.first_alert.t)} · {d.first_alert.decided_by}"
                                     + (f" · +{soc.dec(d.first_alert.t - inc.start)} s" if inc.in_manifest else ""))
                        if inc.in_manifest:  # secondary: the end of the alert's window (no queue / LLM time)
                            lines.append(f"window_end {soc.clock(d.first_alert.window_end)} · "
                                         f"+{soc.dec(d.first_alert.window_end - inc.start)} s")
                    else:
                        lines.append("πρώτη ανίχνευση: καμία")
                    if d.first_block is not None:
                        lines.append(f"block {soc.clock(d.first_block.start)} · {d.block_state}"
                                     + (f" · +{soc.dec(d.first_block.start - inc.start)} s" if inc.in_manifest else ""))
                    else:
                        lines.append("block: κανένα")
                    p = d.packets
                    if p:
                        lines.append(f"πακέτα πηγής πριν / μετά: {p.get('attacker_packets_before')} / "
                                     f"{p.get('attacker_packets_after')} · απαντήσεις Victim: "
                                     f"{p.get('victim_replies_before')} / {p.get('victim_replies_after')}")
                    for line in lines:
                        st.text(line)
    finish(ctx)


# --- Hosts ---------------------------------------------------------------------------------------

def hosts_page() -> None:
    ctx = frame("hosts")
    run, t = ctx.run, ctx.t
    labels = {soc.host_label(ip): ip for ip in soc.HOSTS}
    chosen = st.segmented_control("Host", list(labels), default=list(labels)[0], key="host-pick",
                                  label_visibility="collapsed") or list(labels)[0]
    ip = labels[chosen]
    alerts = [a for a in soc.alerts_until(run, t) if a.ip == ip]
    blocks = [b for b in run.blocks if b.ip == ip and b.start <= t]
    found = [i for i in soc.incidents(run, t) if i.ip == ip]
    state = soc.node_state(run, ip, t)
    tiles = st.columns(5, gap="small")
    with tiles[0]:
        ui.tile("h-role", "ΡΟΛΟΣ", soc.ROLES.get(ip, "—"), soc.FILTERED.get(ip, "αξιολογείται"))
    with tiles[1]:
        ui.tile("h-state", "ΚΑΤΑΣΤΑΣΗ", state, ip, tone="blocked" if state == "blocked" else "plain")
    with tiles[2]:
        ui.tile("h-alerts", "ΕΙΔΟΠΟΙΗΣΕΙΣ", str(len(alerts)), f"{sum(not a.in_episode for a in alerts)} ψευδείς")
    with tiles[3]:
        ui.tile("h-blocks", "BLOCKS", str(len(blocks)), " · ".join(soc.clock(b.start) for b in blocks[:3]) or "κανένα",
                tone="blocked")
    with tiles[4]:
        ui.tile("h-inc", "ΠΕΡΙΣΤΑΤΙΚΑ", str(len(found)), f"{sum(i.in_manifest for i in found)} στο manifest")
    timeline_card(run, t, ctx, "host-timeline", hosts_ips=(ip,), height=110)
    left, right = st.columns(2, gap="small")
    with left:
        with ui.card("host-alerts", "Ειδοποιήσεις του host"):
            if alerts:
                st.dataframe(pd.DataFrame([{"ώρα": soc.clock(a.t), "κλάση": a.attack_type, "route": a.route or "",
                                            "ζώνη": a.zone or "", "manifest": SHORT_VERDICT[a.in_episode]}
                                           for a in reversed(alerts)]), hide_index=True, width="stretch", height=260,
                             column_config={"manifest": st.column_config.TextColumn(width="medium")})
            else:
                st.caption("Καμία.")
    with right:
        with ui.card("host-blocks", "Blocks του host"):
            if blocks:
                st.dataframe(pd.DataFrame([{"από": soc.clock(b.start), "ως": soc.clock(b.end),
                                            "διάρκεια (s)": round(b.end - b.start), "κλάση": b.attack_type,
                                            "τώρα": "ενεργό" if b.start <= t < b.end else "έληξε"}
                                           for b in blocks]), hide_index=True, width="stretch", height=260)
            else:
                st.caption("Κανένα block.")
    finish(ctx)


# --- Απόκριση (Part II) ------------------------------------------------------------------------------

def response_page() -> None:
    ctx = frame("response")
    t = ctx.t
    if not ctx.live:
        st.info("Replay: μόνο ανάγνωση (spec D13). Η κονσόλα ξεκλειδώνει μόνο live με --console.",
                icon=":material/lock:")
    elif ctx.console is None:
        st.info("Live χωρίς --console: η σελίδα είναι μόνο ανάγνωσης (spec D10).", icon=":material/visibility:")
    elif ctx.user is None:
        login_form()
    else:
        with st.container(horizontal=True, vertical_alignment="center", key="whoami"):
            st.text(f"Συνδεδεμένος: {ctx.user}")
            st.space("stretch")
            if st.button("Αποσύνδεση", icon=":material/logout:"):
                st.session_state.pop("console_user", None)
                st.rerun()
        actions.request_outcome(ctx)
    left, right = st.columns([1.2, 1], gap="small")
    with left:
        with ui.card("pending", "Εκκρεμή blocks", "ESCALATE · μόνο το LLM · περιμένουν τον χειριστή"):
            if ctx.state is None:
                st.caption("—  (το run δεν έτρεξε με --llm-block approve)" if not ctx.live else
                           "Δεν υπάρχει pending.json (ο detector δεν τρέχει με --llm-block approve;).")
            elif not ctx.pending:
                st.caption("Κανένα εκκρεμές.")
            for index, pending in enumerate(ctx.pending):
                actions.pending_card(ctx, index, pending)
    with right:
        with ui.card("active", "Ενεργά blocks", "υπόλοιπο TTL"):
            blocks = _active(ctx)
            if not blocks:
                st.caption("Κανένα ενεργό block.")
            for index, (ip, until) in enumerate(blocks):
                with st.container(horizontal=True, vertical_alignment="center", gap="small", key=f"health-b{index}"):
                    st.markdown(":orange[●]")
                    st.text(f"{ip} · {soc.ROLES.get(ip, '')}")
                    st.space("stretch")
                    st.text(f"λήγει σε {soc.mmss(until - t)}")
                    actions.unblock_button(ctx, ip)
        silenced = (ctx.state or {}).get("silenced") or []
        if silenced:
            with ui.card("silenced", "Σιγασμένες IP", "μετά από απόρριψη · μόνο ESCALATE"):
                for item in silenced:
                    ip = soc.valid_ip(item.get("ip"))
                    until = soc.number(item.get("until"))
                    if ip and until:
                        st.text(f"{ip} · ως {soc.clock(until)}")
    finish(ctx)


def _active(ctx) -> list[tuple[str, float]]:
    if ctx.state is not None:  # live with the console: the detector's own table (pending.json)
        out = []
        for item in ctx.state.get("blocks") or []:
            ip, until = soc.valid_ip(item.get("ip")), soc.number(item.get("until"))
            if ip and until and until > ctx.t:
                out.append((ip, until))
        return out
    return [(b.ip, b.end) for b in soc.active_blocks(ctx.run, ctx.t)]


# --- Υγεία (D15) -----------------------------------------------------------------------------------

def health_page() -> None:
    ctx = frame("health")
    run = ctx.run
    left, right = st.columns([1, 1.3], gap="small")
    with left:
        with ui.card("health-main", "Υγεία", "live · μόνο από το --stats-file (D15)" if run.live
                     else "replay · τιμές τέλους run (run_log)"):
            if run.live:
                stats = run.stats or {}
                beat = soc.number(stats.get("heartbeat"))
                depth, size = soc.number(stats.get("llm_queue_depth")), soc.number(stats.get("llm_queue_size"))
                last = soc.number(stats.get("last_record_wall"))
                rows = [("Detector (heartbeat)", "—" if beat is None else f"πριν {soc.dec(ctx.t - beat)} s",
                         None if beat is None else ctx.t - beat < 6 and not stats.get("stopped")),
                        (f"Ollama · {stats.get('llm_model') or '—'}",
                         "φορτωμένο" if stats.get("llm_loaded") is True else "όχι" if stats.get("llm_loaded") is False
                         else "—", stats.get("llm_loaded") if isinstance(stats.get("llm_loaded"), bool) else None),
                        ("Κανάλι agent (ControlMaster)", f"{run.summary.get('ssh_master_restarts', '—')} restarts",
                         None if "ssh_master_restarts" not in run.summary else run.summary["ssh_master_restarts"] == 0),
                        ("Βάθος ουράς LLM", "—" if depth is None else f"{int(depth)} / {int(size or 0)}",
                         None if depth is None else depth < (size or 64)),
                        ("Τελευταίο record", "—" if last is None else f"πριν {soc.dec(ctx.t - last)} s",
                         None if last is None else ctx.t - last < 6),
                        ("llm_backend_refused", str(bool(stats.get("llm_backend_refused"))),
                         None if "llm_backend_refused" not in stats else not stats.get("llm_backend_refused"))]
                for index, (label, value, ok) in enumerate(rows):
                    ui.health_row(index, label, value, ok)
            else:
                health_rows(ctx)
    with right:
        with ui.card("counters", "Μετρητές", "όπως στο summary του detector"):
            counters = {k: v for k, v in run.summary.items() if isinstance(v, (int, float)) and not isinstance(v, bool)
                        and soc.COUNTER_NAME_RE.match(str(k))}
            if counters:
                with st.container(height=560, border=False, key="counter-list"):
                    for index, (name, value) in enumerate(counters.items()):
                        with st.container(horizontal=True, vertical_alignment="center", gap="small",
                                          key=f"counter-{index}", wrap=False):
                            with st.container(gap=None, width="stretch", key=f"counterlabel-{index}"):
                                st.text(soc.counter_label(name))
                                st.text(name)  # the code name, small (style.css); plain text, never markdown (D7)
                            st.text(soc.counter_value(value), width="content")
            else:
                st.caption("Δεν υπάρχουν μετρητές.")
    finish(ctx)


# --- Ημερολόγιο (D11) --------------------------------------------------------------------------------

AUDIT_RESULTS = {"approved", "rejected", "unblocked", "refused", "failed"}


def audit_page() -> None:
    ctx = frame("audit")
    with ui.card("audit", "Ημερολόγιο ενεργειών (audit)", "append-only · το γράφει ο detector (D11)"):
        if ctx.console is None:
            st.caption("Replay του a7: το run έτρεξε με --llm-block auto, άρα δεν υπάρχει audit."
                       if not ctx.live else "Live χωρίς --console: δεν υπάρχει audit.")
        else:
            rows = []
            for line in ctx.console.audit_lines():
                user = line.get("user")
                pid = line.get("id")
                rows.append({"ώρα (UTC)": soc.clock(soc.number(line.get("t")) or 0),
                             "χρήστης": user if isinstance(user, str) and soc.USER_RE.match(user) else "—",
                             "ενέργεια": line.get("action") if line.get("action") in ("approve", "reject", "unblock") else "—",
                             "id": pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
                             "IP": soc.valid_ip(line.get("ip")) or "",
                             "αποτέλεσμα": line.get("result") if line.get("result") in AUDIT_RESULTS else "—",
                             "λόγος": str(line.get("reason") or "")[:60]})
            if rows:
                st.dataframe(pd.DataFrame(rows[::-1]), hide_index=True, width="stretch", height=300)
            else:
                st.caption("Καμία ενέργεια ακόμα.")
    with ui.card("events-all", "Ροή γεγονότων", "detector · mitigation · console"):
        event_stream(ctx.run, ctx.t, 40, key="events-all")
    finish(ctx)
