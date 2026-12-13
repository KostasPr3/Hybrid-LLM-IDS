"""The "Επισκόπηση" page (Phase 4B spec D13, D14, D16): the SOC overview, approved 03/11 (v2).

The layout follows the approved mockup (`docs/specs/phase-4b-mockup/`). In
replay everything is read-only (spec D13): no LLM call, no mitigation, no
approval buttons; every tile, card and line shows only what happened up to the
replay time. Live, the pendings come from the detector's `pending.json` and,
with a logged-in console, carry the approve / reject buttons (spec D8-D10).
Data comes only from `soc.py`, which builds every string from validated
fields; free text from logs or the LLM never reaches markdown (D7).
"""

from __future__ import annotations

from datetime import datetime, timezone

import streamlit as st

from ptyxiaki.dashboard import actions, soc, ui
from ptyxiaki.dashboard.frame import Context, finish, frame
from ptyxiaki.dashboard.soc_charts import lanes, overview_timeline, topology

#: The timeline's plotting width, roughly, for the no-overlap lanes at the default zoom (spec D16).
TIMELINE_PX = 640
STATUS_ROLE = {"Blocked": "blocked", "Έληξε": "muted", "Σε εφαρμογή": "muted", "Χωρίς block": "muted",
               "Εκκρεμεί": "pending"}


def _dt(t: float) -> datetime:
    return datetime.fromtimestamp(t, timezone.utc)


def _ok(summary: dict, *keys: str) -> bool | None:
    values = [summary.get(k) for k in keys]
    if any(v is None for v in values):
        return None
    return all(v == 0 for v in values)


def _int(summary: dict, key: str) -> str:
    value = soc.number(summary.get(key))
    return "—" if value is None else str(int(value))


def overview_page() -> None:
    ctx = frame("overview")
    run, t = ctx.run, ctx.t
    k = soc.kpis(run, t)

    first = min(k.blocks, key=lambda b: b.end, default=None)
    expiring = "" if first is None else (f"{soc.short_ip(first.ip)} λήγει σε {soc.mmss(first.end - t)}"
                                         + (f" +{len(k.blocks) - 1}" if len(k.blocks) > 1 else ""))
    pending = ctx.pending
    tiles = st.columns(6, gap="small")
    with tiles[0]:
        ui.tile("alerts", "ΕΙΔΟΠΟΙΗΣΕΙΣ (RUN)", str(k.alerts), f"{k.high} υψηλές · {k.medium} μεσαίες")
    with tiles[1]:
        ui.tile("blocks", "ΕΝΕΡΓΑ BLOCKS", str(len(k.blocks)), expiring or "κανένα", tone="blocked")
    with tiles[2]:
        if ctx.state is not None:
            soonest = min(pending, key=lambda p: soc.number(p.get("expires")) or 0, default=None)
            sub = "κανένα" if soonest is None else (
                f"{soc.short_ip(str(soonest.get('ip')))} λήγει σε "
                f"{soc.mmss((soc.number(soonest.get('expires')) or t) - t)}")
            ui.tile("pending", "ΕΚΚΡΕΜΗ ΕΓΚΡΙΣΗΣ", str(len(pending)), sub, tone="pending")
        else:
            ui.tile("pending", "ΕΚΚΡΕΜΗ ΕΓΚΡΙΣΗΣ", "—", "auto · χωρίς έγκριση", tone="pending")
    with tiles[3]:
        ui.tile("mttd", "MTTD", "—" if k.mttd is None else f"{soc.dec(k.mttd)} s",
                " · ".join(f"{n} {soc.dec(v)}" for n, v in k.mttd_parts) or _no_time(run, t, "καμία ανίχνευση"))
    with tiles[4]:
        ui.tile("ttb", "ΧΡΟΝΟΣ ΩΣ BLOCK", "—" if k.ttb is None else f"{soc.dec(k.ttb)} s",
                " · ".join(f"{n} {soc.dec(v)}" for n, v in k.ttb_parts) or _no_time(run, t, "κανένα block"))
    with tiles[5]:
        ui.tile("queue", "ΟΥΡΑ LLM P95", "—" if k.queue_p95_s is None else f"{soc.dec(k.queue_p95_s)} s",
                f"{k.llm_calls} κλήσεις · {k.llm_dropped} χαμένα")

    left, right = st.columns([1.9, 1], gap="small")
    with left:
        timeline_card(run, t, ctx, "overview-timeline")
        topo, health = st.columns(2, gap="small")
        with topo:
            with ui.card("topology", "Τοπολογία"):
                st.altair_chart(topology(nodes(ctx), ctx.pal, height=178), width="stretch", key="topology")
        with health:
            with ui.card("health", "Υγεία συστήματος", "live · stats-file" if run.live else "τέλος run · run_log"):
                health_rows(ctx)
    with right:
        with ui.card("queue", "Ουρά ειδοποιήσεων", "νεότερες πρώτα", height=548):
            queue_cards(ctx)

    with ui.card("events", "Ροή γεγονότων", "detector · mitigation · audit"):
        event_stream(run, t, 8)
    finish(ctx)


def _no_time(run: soc.Run, t: float, nothing: str) -> str:
    """Why a time tile is empty: no manifest, no attack yet, or no detection / block in an attack."""
    if not run.episodes:
        return "χωρίς manifest"
    return nothing if any(e.t_start <= t for e in run.episodes) else "καμία επίθεση ακόμα"


def nodes(ctx: Context) -> list[dict]:
    pending_ips = {str(p.get("ip")) for p in ctx.pending}
    out = []
    for ip in soc.HOSTS:
        state = soc.node_state(ctx.run, ip, ctx.t)
        if state == "normal" and ip in pending_ips:
            state = "pending"
        word = {"blocked": "blocked", "protected": "protected", "sensor": "αισθητήρας", "normal": "χωρίς block",
                "pending": "εκκρεμές"}[state]
        out.append({"ip": ip, "short": soc.short_ip(ip), "state": state, "caption": f"{soc.ROLES[ip]} · {word}"})
    return out


def health_rows(ctx: Context) -> None:
    s = ctx.run.summary
    model = ctx.run.model or (ctx.run.stats or {}).get("llm_model") or "LLM"
    ui.health_row(0, "Detector", f"{_int(s, 'records_seen')} records · {_int(s, 'capture_kernel_drops')} drops",
                  _ok(s, "capture_kernel_drops"))
    ui.health_row(1, f"LLM · {model}", f"{_int(s, 'llm_decisions')} κλήσεις · refused {_int(s, 'llm_backend_refused')}",
                  _ok(s, "llm_backend_refused"))
    ui.health_row(2, "Κανάλι agent (ControlMaster)", f"{_int(s, 'ssh_master_restarts')} restarts",
                  _ok(s, "ssh_master_restarts"))
    ui.health_row(3, "Ουρά LLM", f"dropped {_int(s, 'llm_queue_dropped')} · coalesced {_int(s, 'hybrid_coalesced')}",
                  _ok(s, "llm_queue_dropped"))
    last = soc.number((ctx.run.stats or {}).get("last_record_wall"))
    ui.health_row(4, "Τελευταίο record", "— (χωρίς --stats-file)" if last is None else f"πριν {soc.dec(ctx.t - last)} s",
                  None if last is None else ctx.t - last < 6)


def queue_cards(ctx: Context) -> None:
    run, t = ctx.run, ctx.t
    actions.request_outcome(ctx)
    shown = 0
    for index, pending in enumerate(ctx.pending):
        actions.pending_card(ctx, index, pending)
        shown += 1
    for index, alert in enumerate(reversed(soc.alerts_until(run, t)), start=100):
        status = soc.alert_status(run, alert, t)
        zone = f"{alert.route or '?'} · {alert.zone}" if alert.zone else (alert.route or "?")
        ui.alert_card(index, soc.severity(alert.route), alert.attack_type, soc.MITRE.get(alert.attack_type), status,
                      STATUS_ROLE.get(status, "muted"), alert.ip, soc.ROLES.get(alert.ip, ""), soc.clock(alert.t), zone,
                      alert.in_episode, soc.note(alert), false_pill=not run.live and not alert.in_episode)
        shown += 1
    if not shown:
        st.caption("Καμία ειδοποίηση ως αυτή την ώρα.")


def event_stream(run: soc.Run, t: float, limit: int | None, key: str = "events") -> None:
    with st.container(key=key, gap=None):
        shown = [e for e in run.events if e.t <= t]
        shown = (shown[-limit:] if limit else shown)[::-1]
        if not shown:
            st.caption("Κανένα γεγονός ως αυτή την ώρα.")
        for index, event in enumerate(shown):
            ui.event_line(index, soc.clock(event.t, millis=True), event.tag, soc.TAGS[event.tag], event.message)


def timeline_rows(run: soc.Run, t: float, hosts_ips=soc.HOSTS) -> tuple[list[str], dict, list, list, list]:
    hosts = [soc.host_label(ip) for ip in hosts_ips]
    faint = {soc.host_label(ip): text for ip, text in soc.FILTERED.items() if ip in hosts_ips}
    episodes = [{"host": soc.host_label(e.src_ip), "start": _dt(e.t_start), "end": _dt(min(e.t_end, t)),
                 "attack_type": e.attack_type} for e in run.episodes if e.t_start <= t and e.src_ip in hosts_ips]
    blocks = [{"host": soc.host_label(b.ip), "ip": b.ip, "start": _dt(b.start), "end": _dt(min(b.end, t))}
              for b in run.blocks if b.start <= t and b.ip in hosts_ips]
    seconds_per_px = (run.end - run.start + 40) / TIMELINE_PX
    marks = []
    for alert in soc.alerts_until(run, t):
        if alert.ip not in hosts_ips:
            continue
        mid = (alert.window_start + alert.window_end) / 2
        marks.append({"host": soc.host_label(alert.ip), "t": mid, "when": _dt(mid), "ip": alert.ip,
                      "kind": "correct" if alert.in_episode else "false", "attack_type": alert.attack_type,
                      "zone": alert.zone or "—",
                      "verdict": "επίθεση στο manifest" if alert.in_episode else "χωρίς επίθεση στο manifest"})
    return hosts, faint, episodes, blocks, lanes(marks, seconds_per_px)


def timeline_card(run: soc.Run, t: float, ctx: Context, key: str, hosts_ips=soc.HOSTS, height: int = 182) -> None:
    hosts, faint, episodes, blocks, marks = timeline_rows(run, t, hosts_ips)
    domain = (_dt(run.start - 20), _dt(run.end + 20))
    span = f"{soc.clock(run.start)[:5]}–{soc.clock(run.end)[:5]} · zoom με τροχό"
    with ui.card(f"timeline-{key}", "Χρονογραμμή ανά host", span, legend=True):
        chart = overview_timeline(hosts, faint, episodes, blocks, marks, _dt(t), domain, ctx.pal, height=height)
        st.altair_chart(chart, width="stretch", key=key)
