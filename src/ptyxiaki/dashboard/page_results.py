"""The "Αξιολόγηση" page (Phase 4B spec D4, D16, T3, T4; at `/results`): offline, the repo's files only, no control.

eval-01 / eval-02 / eval-03: the metric cards, Recall–FPR (one point per
layout), the confusion matrix, the per-source timeline, the decision table
with its filters and the «Γιατί;» card, the packet rate and the zone values of
one source, and two layouts on one timeline. Every number comes from the
builders of the summaries (`results.py`).

a7: no labels (spec T3), so no precision / recall: the T8 numbers, the
episodes and the blocks of the live demo.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pandas as pd
import streamlit as st

from ptyxiaki.dashboard import charts, fmt, results, soc, ui
from ptyxiaki.dashboard.palette import Palette, palette

PART_FILTER = {"S": "Σ", "M": "Μ", "K": "Κ"}


@st.cache_resource(show_spinner="Υπολογισμός μετρικών με τον κώδικα των summaries…", max_entries=4)
def _eval03(signature: tuple) -> results.Detectors:
    # `signature` is the (path, mtime, size) key of spec D6: a changed input rebuilds.
    return results.eval03_detectors()


@st.cache_resource(show_spinner="Υπολογισμός των eval-01/02 με τον κώδικα των summaries…", max_entries=2)
def _dev(signature: tuple) -> dict[str, results.Detectors]:
    return results.dev_detectors()


@st.cache_resource(max_entries=2, show_spinner="Φόρτωση του a7…")
def _a7(signature: tuple) -> soc.Run:
    return soc.load_run(soc.RUNS["a7-demo"])


@st.cache_resource(max_entries=1)
def _a7_records(signature: tuple) -> list[dict] | None:
    return results.a7_records()


def _title(name: str) -> str:
    return results.DETECTOR_TITLES.get(name, name)


def results_page() -> None:
    ui.topbar("OFFLINE · αρχεία του repo", "muted", None, [])
    ui.nav(st.session_state["nav_slot"], st.session_state["pages"], "evaluation")
    pal = palette(st.context.theme.type)
    with st.sidebar:
        st.header("Επιλογές", anchor=False)
        # /results?capture=eval-01 (a fixed list, never a path, D7). No format_func: the URL holds the shown text.
        capture = st.selectbox("Capture", results.CAPTURES, key="capture", bind="query-params")
        st.caption(results.CAPTURE_TITLES[capture])
    if capture == "a7":
        a7_section(pal)
        return
    inputs = list(results.EVAL03_INPUTS if capture == "eval-03" else results.DEV_INPUTS)
    missing = [path for path in inputs if not Path(path).is_file()]
    if missing:  # data/evaluation/ is gitignored: the Defender has the a7 run only (B3, 04/11)
        no_evaluation_data(missing)
        return
    try:
        if capture == "eval-03":
            data = _eval03(results.input_signature(inputs))
        else:
            data = _dev(results.input_signature(inputs))[capture]
    except (OSError, ValueError) as exc:  # CompareError is a ValueError
        no_evaluation_data([], f"{type(exc).__name__}: {exc}")
        return
    evaluation_section(data, pal)


def no_evaluation_data(missing: list[str], problem: str | None = None) -> None:
    st.warning("Δεν υπάρχουν δεδομένα αξιολόγησης σε αυτό το μηχάνημα. Τα eval-01/02/03 είναι στο data/evaluation/ "
               "(εκτός git) του μηχανήματος των αξιολογήσεων· εδώ φαίνεται μόνο το a7 (Capture → a7).",
               icon=":material/folder_off:")
    if missing:
        st.caption(f"Λείπουν {len(missing)} αρχεία, π.χ.:")
        st.text("\n".join(missing[:4]))  # fixed repo paths, plain text
    if problem:
        st.text(problem)


# --- eval-01 / 02 / 03 --------------------------------------------------------------------------------

def evaluation_section(data: results.Detectors, pal: Palette) -> None:
    names = list(data.detectors)
    name = data.capture.name
    with st.sidebar:
        chosen = st.selectbox("Διάταξη", names, index=names.index("hybrid gemma3:4b"), format_func=_title,
                              key="ev-layout")
        others = [n for n in names if n != chosen]
        other = st.selectbox("Σύγκριση με", others, index=others.index("rules") if "rules" in others else 0,
                             format_func=_title, key="ev-other",
                             help="Η δεύτερη διάταξη στη σύγκριση και στο Recall–FPR.")
        sources = [ip for ip in results.HOST_ORDER if ip not in results.EVAL_FILTERED
                   and any(str(r.get("src_ip")) == ip for r in data.capture.records)]
        source = st.selectbox("Πηγή (ρυθμός πακέτων, ζώνες)", sources, format_func=results.host_label, key="ev-source")
        st.caption(results.FILTER_NOTE)
    detector = data.detectors[chosen]
    metric_cards(results.card(detector, name))

    left, right = st.columns([1.15, 1], gap="small")
    with left:
        with ui.card("recall-fpr", "Recall – FPR", f"μία κουκκίδα ανά διάταξη · {name} · οι αριθμοί του T1"):
            st.altair_chart(charts.recall_fpr(results.recall_fpr_points(data), chosen, other, pal),
                            width="stretch", key="recall-fpr-chart")
    with right:
        with ui.card("confusion", "Πίνακας σύγχυσης", f"{_title(chosen)} · 7 κλάσεις · μετά το φίλτρο"):
            st.altair_chart(charts.confusion_heatmap(*results.confusion(detector, name), pal), width="stretch",
                            key="confusion-chart")

    episodes, decisions, parts = results.timeline_rows(data.capture, detector)
    hosts = results.host_domain(data.capture)
    with ui.card("timeline", "Χρονογραμμή ανά πηγή", f"{_title(chosen)} · {name} · κλικ σε σημάδι για «Γιατί;» · "
                 "τροχός: zoom · διπλό κλικ: καθαρισμός"):
        event = st.altair_chart(charts.timeline(episodes, decisions, parts, hosts, pal), on_select="rerun",
                                selection_mode=charts.PICK, key=f"timeline-{name}-{chosen}", width="stretch")
    picked = (event.selection.get(charts.PICK) if event else None) or []
    timeline_key = picked[0].get("key") if picked else None

    table_key = decision_table(data, chosen, decisions)
    key = table_key if table_key is not None else timeline_key
    if key is None and decisions:
        key = decisions[0]["key"]
    if isinstance(key, int):
        why_card(results.why(data, chosen, key))

    source_card(data, chosen, source, episodes, pal)
    compare_card(data, chosen, other, pal)
    st.caption(results.FILTER_NOTE)


def metric_cards(c: results.Card) -> None:
    b = c.counts
    cols = st.columns(4)
    with cols[0]:
        ui.kpi("recall", "Recall", fmt.dec(b.recall), f"{fmt.ratio(b.tp, b.tp + b.fn)} · 95% {fmt.interval(c.recall_ci)}",
               "Ποσοστό των παραθύρων επίθεσης που βρέθηκαν (Wilson 95%).")
    with cols[1]:
        ui.kpi("fpr", "FPR", fmt.dec(b.fpr), f"{fmt.ratio(b.fp, b.fp + b.tn)} · 95% {fmt.interval(c.fpr_ci)}",
               "Ποσοστό των κανονικών παραθύρων που σημάδεψε ως επίθεση (Wilson 95%).")
    with cols[2]:
        ui.kpi("precision", "Precision", fmt.dec(b.precision),
               f"{fmt.ratio(b.tp, b.tp + b.fp)} · 95% {fmt.interval(c.precision_ci)}",
               "Από τις αποφάσεις «επίθεση», πόσες ήταν σωστές (Wilson 95%).")
    with cols[3]:
        ui.kpi("f1", "F1", fmt.dec(b.f1), "binary (επίθεση / κανονικό)", "Αρμονικός μέσος precision και recall.")
    with st.container(key="counts"):
        for col, (label, value, text) in zip(st.columns(4), (
                ("TP", b.tp, "επιθέσεις που βρέθηκαν"), ("FP", b.fp, "κανονικά που σημαδεύτηκαν"),
                ("FN", b.fn, "επιθέσεις που χάθηκαν"), ("TN", b.tn, "κανονικά που αφέθηκαν"))):
            col.metric(label, fmt.count(value), border=True, help=text)


def decision_table(data: results.Detectors, chosen: str, decisions: list[dict]) -> int | None:
    """The decisions (TP, FP, FN) with the filters of spec D4; returns the selected record index."""
    with ui.card("decisions", "Πίνακας αποφάσεων", "παράθυρα που σημαδεύτηκαν ή χάθηκαν · κλικ σε γραμμή για «Γιατί;»"):
        with st.container(horizontal=True, gap="medium", vertical_alignment="bottom", key="decision-filters"):
            hosts = sorted({d["host"] for d in decisions})
            pick_hosts = st.multiselect("Πηγή", hosts, placeholder="όλες", key="dt-source")
            parts_here = [p for p in PART_FILTER if any(d["part"] == p for d in decisions)]
            pick_parts = st.multiselect("Μέρος", parts_here, format_func=PART_FILTER.get, placeholder="όλα",
                                        key="dt-part", disabled=not parts_here,
                                        help="Μόνο το eval-03 έχει μέρη (Σ / Μ / Κ, spec H10).")
            only_fp = st.toggle("Μόνο ψευδώς θετικά", key="dt-fp")
            only_fn = st.toggle("Μόνο χαμένα (FN)", key="dt-fn")
        rows = [d for d in decisions if (not pick_hosts or d["host"] in pick_hosts)
                and (not pick_parts or d["part"] in pick_parts)
                and (not only_fp or d["outcome"] == results.FALSE_ALARM)
                and (not only_fn or d["outcome"] == results.MISSED)]
        if not rows:
            st.caption("Καμία απόφαση με αυτά τα φίλτρα.")
            return None
        table = pd.DataFrame([{
            "ώρα (UTC)": d["start"].strftime("%H:%M:%S"), "πηγή": d["host"], "μέρος": PART_FILTER.get(d["part"], ""),
            "ετικέτα": d["label"], "απόφαση": d["predicted"],
            "αποτέλεσμα": {results.TRUE_ATTACK: "● σωστή", results.FALSE_ALARM: "✕ ψευδής",
                           results.MISSED: "○ χαμένη (FN)"}[d["outcome"]],
        } for d in rows])
        st.caption(f"{fmt.count(len(rows))} από {fmt.count(len(decisions))} · {_title(chosen)}")
        ids = [d["key"] for d in rows]
        # Keyed by its rows: a new filter gives a new widget, never a stale position (review, 03/11).
        event = st.dataframe(table, hide_index=True, width="stretch", height=min(38 + 35 * len(rows), 320),
                             on_select="rerun", selection_mode="single-row",
                             key=soc.rows_key(f"dt-{data.capture.name}-{chosen}", ids))
    selected = event.selection.rows if event is not None else []
    if not selected:
        return None  # no row picked in this table: the timeline pick or the first decision
    return soc.stable_pick(ids, selected, None)


def why_card(w: results.Why | None) -> None:
    if w is None:
        return
    with ui.card("why", "Γιατί;", f"{w.src_ip} · {w.start.strftime('%H:%M:%S')} UTC · εγγραφή #{w.index}"):
        left, mid, right = st.columns([1, 1.1, 1.3], gap="medium")
        with left:
            for label, value in (("Πραγματική ετικέτα", w.label), ("Απόφαση", w.predicted),
                                 ("Αποτέλεσμα", w.outcome or "σωστό κανονικό"), ("Μέρος", PART_FILTER.get(w.part, "—")),
                                 ("Απόφαση από", w.decided_by), ("Route", w.route or "—"),
                                 ("Confidence", "—" if w.confidence is None else soc.dec(w.confidence, 2))):
                _pair(f"why-{label}", label, value)
        with mid:
            st.caption("Χαρακτηριστικά του παραθύρου")
            for name, value in w.features:
                _pair(f"whyf-{name}", name, value)
            st.caption("Ζώνες του υβριδικού (config/hybrid-zones.json)")
            for rule, value, band, bounds in w.zones:
                with st.container(gap=None, key=f"whyz-{rule}"):
                    st.text(results.ZONE_TITLES.get(rule, rule))
                    st.text(f"{value} · {band}")
                    st.caption(bounds)
        with right:
            st.caption("Αιτιολόγηση του LLM (μη έμπιστο κείμενο, εμφανίζεται όπως γράφτηκε)")
            st.text(w.reason or "Δεν υπάρχει: απόφαση κανόνα, Suricata ή χωρίς κλήση LLM.")


def _pair(key: str, label: str, value: str) -> None:
    with st.container(horizontal=True, gap="medium", key=key, wrap=False):
        st.text(label, width="content")
        st.text(value, width="stretch", text_alignment="right")


def source_card(data: results.Detectors, chosen: str, source: str, episodes: list[dict], pal: Palette) -> None:
    outcomes = results.decision_outcomes(data.capture, data.detectors[chosen])
    series = results.source_series(data.capture.records, source, outcomes)
    mine = [e for e in episodes if e["host"] == results.host_label(source)]
    with ui.card("source", "Ρυθμός πακέτων και ζώνες", f"{results.host_label(source)} · {_title(chosen)} · "
                 "μπάρες: επεισόδια · ● σωστή · ✕ ψευδής · ○ χαμένη"):
        _series_charts(series, mine, pal, f"{data.capture.name}-{source}")


def _series_charts(series: list[dict], episodes: list[dict], pal: Palette, key: str) -> None:
    if not series:
        st.caption("Δεν υπάρχουν παράθυρα αυτής της πηγής.")
        return
    st.altair_chart(charts.source_series(series, episodes, "packet_rate", "πακέτα / s", pal), width="stretch",
                    key=f"rate-{key}")
    z = results.zones().zones
    cols = st.columns(2, gap="small")
    for col, rule, title in zip(cols, ("http_flood", "ssh_bruteforce"), ("HTTP αιτήματα / s", "SSH ολοκλ. στη 22")):
        with col:
            st.caption(results.ZONE_TITLES[rule] + " · λωρίδες: ESCALATE, CONFIRM · γραμμή: κατώφλι")
            st.altair_chart(charts.source_series(series, episodes, rule, title, pal, zone=z[rule], height=170,
                                                 legend=False),
                            width="stretch", key=f"zone-{rule}-{key}")


def compare_card(data: results.Detectors, chosen: str, other: str, pal: Palette) -> None:
    first, second = (_title(other), data.detectors[other]), (_title(chosen), data.detectors[chosen])
    episodes, decisions, parts, hosts = results.compare_rows(data.capture, first, second)
    with ui.card("compare", "Σύγκριση δύο διατάξεων", f"πάνω: {first[0]} · κάτω: {second[0]} · ίδιος άξονας χρόνου"):
        st.altair_chart(charts.timeline(episodes, decisions, parts, hosts, pal, height_per_host=40), width="stretch",
                        key=f"compare-{data.capture.name}-{chosen}-{other}")


# --- a7: the T8 numbers (spec T3) ---------------------------------------------------------------------

def a7_section(pal: Palette) -> None:
    run = _a7(results.input_signature([p for p in soc.RUNS["a7-demo"].paths() if p is not None]))
    with st.sidebar:
        source = st.selectbox("Πηγή (ρυθμός πακέτων, ζώνες)", ["192.168.56.10", "192.168.56.40"],
                              format_func=results.host_label, key="a7-source")
        st.caption("Το a7 δεν έχει ετικέτες ανά παράθυρο: χωρίς precision / recall (spec Τ3).")
    k = soc.kpis(run, run.end)
    wrong = [i for i in soc.incidents(run, run.end) if not i.in_manifest]
    cols = st.columns(4)
    with cols[0]:
        ui.kpi("a7-mttd", "Επίθεση → απόφαση", f"{soc.dec(k.mttd)} s",
               " · ".join(f"{n} {soc.dec(v)}" for n, v in k.mttd_parts), "Μέσος όρος των επεισοδίων (T8).")
    with cols[1]:
        ui.kpi("a7-ttb", "Επίθεση → block", f"{soc.dec(k.ttb)} s",
               " · ".join(f"{n} {soc.dec(v)}" for n, v in k.ttb_parts), "Μέσος όρος των επεισοδίων (T8).")
    with cols[2]:
        ui.kpi("a7-queue", "Αναμονή ουράς LLM p95", "—" if k.queue_p95_s is None else f"{soc.dec(k.queue_p95_s)} s",
               f"{k.llm_calls} κλήσεις · {k.llm_dropped} dropped", "Από το --hybrid-log (T8).")
    with cols[3]:
        ui.kpi("a7-wrong", "Blocks χωρίς επίθεση", str(len(wrong)),
               " · ".join(sorted({soc.short_ip(i.ip) for i in wrong})) or "κανένα",
               "Περιστατικά blocks πηγής χωρίς επεισόδιο στο manifest (spec D14).")
    with ui.card("a7-episodes", "Επεισόδια (T8)", "από το manifest, το mitigation log και το --hybrid-log"):
        st.dataframe(pd.DataFrame([{
            "επίθεση": x.episode.attack_type, "πηγή": x.episode.src_ip, "αρχή (UTC)": soc.clock(x.episode.t_start),
            "πρώτη απόφαση (s)": "—" if x.decision_s is None else soc.dec(x.decision_s),
            "από": x.decided_by or "—", "block (s)": "—" if x.block_s is None else soc.dec(x.block_s),
        } for x in run.timings]), hide_index=True, width="stretch")
    from ptyxiaki.dashboard.page_overview import timeline_card

    timeline_card(run, run.end, SimpleNamespace(pal=pal), "a7-eval-timeline", height=200)
    records = _a7_records(results.input_signature([results.A7_RECORDS]))
    with ui.card("source", "Ρυθμός πακέτων και ζώνες", f"{results.host_label(source)} · a7 · ● alert σε επεισόδιο · "
                 "✕ alert χωρίς επεισόδιο"):
        if records is None:
            st.caption("Δεν υπάρχουν δεδομένα: τα feature records του A7 μπαίνουν στο data/lab/a7/a7-demo.jsonl "
                       "(spec Τ3, runbook B3 §0).")
        else:
            outcomes = a7_outcomes(run, records)
            episodes = [{"start": soc.datetime_utc(e.t_start), "end": soc.datetime_utc(e.t_end),
                         "attack_type": e.attack_type} for e in run.episodes if e.src_ip == source]
            _series_charts(results.source_series(records, source, outcomes), episodes, pal, f"a7-{source}")


def a7_outcomes(run: soc.Run, records: list[dict]) -> dict[int, str]:
    """Record index -> ● / ✕ for the windows that became an alert: in an episode of the manifest or not."""
    alerts = {(a.ip, round(a.window_end, 3)): a.in_episode for a in run.alerts}
    found = {}
    for index, record in enumerate(records):
        end = soc.safe_epoch(record.get("window_end"))
        hit = alerts.get((str(record.get("src_ip")), None if end is None else round(end, 3)))
        if hit is not None:
            found[index] = results.TRUE_ATTACK if hit else results.FALSE_ALARM
    return found
