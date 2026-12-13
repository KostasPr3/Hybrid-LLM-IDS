"""Altair charts of the dashboard (Phase 4B spec D4, D6, D7a).

Altair only (it ships with Streamlit), so a chart can be built and checked in a
test without a browser. The click selection is a point selection named
`pick` on the decision marks (`st.altair_chart(..., on_select="rerun",
selection_mode="pick")`); zoom and pan are an x interval bound to the scales,
which Streamlit does not report as a selection.
"""

from __future__ import annotations

import altair as alt
import pandas as pd

from ptyxiaki.dashboard.palette import Palette
from ptyxiaki.dashboard.results import FALSE_ALARM, MISSED, TRUE_ATTACK

PICK = "pick"
EPISODE = "επεισόδιο επίθεσης (manifest)"
PART_NAMES = {"S": "Σ", "M": "Μ", "K": "Κ"}
#: What each part of eval-03 is (Phase 4A spec H10), for the hover on Σ / Μ / Κ.
PART_TITLES = {"S": "Μέρος Σ · ίδιου τύπου: ένα επεισόδιο από κάθε κλάση, όπως στα eval-01/02",
               "M": "Μέρος Μ · μετατοπισμένες επιθέσεις: HTTP γύρω από το 78 rps, SSH με χαμηλό παραλληλισμό",
               "K": "Μέρος Κ · βαρύτερη καλοήθης κίνηση του client .40"}
#: Sources the evaluation filter leaves out (spec D16): faint, with a label.
FILTERED_IPS = ("192.168.56.20", "192.168.56.30", "192.168.56.1")
TIME_FORMAT = "%H:%M:%S"
SHORT_FILTERED = tuple("." + ip.rsplit(".", 1)[1] for ip in FILTERED_IPS)


def is_filtered(host: str) -> bool:
    """A row label of a source the evaluation filter leaves out ("192.168.56.20 · victim", "Κανόνες · .20 victim")."""
    tokens = host.replace("·", " ").split()
    return any(t in FILTERED_IPS or t in SHORT_FILTERED for t in tokens)


def _x_path(arm: float = 0.28) -> str:
    """A filled X (a plus turned 45 degrees) as a Vega shape path, so the legend shows the same symbol."""
    plus = [(-arm, -1), (arm, -1), (arm, -arm), (1, -arm), (1, arm), (arm, arm), (arm, 1), (-arm, 1), (-arm, arm),
            (-1, arm), (-1, -arm), (-arm, -arm)]
    turned = [((x - y) / 2 ** 0.5, (x + y) / 2 ** 0.5) for x, y in plus]
    return "M" + "L".join(f"{x:.3f},{y:.3f}" for x, y in turned) + "Z"


X_SHAPE = _x_path()
#: Streamlit fits the whole chart (legend and axis included) into the height, so the bands get what is left.
CHART_OVERHEAD = 120


def _axis_style(chart: alt.TopLevelMixin, pal: Palette) -> alt.TopLevelMixin:
    return (chart
            .configure(background="transparent")
            .configure_view(stroke=None)
            .configure_axis(labelColor=pal.muted, titleColor=pal.muted, domainColor=pal.grid, tickColor=pal.grid,
                            gridColor=pal.grid, gridOpacity=0.6, labelFontSize=12, titleFontSize=12,
                            titleFontWeight="normal")
            .configure_axisY(labelFont="JetBrains Mono", grid=False, domain=False, ticks=False, labelPadding=8, labelLimit=260)
            .configure_axisX(labelFont="JetBrains Mono")
            .configure_legend(labelColor=pal.text, titleColor=pal.muted, orient="top", direction="horizontal",
                              labelFontSize=12, titleFontSize=12, symbolSize=90, columnPadding=16, labelLimit=320))


def timeline(episodes: list[dict], decisions: list[dict], parts: list[dict], hosts: list[str], pal: Palette,
             height_per_host: int = 58) -> alt.TopLevelMixin:
    """The per-source timeline: episodes as bars, attack decisions as marks (shape = correct / false)."""
    faint = [h for h in hosts if is_filtered(h)]
    y = alt.Y("host:N", sort=hosts, scale=alt.Scale(domain=hosts, paddingInner=0.35), title=None,
              axis=alt.Axis(labelColor={"expr": f"indexof({faint!r}, datum.value) >= 0 ? '{pal.faint}' : '{pal.text2}'"}))
    zoom = alt.selection_interval(bind="scales", encodings=["x"], name="zoom")
    pick = alt.selection_point(name=PICK, fields=["key"], on="click", clear="dblclick")
    x_axis = alt.Axis(format=TIME_FORMAT, title="Ώρα (UTC)", labelOverlap=True, tickCount=10)
    utc = alt.Scale(type="utc")  # the axis says UTC: never the viewer's timezone

    ep = pd.DataFrame(episodes or [{"host": hosts[0], "start": None, "end": None, "attack_type": ""}])
    ep["what"] = EPISODE
    bars = alt.Chart(ep).mark_bar(cornerRadius=4, height={"band": 0.9}).encode(
        x=alt.X("start:T", axis=x_axis, scale=utc),
        x2="end:T",
        y=y,
        color=alt.Color("what:N", scale=alt.Scale(domain=[EPISODE], range=[pal.episode]),
                        legend=alt.Legend(title=None, symbolType="square")),
        tooltip=[alt.Tooltip("attack_type:N", title="επίθεση"),
                 alt.Tooltip("start:T", title="από", format=TIME_FORMAT, formatType="utc"),
                 alt.Tooltip("end:T", title="έως", format=TIME_FORMAT, formatType="utc")],
    )

    dec = pd.DataFrame(decisions or [{"key": -1, "host": hosts[0], "start": None, "end": None, "predicted": "",
                                      "label": "", "part": "", "outcome": TRUE_ATTACK}])
    dec["mid"] = dec["start"] + (dec["end"] - dec["start"]) / 2
    outcomes = [TRUE_ATTACK, FALSE_ALARM, MISSED]
    marks = alt.Chart(dec).mark_point(filled=True, size=64, strokeWidth=1.6, opacity=0.95).encode(
        x=alt.X("mid:T", scale=utc),
        y=y,
        # ● correct, ✕ false alarm (violet), ○ missed attack (FN, an empty circle): symbol, not colour only.
        shape=alt.Shape("outcome:N", scale=alt.Scale(domain=outcomes, range=["circle", X_SHAPE, "circle"]),
                        legend=alt.Legend(title="παράθυρο", symbolStrokeWidth=1.6)),
        fill=alt.Fill("outcome:N", scale=alt.Scale(domain=outcomes, range=[pal.attack, pal.false_alarm, "transparent"]),
                      legend=None),
        stroke=alt.Stroke("outcome:N", scale=alt.Scale(domain=outcomes, range=[pal.attack, pal.false_alarm, pal.attack]),
                          legend=None),
        size=alt.condition(pick, alt.value(150), alt.value(64)),
        opacity=alt.condition(pick, alt.value(1.0), alt.value(0.55)),
        tooltip=[alt.Tooltip("host:N", title="πηγή"),
                 alt.Tooltip("start:T", title="παράθυρο", format=TIME_FORMAT, formatType="utc"),
                 alt.Tooltip("predicted:N", title="απόφαση"),
                 alt.Tooltip("label:N", title="ετικέτα"),
                 alt.Tooltip("outcome:N", title="αποτέλεσμα"),
                 alt.Tooltip("part:N", title="μέρος")],
    ).add_params(pick, zoom)

    layers = [bars, marks]
    if parts:
        pt = pd.DataFrame(parts)
        pt["name"] = pt["part"].map(lambda p: PART_NAMES.get(p, p))
        pt["title"] = pt["part"].map(lambda p: PART_TITLES.get(p, p))
        part_tips = [alt.Tooltip("title:N", title="μέρος"),
                     alt.Tooltip("start:T", title="από", format=TIME_FORMAT, formatType="utc"),
                     alt.Tooltip("end:T", title="έως", format=TIME_FORMAT, formatType="utc")]
        rules = alt.Chart(pt).mark_rule(strokeDash=[3, 4], color=pal.muted, opacity=0.7, strokeWidth=6,
                                        strokeOpacity=0.0).encode(x=alt.X("start:T", scale=utc), tooltip=part_tips)
        seen_rules = alt.Chart(pt).mark_rule(strokeDash=[3, 4], color=pal.muted, opacity=0.7).encode(
            x=alt.X("start:T", scale=utc), tooltip=part_tips)
        labels = alt.Chart(pt).mark_text(align="left", baseline="top", dx=4, dy=2, color=pal.muted,
                                         font="Inter", fontSize=13, fontWeight=700).encode(
            x=alt.X("start:T", scale=utc), y=alt.value(0), text="name:N", tooltip=part_tips)
        layers = [seen_rules, rules, labels, *layers]

    chart = alt.layer(*layers).properties(height=CHART_OVERHEAD + height_per_host * len(hosts))
    return _axis_style(chart, pal)


# --- Recall–FPR: one point per layout (spec D4, the RQ4 figure) -----------------------------------------------

FAMILY_SHAPES = {"Κανόνες": "circle", "LLM μόνο": "square", "Υβριδικό": "diamond", "Suricata": "triangle-up"}


def _dec(value: float | None, digits: int = 3) -> str:
    return "–" if value is None else f"{value:.{digits}f}".replace(".", ",")


def _ci(bounds) -> str:
    return "–" if bounds is None else f"[{_dec(bounds[0])} – {_dec(bounds[1])}]"


def recall_fpr(points: list, chosen: str, other: str | None, pal: Palette, height: int = 320) -> alt.TopLevelMixin:
    """Recall (y) against FPR (x), both on [0, 1]; shape = family, the chosen and compared layouts named on the plot.

    The numbers are the T1 cells of the summary (`results.recall_fpr_points`); the tooltip carries the counts
    and the Wilson intervals with a decimal comma.
    """
    from ptyxiaki.dashboard.results import FAMILIES

    rows = [{
        "name": p.name, "title": p.title, "family": FAMILIES[p.family],
        "recall": p.counts.recall, "fpr": p.counts.fpr,
        "recall_text": f"{_dec(p.counts.recall)} ({p.counts.tp}/{p.counts.tp + p.counts.fn}) {_ci(p.recall_ci)}",
        "fpr_text": f"{_dec(p.counts.fpr)} ({p.counts.fp}/{p.counts.fp + p.counts.tn}) {_ci(p.fpr_ci)}",
        "role": "επιλεγμένη" if p.name == chosen else "σύγκριση" if p.name == other else "",
    } for p in points]
    data = pd.DataFrame(rows)
    families = [f for f in FAMILY_SHAPES if f in set(data["family"])]
    x = alt.X("fpr:Q", title="FPR (κανονικά παράθυρα που σημαδεύτηκαν)", scale=alt.Scale(domain=[0, 1]),
              axis=alt.Axis(format=".1f", tickCount=5, grid=True))
    y = alt.Y("recall:Q", title="Recall (παράθυρα επίθεσης που βρέθηκαν)", scale=alt.Scale(domain=[0, 1]),
              axis=alt.Axis(format=".1f", tickCount=5, grid=True))
    tips = [alt.Tooltip("title:N", title="διάταξη"), alt.Tooltip("recall_text:N", title="recall [95%]"),
            alt.Tooltip("fpr_text:N", title="FPR [95%]")]
    base = alt.Chart(data)
    dots = base.mark_point(filled=True, size=110, strokeWidth=2, stroke=pal.surface).encode(
        x=x, y=y,
        shape=alt.Shape("family:N", scale=alt.Scale(domain=families, range=[FAMILY_SHAPES[f] for f in families]),
                        legend=alt.Legend(title="οικογένεια")),
        color=alt.condition(alt.datum.role != "", alt.value(pal.text), alt.value(pal.muted)),
        size=alt.condition(alt.datum.role != "", alt.value(190), alt.value(110)),
        tooltip=tips,
    )
    # The chosen layout is named above its point, the compared one below: at the same recall (0,919 on eval-03)
    # the two names never sit on each other (review of 03/11).
    named = [base.transform_filter(alt.datum.role == role).mark_text(
        align="left", dx=10, dy=dy, font="Inter", fontSize=12, color=pal.text).encode(
        x=x, y=y, text="title:N", tooltip=tips) for role, dy in (("επιλεγμένη", -11), ("σύγκριση", 15))]
    corner = alt.Chart(pd.DataFrame([{"fpr": 0.02, "recall": 0.03, "t": "ιδανικό: πάνω αριστερά"}])).mark_text(
        align="left", font="Inter", fontSize=11, color=pal.muted).encode(x="fpr:Q", y="recall:Q", text="t:N")
    chart = alt.layer(dots, *named, corner).properties(height=height)
    return _axis_style(chart, pal).configure_axisY(labelFont="JetBrains Mono", grid=True, domain=False, ticks=False,
                                                   labelPadding=6)


# --- the confusion matrix (spec D4: 7 classes, numbers in the cells) ----------------------------------------------

#: Short axis names, so every column label fits upright; the tooltip carries the full class name.
CLASS_SHORT = {"BENIGN": "BENIGN", "PORT_SCAN": "SCAN", "SYN_FLOOD": "SYN", "UDP_FLOOD": "UDP", "ICMP_FLOOD": "ICMP",
               "HTTP_FLOOD": "HTTP", "SSH_BRUTEFORCE": "SSH", "ATTACK_OTHER": "OTHER"}


def confusion_heatmap(classes: list[str], matrix: list[list[int]], pal: Palette, height: int = 330) -> alt.TopLevelMixin:
    """Rows = true class, columns = predicted; one hue light -> dark by count (symlog), the count in every cell."""
    rows = []
    for i, true in enumerate(classes):
        total = sum(matrix[i])
        for j, pred in enumerate(classes):
            n = matrix[i][j]
            rows.append({"true": CLASS_SHORT.get(true, true), "pred": CLASS_SHORT.get(pred, pred), "n": n,
                         "true_full": true, "pred_full": pred,
                         "share": "–" if total == 0 else _dec(n / total, 3),
                         "kind": "σωστό" if i == j else "λάθος"})
    data = pd.DataFrame(rows)
    order = [CLASS_SHORT.get(c, c) for c in classes]
    top = max(1, int(data["n"].max()))
    low = pal.surface if pal.mode == "dark" else "#F3F6FA"
    base = alt.Chart(data).encode(
        x=alt.X("pred:N", sort=order, title="πρόβλεψη", axis=alt.Axis(labelAngle=0, orient="top", labelOverlap=False)),
        y=alt.Y("true:N", sort=order, title="πραγματική κλάση", axis=alt.Axis(labelOverlap=False)),
        tooltip=[alt.Tooltip("true_full:N", title="πραγματική"), alt.Tooltip("pred_full:N", title="πρόβλεψη"),
                 alt.Tooltip("n:Q", title="παράθυρα"), alt.Tooltip("share:N", title="μερίδιο της γραμμής")])
    cells = base.mark_rect(stroke=pal.surface, strokeWidth=2, cornerRadius=3).encode(
        color=alt.Color("n:Q", scale=alt.Scale(type="symlog", domain=[0, top], range=[low, pal.pending]), legend=None))
    split = top ** 0.5
    text = base.mark_text(font="JetBrains Mono", fontSize=12).encode(
        text=alt.Text("n:Q", format="d"),
        color=alt.condition(alt.datum.n >= split, alt.value("#FFFFFF" if pal.mode == "light" else pal.surface),
                            alt.value(pal.text)),
        opacity=alt.condition(alt.datum.n == 0, alt.value(0.35), alt.value(1.0)))
    chart = alt.layer(cells, text).properties(height=height)
    return (chart.configure(background="transparent").configure_view(stroke=None)
            .configure_axis(labelColor=pal.text2, titleColor=pal.muted, domain=False, ticks=False, labelFont="JetBrains Mono",
                            labelFontSize=11, titleFontSize=12, titleFontWeight="normal", grid=False, labelLimit=140))


# --- per-source series: packet rate and the zone values (spec D4) ------------------------------------------------

OUTCOME_SHAPES = {TRUE_ATTACK: "circle", FALSE_ALARM: X_SHAPE, MISSED: "circle"}


def _series_marks(data: pd.DataFrame, field: str, x, pal: Palette, tips: list, legend: bool = True):
    outcomes = [TRUE_ATTACK, FALSE_ALARM, MISSED]
    marked = data[data["outcome"].notna()]
    if marked.empty:
        return []
    return [alt.Chart(marked).mark_point(filled=True, size=70, strokeWidth=1.6).encode(
        x=x, y=f"{field}:Q",
        shape=alt.Shape("outcome:N", scale=alt.Scale(domain=outcomes, range=[OUTCOME_SHAPES[o] for o in outcomes]),
                        legend=alt.Legend(title="παράθυρο") if legend else None),
        fill=alt.Fill("outcome:N", scale=alt.Scale(domain=outcomes, range=[pal.attack, pal.false_alarm, "transparent"]),
                      legend=None),
        stroke=alt.Stroke("outcome:N", scale=alt.Scale(domain=outcomes, range=[pal.attack, pal.false_alarm, pal.attack]),
                          legend=None),
        tooltip=tips)]


def source_series(series: list[dict], episodes: list[dict], field: str, title: str, pal: Palette,
                  zone=None, height: int = 190, legend: bool = True) -> alt.TopLevelMixin:
    """One source's `field` per window as a 2px line; the manifest's episodes as shaded spans; the marked
    windows as ● / ✕ / ○. With `zone`: the ESCALATE and CONFIRM bands and the rule's threshold (one axis only)."""
    data = pd.DataFrame(series)
    data["value_text"] = data[field].map(lambda v: _dec(v, 1))
    utc = alt.Scale(type="utc")
    zoom = alt.selection_interval(bind="scales", encodings=["x"])
    x = alt.X("t:T", scale=utc, title=None, axis=alt.Axis(format=TIME_FORMAT, labelOverlap=True, tickMinStep=60000))
    tips = [alt.Tooltip("t:T", title="παράθυρο", format=TIME_FORMAT, formatType="utc"),
            alt.Tooltip("value_text:N", title=title), alt.Tooltip("outcome:N", title="αποτέλεσμα")]
    layers = []
    if episodes:
        ep = pd.DataFrame(episodes)
        layers.append(alt.Chart(ep).mark_rect(color=pal.episode, opacity=0.55).encode(
            x=alt.X("start:T", scale=utc), x2="end:T",
            tooltip=[alt.Tooltip("attack_type:N", title="επεισόδιο")]))
    if zone is not None:
        top = max(float(data[field].max() or 0), zone.confirm_max) * 1.08
        bands = pd.DataFrame([
            {"lo": zone.escalate_min, "hi": zone.threshold, "band": "ESCALATE (στο LLM)", "o": 0.16},
            {"lo": zone.threshold, "hi": zone.confirm_max, "band": "CONFIRM (κανόνας + LLM)", "o": 0.32}])
        layers.append(alt.Chart(bands).mark_rect(color=pal.pending).encode(
            y=alt.Y("lo:Q", scale=alt.Scale(domain=[0, top])), y2="hi:Q", opacity=alt.Opacity("o:Q", legend=None),
            tooltip=[alt.Tooltip("band:N", title="ζώνη"), alt.Tooltip("lo:Q", title="από"),
                     alt.Tooltip("hi:Q", title="ως")]))
        rule = pd.DataFrame([{"y": zone.threshold, "t": f"κατώφλι {_dec(zone.threshold, 0)}"}])
        layers.append(alt.Chart(rule).mark_rule(color=pal.text2, strokeDash=[5, 4], strokeWidth=1.2).encode(y="y:Q"))
        layers.append(alt.Chart(rule).mark_text(align="left", dx=4, dy=-7, color=pal.text2, font="Inter",
                                                fontSize=11).encode(x=alt.value(0), y="y:Q", text="t:N"))
        y = alt.Y(f"{field}:Q", title=title, scale=alt.Scale(domain=[0, top]), axis=alt.Axis(format="d"))
    else:
        y = alt.Y(f"{field}:Q", title=title, axis=alt.Axis(format="d"))
    line = alt.Chart(data).mark_line(color=pal.text2, strokeWidth=2, interpolate="step-after").encode(
        x=x, y=y, tooltip=tips).add_params(zoom)
    layers.append(line)
    layers += _series_marks(data, field, alt.X("t:T", scale=utc), pal, tips, legend)
    chart = alt.layer(*layers).properties(height=height)
    return _axis_style(chart, pal).configure_axisY(labelFont="JetBrains Mono", grid=True, domain=False, ticks=False,
                                                   labelPadding=6, titleFontWeight="normal")
