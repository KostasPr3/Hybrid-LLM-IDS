"""Altair charts of the SOC overview (Phase 4B spec D16): the per-host timeline and the topology.

Both are charts so that every state comes in as chart data, never as HTML
(spec D7). No Streamlit import: a test can build them and call `to_dict()`.
"""

from __future__ import annotations

from datetime import datetime

import altair as alt
import pandas as pd

from ptyxiaki.dashboard.palette import Palette

TIME_FORMAT = "%H:%M:%S"
#: An open X of two strokes (the mockup's ✕), unit size, for the false alarms.
X_STROKES = "M-1,-1L1,1M1,-1L-1,1"
#: Minimum distance between two marks of one row, in pixels at the default zoom (spec D16: no overlap).
MARK_GAP_PX = 9
LANE_PX = 7
LANE_OFFSETS = (0, -LANE_PX, LANE_PX, -2 * LANE_PX, 2 * LANE_PX)


def lanes(marks: list[dict], seconds_per_px: float) -> list[dict]:
    """Give each mark a vertical offset (`dy`) so that no two marks of one row overlap at the default zoom.

    A mark closer than MARK_GAP_PX to the last mark of a lane goes to the next
    lane (0, -7, +7, -14, +14 px); a mark never moves in time. Past five lanes
    it shares the lane whose last mark is oldest.
    """
    gap = MARK_GAP_PX * seconds_per_px
    out = []
    last_by_host: dict[str, list[float]] = {}
    for mark in sorted(marks, key=lambda m: (m["host"], m["t"])):
        last = last_by_host.setdefault(mark["host"], [float("-inf")] * len(LANE_OFFSETS))
        lane = next((i for i, seen in enumerate(last) if mark["t"] - seen >= gap),
                    min(range(len(last)), key=lambda i: last[i]))
        last[lane] = mark["t"]
        out.append({**mark, "dy": LANE_OFFSETS[lane]})
    return out


def overview_timeline(hosts: list[str], faint: dict[str, str], episodes: list[dict], blocks: list[dict],
                      marks: list[dict], now: datetime, domain: tuple[datetime, datetime], pal: Palette,
                      height: int = 230) -> alt.LayerChart:
    """The overview's per-host timeline: attack bars, the blocked line, ● / ✕ / □ marks and "τώρα".

    `marks` rows: host, when (datetime), kind in {"correct", "false", "pending"}, dy, and the tooltip fields
    ip, attack_type, zone, verdict. Every row is built from validated fields (spec D7).
    """
    label_color = f"indexof({list(faint)!r}, datum.value) >= 0 ? '{pal.faint}' : '{pal.text2}'"
    y = alt.Y("host:N", sort=hosts, scale=alt.Scale(domain=hosts, paddingInner=0.15, paddingOuter=0.05), title=None,
              axis=alt.Axis(labelFont="JetBrains Mono", labelFontSize=11, domain=False, ticks=False, labelPadding=10,
                            labelColor={"expr": label_color}, labelLimit=140))
    x_scale = alt.Scale(type="utc")  # UTC, whatever the viewer's timezone; the extent comes from the faint rows' lines, which span `domain` (a fixed domain fights the zoom)
    x_axis = alt.Axis(format="%H:%M", title=None, labelFont="JetBrains Mono", labelFontSize=10, labelColor=pal.faint,
                      grid=True, gridColor=pal.grid, gridOpacity=1, domain=False, ticks=False, labelPadding=8,
                      tickCount=10, labelOverlap=True, tickMinStep=60000)
    x = alt.X("start:T", scale=x_scale, axis=x_axis)
    zoom = alt.selection_interval(bind="scales", encodings=["x"], name="zoom")
    layers: list[alt.Chart] = []

    lines = pd.DataFrame([{"host": h, "start": domain[0], "end": domain[1], "text": text,
                           "mid": domain[0] + (domain[1] - domain[0]) / 2} for h, text in faint.items()])
    layers.append(alt.Chart(lines).mark_rule(strokeDash=[2, 4], color=pal.grid, strokeWidth=1, yOffset=-6).encode(
        x=x, x2="end:T", y=y).add_params(zoom))
    layers.append(alt.Chart(lines).mark_text(fontSize=10, color=pal.faint, font="JetBrains Mono", dy=6).encode(
        x="mid:T", y=y, text="text:N"))

    if episodes:
        layers.append(alt.Chart(pd.DataFrame(episodes)).mark_bar(height=20, cornerRadius=4, color=pal.episode).encode(
            x=x, x2="end:T", y=y,
            tooltip=[alt.Tooltip("attack_type:N", title="επίθεση (manifest)"),
                     alt.Tooltip("start:T", title="από", format=TIME_FORMAT, formatType="utc"),
                     alt.Tooltip("end:T", title="έως", format=TIME_FORMAT, formatType="utc")]))
    if blocks:
        layers.append(alt.Chart(pd.DataFrame(blocks)).mark_bar(height=5, cornerRadius=2.5, color=pal.blocked,
                                                               yOffset=15).encode(
            x=x, x2="end:T", y=y,
            tooltip=[alt.Tooltip("ip:N", title="blocked"),
                     alt.Tooltip("start:T", title="από", format=TIME_FORMAT, formatType="utc"),
                     alt.Tooltip("end:T", title="ως", format=TIME_FORMAT, formatType="utc")]))

    tips = [alt.Tooltip("ip:N", title="πηγή"), alt.Tooltip("when:T", title="απόφαση", format=TIME_FORMAT, formatType="utc"),
            alt.Tooltip("attack_type:N", title="κλάση"), alt.Tooltip("zone:N", title="ζώνη"),
            alt.Tooltip("verdict:N", title="manifest")]
    styles = {"correct": dict(shape="circle", filled=True, color=pal.attack, size=48, strokeWidth=0),
              "false": dict(shape=X_STROKES, filled=False, color=pal.false_alarm, size=36, strokeWidth=2),
              "pending": dict(shape="square", filled=False, color=pal.pending, size=56, strokeWidth=2)}
    # One layer per (symbol, lane): the lane's offset is a mark property (a yOffset *encoding* needs an offset scale).
    for kind, style in styles.items():
        for dy in LANE_OFFSETS:
            rows = [m for m in marks if m["kind"] == kind and m.get("dy", 0) == dy]
            if not rows:
                continue
            layers.append(alt.Chart(pd.DataFrame(rows)).mark_point(opacity=1, yOffset=dy, **style).encode(
                x=alt.X("when:T", scale=x_scale, axis=x_axis), y=y, tooltip=tips))

    now_frame = pd.DataFrame([{"start": now, "label": "τώρα"}])
    layers.append(alt.Chart(now_frame).mark_rule(color=pal.pending, strokeWidth=1.5, strokeDash=[4, 3]).encode(x=x))
    layers.append(alt.Chart(now_frame).mark_text(color=pal.pending, align="left", baseline="top", dx=5, dy=-2,
                                                 fontSize=11, font="JetBrains Mono").encode(
        x=x, y=alt.value(0), text="label:N"))

    return (alt.layer(*layers).properties(height=height, padding={"top": 14, "left": 2, "right": 4, "bottom": 2})
            .configure_view(stroke=None).configure(background="transparent", font="Inter"))


TOPOLOGY_POS = {"switch": (160, 95), "192.168.56.10": (62, 42), "192.168.56.40": (62, 148),
                "192.168.56.20": (258, 42), "192.168.56.30": (258, 148)}


def topology(nodes: list[dict], pal: Palette, height: int = 215) -> alt.LayerChart:
    """The 4-host lab topology.

    `nodes` rows: ip, short (".10"), caption ("attacker · blocked"), state in
    {"blocked", "pending", "protected", "sensor", "normal"}.
    """
    look = {"blocked": (pal.blocked_fill, pal.blocked, pal.blocked_text),
            "pending": (pal.pending_fill, pal.pending, pal.pending_text),
            "protected": (pal.healthy_fill, pal.healthy, pal.healthy_text),
            "sensor": (pal.node, pal.muted, pal.text2),
            "normal": (pal.node, pal.muted, pal.text2)}
    rows = []
    for node in nodes:
        px, py = TOPOLOGY_POS[node["ip"]]
        fill, stroke, text = look[node["state"]]
        rows.append({**node, "x": px, "y": py, "fill": fill, "stroke": stroke, "text": text,
                     "dash": node["state"] == "pending"})
    frame = pd.DataFrame(rows)
    x = alt.X("x:Q", scale=alt.Scale(domain=[0, 320], nice=False, zero=False), axis=None)
    y = alt.Y("y:Q", scale=alt.Scale(domain=[195, -5], nice=False, zero=False), axis=None)
    cx, cy = TOPOLOGY_POS["switch"]
    links = pd.DataFrame([{"x": cx, "y": cy, "x2": r["x"], "y2": r["y"]} for r in rows])
    layers = [
        alt.Chart(links).mark_rule(color=pal.link, strokeWidth=2).encode(x=x, y=y, x2="x2:Q", y2="y2:Q"),
        alt.Chart(pd.DataFrame([{"x": cx - 14, "x2": cx + 14, "y": cy - 12, "y2": cy + 12}])).mark_rect(
            cornerRadius=5, fill=pal.node, stroke=pal.link).encode(x=x, x2="x2:Q", y=y, y2="y2:Q"),
        alt.Chart(pd.DataFrame([{"x": cx, "y": cy + 25, "t": "host-only switch"}])).mark_text(
            fontSize=10, color=pal.muted).encode(x=x, y=y, text="t:N"),
    ]
    for dashed in (False, True):
        part = frame[frame["dash"] == dashed]
        if part.empty:
            continue
        layers.append(alt.Chart(part).mark_point(shape="circle", size=1300, strokeWidth=3, opacity=1, filled=False,
                                                 strokeDash=[5, 3] if dashed else [1, 0]).encode(
            x=x, y=y, fill=alt.Fill("fill:N", scale=None), stroke=alt.Stroke("stroke:N", scale=None),
            tooltip=[alt.Tooltip("ip:N", title="host"), alt.Tooltip("caption:N", title="κατάσταση")]))
    layers += [
        alt.Chart(frame).mark_text(fontSize=11, fontWeight=700, font="JetBrains Mono").encode(
            x=x, y=y, text="short:N", color=alt.Color("text:N", scale=None)),
        alt.Chart(frame).mark_text(fontSize=11, dy=33).encode(
            x=x, y=y, text="caption:N", color=alt.Color("text:N", scale=None)),
    ]
    return (alt.layer(*layers).properties(height=height)
            .configure_view(stroke=None).configure(background="transparent", font="Inter"))
