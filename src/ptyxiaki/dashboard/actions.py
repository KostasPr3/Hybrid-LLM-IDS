"""Operator actions of the console (Phase 4B spec D8-D10): pending cards, approve / reject / unblock.

Every action asks for a confirmation first (spec D10) and then only writes a
request for the detector (D9); the page never blocks anything itself. The
buttons exist only in a live page started with `--console`, for a
logged-in operator. Every field of `pending.json` is validated before it is
shown; the LLM's reason is plain text (D7).

The open confirmation lives in `st.session_state` and the dialog is drawn on
every run while it is open; meanwhile `frame.finish` skips the live refresh
(B3 attempt 1, 04/11: the 2 s rerun closed the dialog and lost the click).
After "Ναι" the page shows the detector's answer from the audit, a refusal
(for example an expired pending) included.

Review of bcd5d7b..a7d8dce (05/11): the "Ναι" click reruns the dialog alone, so
it repeats the idle check of spec T6 itself (item 1); and a confirmation is
good for `CONFIRM_SECONDS`, after which it closes without a request (item 2).
"""

from __future__ import annotations

import re
import time

import streamlit as st

from ptyxiaki.dashboard import soc, ui
from ptyxiaki.dashboard.frame import NOTICE_KEY, Context, session_user, touch


def _pending_fields(pending: dict) -> dict | None:
    pid, ip = pending.get("id"), soc.valid_ip(pending.get("ip"))
    if not isinstance(pid, int) or isinstance(pid, bool) or ip is None:
        return None
    kind = str(pending.get("attack_type"))
    created = soc.number(pending.get("created"))
    return {"id": pid, "ip": ip, "attack_type": kind if kind in soc.CLASSES else "?",
            "route": pending.get("route") if pending.get("route") in soc.ROUTES else None,
            "zone": soc.zone_text(pending.get("zone") if isinstance(pending.get("zone"), str) else None),
            "expires": soc.number(pending.get("expires")), "created": created,
            "reason": pending.get("reason") if isinstance(pending.get("reason"), str) else None}


CONFIRM_KEY = "console_confirm"  # the open confirmation: {action, text, pending_id, ip, t}
CONFIRM_SECONDS = 60.0  # how long an open confirmation is good for (the page is frozen meanwhile)
EXPIRED_NOTICE = "Η επιβεβαίωση έληξε (60 s) και δεν στάλθηκε αίτημα· ξαναπάτησε το κουμπί, με την τωρινή εικόνα."
NO_USER_NOTICE = "Δεν υπάρχει συνδεδεμένος χειριστής (ή αποσυνδέθηκε λόγω αδράνειας)· το αίτημα δεν γράφτηκε."
SENT_KEY = "console_sent"  # the last request written: {action, pending_id, ip, user, t, text}

RESULTS = {"approved": "εγκρίθηκε· το block πηγαίνει στον agent", "rejected": "απορρίφθηκε",
           "unblocked": "το block άρθηκε"}
REFUSALS = {"expired": "το εκκρεμές έληξε πριν από την απάντηση", "already_decided": "έχει ήδη αποφασιστεί ή λήξει",
            "unknown_id": "άγνωστο εκκρεμές", "rate_limited": "πολλά αιτήματα σε ένα λεπτό"}
REASON_RE = re.compile(r"^[a-z_:]{1,40}$")


def confirm_open() -> bool:
    return bool(st.session_state.get(CONFIRM_KEY))


def confirm_expired() -> bool:
    """The open confirmation is older than `CONFIRM_SECONDS` (one without a time counts as expired)."""
    ask = st.session_state.get(CONFIRM_KEY)
    if not ask:
        return False
    opened = soc.number(ask.get("t"))
    return opened is None or time.time() - opened > CONFIRM_SECONDS


def close_confirm(notice: str) -> None:
    """Close the confirmation without a request; the page shows `notice` on its next run."""
    st.session_state.pop(CONFIRM_KEY, None)
    st.session_state[NOTICE_KEY] = notice


def _ask(action: str, text: str, pending_id: int | None = None, ip: str | None = None) -> None:
    """Open the confirmation; `frame.finish` draws it at the end of this run and of every run until it closes."""
    st.session_state[CONFIRM_KEY] = {"action": action, "text": text, "pending_id": pending_id, "ip": ip,
                                     "t": time.time()}
    touch()


def _dismissed() -> None:
    st.session_state.pop(CONFIRM_KEY, None)


@st.dialog("Επιβεβαίωση", on_dismiss=_dismissed)
def _confirm(ctx: Context) -> None:
    ask = st.session_state.get(CONFIRM_KEY)
    if not ask:
        return
    st.text(ask["text"])  # composed from validated fields only
    opened = soc.number(ask.get("t"))
    if opened is not None:
        st.caption(f"Ισχύει ως {soc.clock(opened + CONFIRM_SECONDS)} UTC· μετά κλείνει χωρίς αίτημα.")
    yes, no = st.columns(2)
    if yes.button("Ναι", type="primary", width="stretch", key=f"yes-{ask['action']}"):
        user = session_user()  # the idle check of spec T6 here too: this click reruns the dialog alone
        if ctx.console is None or user is None:
            close_confirm(NO_USER_NOTICE)
            st.rerun()
        if confirm_expired():
            close_confirm(EXPIRED_NOTICE)
            st.rerun()
        try:
            ctx.console.send(ask["action"], user, pending_id=ask["pending_id"], ip=ask["ip"])
        except (OSError, ValueError) as exc:
            st.error(f"Το αίτημα δεν γράφτηκε: {type(exc).__name__}")
            return
        st.session_state.pop(CONFIRM_KEY, None)
        st.session_state[SENT_KEY] = {"action": ask["action"], "pending_id": ask["pending_id"], "ip": ask["ip"],
                                      "user": user, "t": time.time(), "text": ask["text"]}
        touch()
        st.toast("Το αίτημα στάλθηκε στον detector· η απάντηση φαίνεται εδώ και στο Ημερολόγιο.", icon=":material/send:")
        st.rerun()
    if no.button("Όχι", width="stretch", key=f"no-{ask['action']}"):
        st.session_state.pop(CONFIRM_KEY, None)
        st.rerun()


def show_confirm(ctx: Context) -> None:
    if confirm_open():
        _confirm(ctx)


def _answer(ctx: Context, sent: dict) -> dict | None:
    """The detector's audit line for the last request: same action, target and user, written after it."""
    for line in ctx.console.audit_lines() if ctx.console is not None else []:
        t = soc.number(line.get("t"))
        if t is None or t < sent["t"] - 1.0 or line.get("action") != sent["action"] or line.get("user") != sent["user"]:
            continue
        if sent["action"] == "unblock" and line.get("ip") == sent["ip"]:
            return line
        if sent["action"] != "unblock" and line.get("id") == sent["pending_id"]:
            return line
    return None


def request_outcome(ctx: Context) -> None:
    """What happened to the last request of this session (spec D9, D11): waiting, carried out or refused."""
    sent = st.session_state.get(SENT_KEY)
    if not sent or ctx.console is None:
        return
    what = sent["text"].rstrip(";")
    line = _answer(ctx, sent)
    if line is None:
        st.info(f"{what}: στάλθηκε, περιμένει τον detector.", icon=":material/hourglass_top:")
        return
    result, reason = line.get("result"), line.get("reason")
    if result in RESULTS:
        st.success(f"{what}: {RESULTS[result]}.", icon=":material/check_circle:")
        return
    why = REFUSALS.get(reason) or (reason if isinstance(reason, str) and REASON_RE.match(reason) else "χωρίς λόγο")
    st.error(f"{what}: ο detector το αρνήθηκε ({why}).", icon=":material/block:")


def can_act(ctx: Context) -> bool:
    return ctx.live and ctx.console is not None and ctx.user is not None


def pending_card(ctx: Context, index: int, pending: dict) -> None:
    fields = _pending_fields(pending)
    if fields is None:
        return
    left = "" if fields["expires"] is None else f" · λήγει σε {soc.mmss(fields['expires'] - ctx.t)}"
    zone = f"{fields['route'] or '?'} · {fields['zone']}" if fields["zone"] else (fields["route"] or "?")
    ttl = soc.number((ctx.run.stats or {}).get("block_ttl"))
    for_ttl = f" για {int(ttl)} s" if ttl else ""

    def buttons() -> None:
        if not can_act(ctx):
            pages = st.session_state.get("pages") or {}
            if ctx.live and ctx.console is not None and pages.get("response") is not None:
                # --console is on but this session has no operator (another tab, or the 10' idle logout; B3, 04/11)
                st.page_link(pages["response"], label="Έγκριση / απόρριψη → Απόκριση", icon=":material/gavel:")
            else:
                st.caption("Έγκριση / απόρριψη: μόνο live με --console, στη σελίδα Απόκριση.")
            return
        with st.container(horizontal=True, gap="small", key=f"pendbtn-{index}"):
            if st.button("Έγκριση block", key=f"approve-{fields['id']}", type="primary", width="stretch"):
                _ask("approve", f"Μπλοκάρισμα {fields['ip']}{for_ttl}; (εκκρεμές #{fields['id']})",
                     pending_id=fields["id"])
            if st.button("Απόρριψη (ψευδής)", key=f"reject-{fields['id']}", width="stretch"):
                silence = soc.number((ctx.state or {}).get("silence"))
                _ask("reject", soc.reject_text(fields["id"], fields["ip"], silence), pending_id=fields["id"])

    ui.alert_card(index, soc.severity(fields["route"]), fields["attack_type"], soc.MITRE.get(fields["attack_type"]),
                  "Εκκρεμεί", "pending", fields["ip"], soc.ROLES.get(fields["ip"], ""),
                  soc.clock(fields["created"]) if fields["created"] else "—", zone, True,
                  f"Μόνο το LLM · εκκρεμές #{fields['id']}{left}", actions=buttons, verdict=False)
    if fields["reason"]:
        with st.expander("Αιτιολόγηση του LLM (μη έμπιστο κείμενο)"):
            st.text(fields["reason"])


def unblock_button(ctx: Context, ip: str) -> None:
    if not can_act(ctx):
        return
    if st.button("Unblock", key=f"unblock-{ip}", icon=":material/lock_open:"):
        _ask("unblock", f"Άρση του block της {ip};", ip=ip)
