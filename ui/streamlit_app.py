"""Retail CX Orchestrator UI: customer chat + supervisor HITL approvals.

Run from the repo root:   streamlit run ui/streamlit_app.py
(Local demo sign-in; production uses the OIDC provider.)
"""
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from app.guardrails import l1_gateway as l1  # noqa: E402
from app.guardrails import middleware as mw  # noqa: E402
from app.order_lookup import DB_PATH, list_order_ids  # noqa: E402

st.set_page_config(page_title="Retail CX Orchestrator", page_icon="🛒")
DEMO_AUTH = os.getenv("DEMO_AUTH", "1") == "1"
SUP_PIN = os.getenv("SUPERVISOR_PIN") or ("demo-supervisor" if DEMO_AUTH else None)


def customers() -> list[str]:
    with sqlite3.connect(DB_PATH) as c:
        return [r[0] for r in c.execute("SELECT DISTINCT user_id FROM orders ORDER BY 1")]


# ---------------- sign-in ----------------
st.sidebar.title("Sign in (demo)")
role = st.sidebar.radio("I am a", ["Customer", "Supervisor"])
if role == "Customer":
    who = st.sidebar.selectbox("Customer account", customers())
    if st.sidebar.button("Sign in"):
        st.session_state.update(token=l1.issue_token(who, "customer"), who=who, role="customer", chat=[])
else:
    sup_id = st.sidebar.text_input("Supervisor ID", "SUP-001")
    pin = st.sidebar.text_input("Supervisor PIN", type="password")
    if st.sidebar.button("Sign in"):
        if SUP_PIN and pin == SUP_PIN:
            st.session_state.update(token=l1.issue_token(sup_id, "supervisor"), who=sup_id, role="supervisor")
        else:
            st.sidebar.error("Wrong PIN")

if "token" not in st.session_state:
    st.title("🛒 Retail CX Orchestrator")
    st.info("Sign in from the sidebar to start.")
    st.stop()

st.sidebar.success(f"Signed in as {st.session_state['who']} ({st.session_state['role']})")
if st.sidebar.button("Sign out"):
    st.session_state.clear()
    st.rerun()

# ---------------- customer chat ----------------
if st.session_state["role"] == "customer":
    st.title("🛒 Chat with Customer Care")
    st.caption("Your orders: " + ", ".join(list_order_ids(st.session_state["who"])))
    for m in st.session_state["chat"]:
        with st.chat_message(m["role"]):
            st.markdown(m["text"])
            if m.get("meta"):
                st.caption(m["meta"])
    if prompt := st.chat_input("e.g. Where is my order ORD-1002?"):
        st.session_state["chat"].append({"role": "user", "text": prompt})
        with st.spinner("Checking..."):
            out = mw.process_chat(st.session_state["token"], prompt)
        meta = f"🤖 {out['ai_label']}  |  decision: {out['decision']}"
        if out.get("ticket_id"):
            meta += f"  |  ticket #{out['ticket_id']}"
        st.session_state["chat"].append({"role": "assistant", "text": out["reply"], "meta": meta})
        st.rerun()

# ---------------- supervisor HITL ----------------
else:
    st.title("🧑‍💼 Supervisor approvals (refunds over $50)")
    pending = mw.supervisor_queue(st.session_state["token"])
    if not pending:
        st.success("No pending refund requests.")
    for t in pending:
        with st.container(border=True):
            st.markdown(f"**Ticket #{t['id']}** — customer `{t['user_id']}`, order `{t['order_id']}`, "
                        f"amount **${t['amount']:.2f}**")
            st.caption(t["reason"])
            c1, c2, _ = st.columns([1, 1, 4])
            if c1.button("Approve", key=f"a{t['id']}"):
                mw.supervisor_decide(st.session_state["token"], t["id"], True)
                st.rerun()
            if c2.button("Reject", key=f"r{t['id']}"):
                mw.supervisor_decide(st.session_state["token"], t["id"], False)
                st.rerun()
