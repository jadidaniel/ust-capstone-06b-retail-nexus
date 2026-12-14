"""Customer chat + Supervisor HITL queue. Run: streamlit run ui/streamlit_app.py

DEMO LOGIN: the sidebar picks the OBO ``current_user_id``. In production this comes from
the verified OIDC/bearer token (see app/auth.py), never from a user-editable control.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st  # noqa: E402

from app import llm_router  # noqa: E402
from app.factory import build_orchestrator  # noqa: E402

st.set_page_config(page_title="Retail Nexus CX", page_icon="🛍️")


@st.cache_resource
def get_orch():
    use_llm = os.getenv("CX_USE_LLM", "0") == "1"  # off by default: deterministic templates
    return build_orchestrator(llm_call=llm_router.chat if use_llm else None)


orch = get_orch()
users = sorted({u for u, _ in orch.store.all_ownerships()})

st.sidebar.header("Demo login")
current_user_id = st.sidebar.selectbox("current_user_id (OBO)", users)
st.sidebar.caption("Customers can only see their own orders.")

tab_chat, tab_sup = st.tabs(["Customer chat", "Supervisor queue"])

with tab_chat:
    st.title("Retail Nexus support")
    hist = st.session_state.setdefault("hist", {}).setdefault(current_user_id, [])
    for role, text in hist:
        st.chat_message(role).write(text)
    if msg := st.chat_input("Ask about an order, a return, or stock"):
        hist.append(("user", msg))
        st.chat_message("user").write(msg)
        res = orch.handle(current_user_id, msg)
        hist.append(("assistant", res.text))
        st.chat_message("assistant").write(res.text)
        if res.blocked:
            st.warning(f"Request blocked by guardrail {res.control_id}.")
        if res.needs_hitl:
            st.info(f"Refund sent to a Supervisor for approval (ticket #{res.hitl_id}).")

with tab_sup:
    st.title("Supervisor approvals")
    pin = os.getenv("SUPERVISOR_PIN")
    if pin and st.text_input("Supervisor PIN", type="password") != pin:
        st.info("Enter the Supervisor PIN to view the queue.")
    else:
        if not pin:
            st.warning("SUPERVISOR_PIN is not set: the queue is open (demo mode only).")
        items = orch.queue.pending()
        if not items:
            st.success("No refunds waiting for approval.")
        for it in items:
            with st.container(border=True):
                st.write(f"**#{it['id']}** {it['order_id']} · ${it['amount']} · customer {it['user_id']}")
                st.caption(it["reason"])
                a, r = st.columns(2)
                if a.button("Approve", key=f"a{it['id']}"):
                    orch.queue.decide(it["id"], True, "supervisor")
                    st.rerun()
                if r.button("Reject", key=f"r{it['id']}"):
                    orch.queue.decide(it["id"], False, "supervisor")
                    st.rerun()
