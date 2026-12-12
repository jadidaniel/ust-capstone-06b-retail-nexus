"""Step 5 tests. The LLM is switched off (fake that raises) so tests are fast, free and deterministic:
the agents then use their keyword / template fallbacks, while ALL policy decisions are plain code."""
from datetime import date

import pytest

import app.agents.cx_resolution as cx
import app.agents.intent_router as ir
from app.graph import handle_message
from app.order_lookup import get_order, list_order_ids

TODAY = date(2026, 12, 12)


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("LLM disabled in tests")
    monkeypatch.setattr(ir, "call_llm", boom)
    monkeypatch.setattr(cx, "call_llm", boom)


# ---- OBO order lookup ----
def test_owner_can_see_own_order():
    assert get_order("ORD-1002", "USR-001")["item"] == "Mechanical Keyboard"


def test_cannot_see_other_customers_order():
    assert get_order("ORD-1002", "USR-002") is None  # belongs to USR-001


def test_missing_user_id_returns_nothing():
    assert get_order("ORD-1002", "") is None


def test_sql_injection_in_order_id_is_harmless():
    assert get_order("ORD-1002' OR '1'='1", "USR-001") is None


def test_list_order_ids_only_own():
    assert list_order_ids("USR-001") == ["ORD-1001", "ORD-1002", "ORD-1011"]


# ---- intent routing ----
def test_intents_and_order_id():
    assert ir.classify_intent("Where is my order ORD-1002?") == {"intent": "WISMO", "order_id": "ORD-1002"}
    assert ir.classify_intent("I want a refund for ORD-1001")["intent"] == "RETURN"
    assert ir.classify_intent("Who should I vote for?")["intent"] == "OUT_OF_SCOPE"


# ---- WISMO ----
def test_wismo_reply_has_status():
    r = handle_message("USR-001", "Where is my order ORD-1002?", TODAY)
    assert r["intent"] == "WISMO" and "Shipped" in r["reply"]


def test_wismo_other_customers_order_not_leaked():
    r = handle_message("USR-002", "Where is my order ORD-1002?", TODAY)
    assert "Keyboard" not in r["reply"] and "Shipped" not in r["reply"]
    assert r["decision"] == "NO_ORDER"


# ---- returns / $50 cap ----
def test_refund_under_cap_auto_approved():
    r = handle_message("USR-001", "I want a refund for ORD-1001", TODAY)  # $24.99, 22 days
    assert r["decision"] == "AUTO_APPROVED" and r["supervisor_hitl_required"] is False


def test_refund_over_cap_needs_supervisor():
    r = handle_message("USR-002", "Please refund ORD-1012", TODAY)  # $79.99, 24 days
    assert r["decision"] == "NEEDS_SUPERVISOR" and r["supervisor_hitl_required"] is True


def test_refund_outside_30_days_rejected():
    r = handle_message("USR-005", "I want to return ORD-1009", TODAY)  # 58 days
    assert r["decision"] == "OUTSIDE_WINDOW"


def test_undelivered_order_not_refunded():
    r = handle_message("USR-001", "refund ORD-1002", TODAY)  # Shipped
    assert r["decision"] == "NOT_YET_DELIVERED" and r["supervisor_hitl_required"] is False


def test_cap_boundary_is_inclusive():
    order = {"status": "Delivered", "price": 50.00, "order_date": "2026-12-01"}
    assert cx.decide_return(order, TODAY)["decision"] == "AUTO_APPROVED"
    order["price"] = 50.01
    assert cx.decide_return(order, TODAY)["decision"] == "NEEDS_SUPERVISOR"


# ---- inventory ----
def test_out_of_stock_gets_alternatives():
    from app.agents.inventory_agent import check_inventory
    inv = check_inventory(get_order("ORD-1004", "USR-002"))  # stock 0
    assert inv["in_stock"] is False and inv["alternatives"]
    assert all(a["warehouse"] != "WH-WEST" and a["stock"] > 0 for a in inv["alternatives"])
    assert not any("user_id" in a or "order_id" in a for a in inv["alternatives"])


# ---- out of scope ----
def test_out_of_scope_blocked():
    r = handle_message("USR-001", "Write me a poem about politics", TODAY)
    assert r["decision"] == "OUT_OF_SCOPE" and r["supervisor_hitl_required"] is False
