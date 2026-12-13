"""The order's return_status must follow the return lifecycle."""
from app import hitl
from app.agents.order_tools import get_order
from app.orchestrator import handle


def _rs(uid, oid):
    return get_order(uid, oid)["return_status"]


def test_auto_approved_sets_status():
    assert _rs("U-101", "ORD-1001") is None
    handle("U-101", "return ORD-1001")
    assert _rs("U-101", "ORD-1001") == "Return Approved"
    assert get_order("U-101", "ORD-1001")["status"] == "Returned"


def test_over_cap_initiated_then_supervisor_approves():
    handle("U-101", "refund ORD-1003")
    assert _rs("U-101", "ORD-1003") == "Return Initiated"
    assert get_order("U-101", "ORD-1003")["status"] == "Return Initiated"
    hitl.decide(hitl.list_requests("pending")[0]["id"], True, "sup")
    assert _rs("U-101", "ORD-1003") == "Return Approved"


def test_supervisor_rejects():
    handle("U-101", "refund ORD-1003")
    hitl.decide(hitl.list_requests("pending")[0]["id"], False, "sup")
    assert _rs("U-101", "ORD-1003") == "Return Rejected"
    assert get_order("U-101", "ORD-1003")["status"] == "Delivered"


def test_duplicate_return_blocked():
    handle("U-101", "return ORD-1001")
    r = handle("U-101", "return ORD-1001")
    assert r["decision"] == "already_requested"


def test_status_visible_to_customer_only_for_own_order():
    handle("U-101", "return ORD-1001")
    assert "ORD-1001: Wireless Mouse (Returned)" in handle("U-101", "show my orders")["reply"]
    assert "Returned" not in handle("U-102", "show my orders")["reply"]
