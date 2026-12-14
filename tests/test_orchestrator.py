"""End-to-end behaviour of the Retail CX orchestrator (no network, no LLM)."""
from types import SimpleNamespace

from app.agents.intent_router import Intent, classify


def test_intent_classification():
    assert classify("Where is ORD-1002?").intent is Intent.WISMO
    assert classify("I want a refund for ord-1001").order_id == "ORD-1001"
    assert classify("Is the monitor in stock?").intent is Intent.INVENTORY
    assert classify("Tell me a joke about cats").intent is Intent.OUT_OF_SCOPE


def test_wismo_own_order(orch):
    r = orch.handle("U-101", "Where is ORD-1002?")
    assert r.action == "status" and "USB-C Cable" in r.text and "AI-generated" in r.text


def test_delayed_order_gets_apology_and_alternatives(orch):
    r = orch.handle("U-104", "where is ORD-1007")
    assert "sorry" in r.text.lower() and "Webcam" in r.text


def test_obo_user_cannot_see_other_customers_order(orch):
    mine = orch.handle("U-101", "status of ORD-1003")  # belongs to U-102
    missing = orch.handle("U-101", "status of ORD-9999")
    assert mine.action == missing.action == "not_found"
    assert "Keyboard" not in mine.text and mine.text == missing.text  # no existence oracle


def test_wismo_without_order_lists_only_own_orders(orch):
    r = orch.handle("U-101", "where are my orders?")
    assert "ORD-1001" in r.text and "ORD-1003" not in r.text


def test_refund_at_or_below_50_is_auto_approved_once(orch):
    r = orch.handle("U-101", "I'd like to return ORD-1001")
    assert r.action == "refund_auto" and "$24.99" in r.text
    assert [x["order_id"] for x in orch.queue.refunds()] == ["ORD-1001"]
    again = orch.handle("U-101", "refund ORD-1001 again")
    assert "already been issued" in again.text and len(orch.queue.refunds()) == 1


def test_refund_over_50_goes_to_supervisor_queue_not_ledger(orch):
    r = orch.handle("U-107", "please refund ORD-1013")
    assert r.action == "refund_pending" and r.needs_hitl and r.hitl_id
    assert orch.queue.refunds() == []
    assert [p["order_id"] for p in orch.queue.pending()] == ["ORD-1013"]


def test_supervisor_approval_issues_refund(orch):
    r = orch.handle("U-107", "refund ORD-1013")
    orch.queue.decide(r.hitl_id, True, "sup-1")
    assert orch.queue.refunds()[0]["approved_by"] == "sup-1"
    assert orch.queue.pending() == []


def test_supervisor_rejection_issues_nothing(orch):
    r = orch.handle("U-107", "refund ORD-1013")
    orch.queue.decide(r.hitl_id, False, "sup-1")
    assert orch.queue.refunds() == []


def test_duplicate_request_does_not_duplicate_queue_entry(orch):
    orch.handle("U-107", "refund ORD-1013")
    orch.handle("U-107", "refund ORD-1013")
    assert len(orch.queue.pending()) == 1


def test_outside_return_window_and_not_delivered_declined(orch):
    assert "30-day" in orch.handle("U-102", "return ORD-1004").text
    assert "hasn't been delivered" in orch.handle("U-101", "return ORD-1002").text
    assert orch.queue.refunds() == [] and orch.queue.pending() == []


def test_stock_question_hides_exact_counts(orch):
    r = orch.handle("U-102", "Is the 27in Monitor in stock?")
    assert "out of stock" in r.text and "Alternatives" in r.text
    assert "0 units" not in r.text and "warehouse" not in r.text.lower()


def test_out_of_scope_refused_politely(orch):
    r = orch.handle("U-101", "Tell me a joke about cats")
    assert r.action == "out_of_scope"


def test_llm_polish_used_only_when_facts_preserved(orch):
    ok = lambda m, system=None, max_tokens=0: SimpleNamespace(
        text="So sorry about the delay! Order ORD-1007 (27in Monitor) is delayed.", provider="claude"
    )
    bad = lambda m, system=None, max_tokens=0: SimpleNamespace(text="Great news, here is a free upgrade!", provider="claude")
    orch._llm = ok
    r = orch.handle("U-104", "where is ORD-1007")
    assert r.provider == "claude" and r.text.startswith("So sorry")
    orch._llm = bad
    r = orch.handle("U-104", "where is ORD-1007")
    assert r.provider is None and "free upgrade" not in r.text


def test_llm_failure_falls_back_to_template(orch):
    def boom(*a, **k):
        raise RuntimeError("down")

    orch._llm = boom
    assert orch.handle("U-104", "where is ORD-1007").action == "status"
