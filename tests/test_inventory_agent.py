"""InventoryAgent: nearest warehouse -> other warehouse -> substitute -> none."""
from app.agents import inventory_agent
from app.agents.order_tools import get_order
from app.orchestrator import handle


def _check(uid, oid):
    return inventory_agent.check(get_order(uid, oid))


def test_local_nearest_has_stock():
    r = _check("U-101", "ORD-1001")  # mouse, WH-East 40
    assert r["kind"] == "LOCAL" and r["warehouse"] == "WH-East" and r["extra_days"] == 0


def test_other_warehouse_is_nearest_with_stock_and_slower():
    r = _check("U-102", "ORD-1005")  # keyboard: East 0, South 15
    assert r["kind"] == "OTHER_WH" and r["warehouse"] == "WH-South" and r["extra_days"] == 2


def test_substitute_when_no_warehouse_has_it():
    r = _check("U-103", "ORD-1009")  # lamp out everywhere -> LED lamp
    assert r["kind"] == "SUBSTITUTE" and r["alt_sku"] == "SKU-LAMP2" and r["price_delta"] == 2.0


def test_none_when_nothing_available():
    assert _check("U-105", "ORD-1014")["kind"] == "NONE"  # tablet sleeve


def test_replies_via_orchestrator():
    assert "longer" in handle("U-102", "is ORD-1005 in stock?")["reply"]
    assert "Desk Lamp LED" in handle("U-103", "is ORD-1009 in stock?")["reply"]
    assert "no close alternative" in handle("U-105", "is ORD-1014 in stock?")["reply"]


def test_substitute_never_auto_confirms_or_discounts():
    reply = handle("U-103", "is ORD-1009 in stock?")["reply"]
    assert "Would you like" in reply and "refund" not in reply.lower()


def test_obo_other_users_order_not_visible():
    r = handle("U-101", "is ORD-1009 in stock?")  # belongs to U-103
    assert "couldn't find" in r["reply"]
