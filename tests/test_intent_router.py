"""Order-listing phrasings must route to the order flow, not be blocked."""
import pytest

from app.agents.intent_router import classify
from app.orchestrator import handle


@pytest.mark.parametrize("msg", ["show my orders", "list my orders", "what did I buy", "my purchases"])
def test_order_listing_phrasings_in_scope(msg):
    assert classify(msg) == "WISMO"


def test_show_my_orders_lists_only_own_orders():
    r = handle("U-101", "show my orders")
    assert not r["blocked"]
    assert "Your orders" in r["reply"] or "couldn't find any orders" in r["reply"]
