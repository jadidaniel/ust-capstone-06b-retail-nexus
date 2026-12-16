"""CXResolutionAgent: policy-grounded return/refund resolution (decisions are deterministic, never LLM-made)."""
from datetime import date

from app import hitl
from app.agents.order_tools import set_return_status
from app.audit import audit
from app.config import RETURN_WINDOW_DAYS
from app.guardrails.policy import evaluate_refund


def resolve_return(user_id: str, order: dict) -> dict:
    oid, price = order["order_id"], order["price"]
    if order.get("return_status"):
        return {"decision": "already_requested",
                "text": f"A return for order {oid} is already on file (status: {order['return_status']})."}
    if order["status"] != "Delivered":
        return {"decision": "not_eligible",
                "text": f"I'm sorry, order {oid} is {order['status']}, so it can't be returned yet. "
                        "Once it's delivered you'll have 30 days to return it."}
    days = (date.today() - date.fromisoformat(order["delivered_on"])).days
    if days > RETURN_WINDOW_DAYS:
        return {"decision": "not_eligible",
                "text": f"I'm sorry, order {oid} was delivered {days} days ago, outside our "
                        f"{RETURN_WINDOW_DAYS}-day return window."}
    d = evaluate_refund(price, supervisor_hitl=False)
    if d.allow:
        set_return_status(oid, "Return Approved")
        audit("refund_auto_approved", order_id=oid, user_id=user_id, amount=price)
        return {"decision": "auto_approved",
                "text": f"Sorry for the trouble. Your return for {order['item']} ({oid}) is approved and "
                        f"a ${price:.2f} refund has been issued."}
    rid = hitl.create_request(oid, user_id, price)
    set_return_status(oid, "Return Initiated")
    return {"decision": "pending_supervisor", "hitl_id": rid,
            "text": f"Sorry for the trouble. Your return for {order['item']} ({oid}) is eligible, but "
                    f"refunds over $50 need supervisor approval. I've sent request #{rid} for review; "
                    "you'll hear back soon."}


def stock_reply(order: dict, r: dict) -> str:
    """Turn InventoryAgent facts into a customer reply. Offers only; never confirms a swap or credit."""
    item, k = order["item"], r["kind"]
    if k == "LOCAL":
        return f"{item} is in stock: {r['qty']} units at {r['warehouse']}, arriving in about {r['lead_days']} days."
    if k == "OTHER_WH":
        return (f"{item} is out of stock at our closest warehouse ({r['nearest']}), but {r['warehouse']} has "
                f"{r['qty']} units. We can ship from there; it may take about {r['extra_days']} days longer "
                f"(around {r['lead_days']} days in total). Would you like that?")
    if k == "SUBSTITUTE":
        d = r["price_delta"]
        if d > 0:
            money = f"It costs ${d:.2f} more than your item."
        elif d < 0:
            money = (f"It costs ${-d:.2f} less than your item; the difference would be credited."
                     if evaluate_refund(-d, supervisor_hitl=False).allow else
                     f"It costs ${-d:.2f} less than your item; a credit above $50 needs supervisor approval.")
        else:
            money = "It costs the same as your item."
        return (f"{item} is out of stock at all warehouses. A similar option is {r['alt_item']} "
                f"({r['reason']}), in stock at {r['warehouse']} and arriving in about {r['lead_days']} days. "
                f"{money} Would you like it instead?")
    return (f"{item} is currently out of stock at all warehouses and we have no close alternative. "
            "We'll notify you when it's restocked; you can also ask about a return.")
