"""InventoryAgent: find a way to fulfil an item that may be out of stock.

Returns structured facts only (no wording, no policy decisions); CXResolutionAgent turns it into a reply.
Order of preference: nearest warehouse -> another warehouse (slower) -> similar product -> nothing.
"""
from app.agents.order_tools import stock_for_sku, substitutes_for


def check(order: dict) -> dict:
    rows = stock_for_sku(order["sku"])  # sorted nearest first (lead_days)
    nearest = rows[0] if rows else None
    in_stock = [r for r in rows if r["qty"] > 0]

    if in_stock:
        best = in_stock[0]
        extra = best["lead_days"] - nearest["lead_days"]
        if extra <= 0:
            return {"kind": "LOCAL", "warehouse": best["warehouse"], "qty": best["qty"],
                    "lead_days": best["lead_days"], "extra_days": 0}
        return {"kind": "OTHER_WH", "warehouse": best["warehouse"], "qty": best["qty"],
                "lead_days": best["lead_days"], "extra_days": extra, "nearest": nearest["warehouse"]}

    for alt in substitutes_for(order["sku"]):
        alt_stock = [r for r in stock_for_sku(alt["alt_sku"]) if r["qty"] > 0]
        if alt_stock:
            return {"kind": "SUBSTITUTE", "alt_sku": alt["alt_sku"], "alt_item": alt["alt_item"],
                    "reason": alt["reason"], "alt_price": alt["alt_price"],
                    "price_delta": round(alt["alt_price"] - order["price"], 2),
                    "warehouse": alt_stock[0]["warehouse"], "lead_days": alt_stock[0]["lead_days"]}

    return {"kind": "NONE"}
