"""InventoryAgent: check stock for an order's item and suggest alternatives if it is out of stock."""
from app.order_lookup import find_in_stock_alternatives


def check_inventory(order: dict | None) -> dict:
    """Return {"in_stock": bool, "stock": int, "alternatives": [...]} (data only, no LLM)."""
    if not order:
        return {"in_stock": None, "stock": None, "alternatives": []}
    stock = order["warehouse_stock"]
    if stock > 0:
        return {"in_stock": True, "stock": stock, "alternatives": []}
    return {
        "in_stock": False,
        "stock": 0,
        "alternatives": find_in_stock_alternatives(order),
    }
