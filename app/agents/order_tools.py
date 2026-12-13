"""Order tools. OBO: every lookup is scoped by user_id in the SQL itself."""
import sqlite3

from app.config import ORDERS_DB


def _con():
    con = sqlite3.connect(ORDERS_DB)
    con.row_factory = sqlite3.Row
    return con


def get_order(user_id: str, order_id: str) -> dict | None:
    """Returns the order only if it belongs to user_id (never reveals other users' orders)."""
    if not user_id:
        return None
    with _con() as con:
        r = con.execute(
            "SELECT * FROM orders WHERE order_id=? AND user_id=?", (order_id, user_id)
        ).fetchone()
    return dict(r) if r else None


def set_return_status(order_id: str, status: str) -> None:
    """Record the return lifecycle on the order (called only by the return/HITL flows)."""
    # The order's main status follows the return so the orders table shows it.
    main = {"Return Initiated": "Return Initiated", "Return Approved": "Returned", "Return Rejected": "Delivered"}[status]
    with _con() as con:
        con.execute("UPDATE orders SET return_status=?, status=? WHERE order_id=?", (status, main, order_id))


def list_orders(user_id: str) -> list[dict]:
    if not user_id:
        return []
    with _con() as con:
        return [dict(r) for r in con.execute("SELECT * FROM orders WHERE user_id=? ORDER BY order_id", (user_id,))]


def stock_for_sku(sku: str) -> list[dict]:
    with _con() as con:
        return [dict(r) for r in con.execute("SELECT warehouse, qty, lead_days FROM inventory WHERE sku=? ORDER BY lead_days, warehouse", (sku,))]


def substitutes_for(sku: str) -> list[dict]:
    """Curated alternatives for a SKU, best first."""
    with _con() as con:
        return [dict(r) for r in con.execute(
            "SELECT alt_sku, alt_item, alt_price, reason FROM substitutes WHERE sku=? ORDER BY rank", (sku,))]
