"""Order lookup scoped to the logged-in customer (OBO user_id).

Rule (CLAUDE.md): users can ONLY view their own orders. get_order() requires
the customer's user_id and returns None when the order does not exist OR
belongs to someone else (same answer for both, so nothing is leaked).
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "retail_orders.db"

_COLUMNS = "order_id, user_id, item, price, status, warehouse, warehouse_stock, order_date"


def _connect(db_path=None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_order(order_id: str, user_id: str, db_path=None) -> dict | None:
    """Return the order only if it belongs to user_id, else None."""
    if not user_id:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            f"SELECT {_COLUMNS} FROM orders WHERE order_id = ? AND user_id = ?",
            (order_id.upper(), user_id),
        ).fetchone()
    return dict(row) if row else None


def list_order_ids(user_id: str, db_path=None) -> list[str]:
    """Order IDs owned by user_id (used to help a customer who forgot the ID)."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT order_id FROM orders WHERE user_id = ? ORDER BY order_id", (user_id,)
        ).fetchall()
    return [r["order_id"] for r in rows]


def find_in_stock_alternatives(order: dict, limit: int = 3, db_path=None) -> list[dict]:
    """In-stock products in OTHER warehouses, closest in price to the order.

    Returns catalogue info only (item, price, warehouse, stock) - never
    another customer's user_id or order_id.
    """
    with _connect(db_path) as conn:
        rows = conn.execute(
            """SELECT item, price, warehouse, warehouse_stock AS stock
               FROM orders
               WHERE warehouse_stock > 0 AND warehouse != ? AND order_id != ?
               ORDER BY ABS(price - ?) LIMIT ?""",
            (order["warehouse"], order["order_id"], order["price"], limit),
        ).fetchall()
    return [dict(r) for r in rows]
