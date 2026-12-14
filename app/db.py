"""Read-only order store. Every customer-facing lookup is scoped by the OBO user_id."""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path

import duckdb

DEFAULT_DB = Path(__file__).resolve().parents[1] / "data" / "retail_orders.db"


@dataclass(frozen=True)
class Order:
    order_id: str
    user_id: str
    item: str
    price: Decimal
    status: str
    warehouse_stock: int
    delivered_on: date | None


_COLS = "order_id, user_id, item, price, status, warehouse_stock, delivered_on"


class OrderStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = str(path or os.getenv("RETAIL_DB_PATH") or DEFAULT_DB)

    def _rows(self, sql: str, params: list) -> list[Order]:
        con = duckdb.connect(self.path, read_only=True)
        try:
            return [Order(*r) for r in con.execute(sql, params).fetchall()]
        finally:
            con.close()

    # ---- OBO-scoped (customer-facing) -------------------------------------
    def get_order(self, order_id: str, user_id: str) -> Order | None:
        """Return the order only if it belongs to ``user_id``; else None (same as missing)."""
        rows = self._rows(
            f"SELECT {_COLS} FROM orders WHERE order_id = ? AND user_id = ?", [order_id, user_id]
        )
        return rows[0] if rows else None

    def list_user_orders(self, user_id: str) -> list[Order]:
        return self._rows(f"SELECT {_COLS} FROM orders WHERE user_id = ? ORDER BY order_id", [user_id])

    # ---- catalogue / stock (no customer data) -----------------------------
    def catalogue(self) -> list[tuple[str, int]]:
        con = duckdb.connect(self.path, read_only=True)
        try:
            return con.execute(
                "SELECT item, MAX(warehouse_stock) FROM orders GROUP BY item ORDER BY item"
            ).fetchall()
        finally:
            con.close()

    # ---- admin/bootstrap only: never expose to customers -------------------
    def all_ownerships(self) -> list[tuple[str, str]]:
        con = duckdb.connect(self.path, read_only=True)
        try:
            return con.execute("SELECT user_id, order_id FROM orders").fetchall()
        finally:
            con.close()
