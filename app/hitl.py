"""Supervisor HITL queue + idempotent refund ledger (stdlib sqlite3)."""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "data" / "hitl_queue.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hitl_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT NOT NULL, user_id TEXT NOT NULL,
  amount TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  decided_by TEXT, created_at TEXT NOT NULL, decided_at TEXT);
CREATE TABLE IF NOT EXISTS refunds (
  order_id TEXT PRIMARY KEY, amount TEXT NOT NULL, approved_by TEXT NOT NULL, created_at TEXT NOT NULL);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class HITLQueue:
    def __init__(self, path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path or DEFAULT_PATH), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    # ---- queue ------------------------------------------------------------
    def submit(self, order_id: str, user_id: str, amount: Decimal, reason: str) -> int:
        """Queue a refund for Supervisor review (one pending entry per order)."""
        with self._lock:
            row = self._db.execute(
                "SELECT id FROM hitl_queue WHERE order_id=? AND status='pending'", (order_id,)
            ).fetchone()
            if row:
                return row["id"]
            cur = self._db.execute(
                "INSERT INTO hitl_queue(order_id,user_id,amount,reason,created_at) VALUES (?,?,?,?,?)",
                (order_id, user_id, str(amount), reason, _now()),
            )
            self._db.commit()
            return cur.lastrowid

    def pending(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM hitl_queue WHERE status='pending' ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def decide(self, queue_id: int, approve: bool, supervisor: str) -> dict:
        """Approve (issues the refund) or reject a pending item. Only pending items can be decided."""
        with self._lock:
            row = self._db.execute("SELECT * FROM hitl_queue WHERE id=?", (queue_id,)).fetchone()
            if row is None or row["status"] != "pending":
                raise ValueError("no such pending item")
            status = "approved" if approve else "rejected"
            self._db.execute(
                "UPDATE hitl_queue SET status=?, decided_by=?, decided_at=? WHERE id=?",
                (status, supervisor, _now(), queue_id),
            )
            if approve:
                self._db.execute(
                    "INSERT OR IGNORE INTO refunds(order_id,amount,approved_by,created_at) VALUES (?,?,?,?)",
                    (row["order_id"], row["amount"], supervisor, _now()),
                )
            self._db.commit()
            return {**dict(row), "status": status, "decided_by": supervisor}

    # ---- refund ledger -----------------------------------------------------
    def issue_refund(self, order_id: str, amount: Decimal, approved_by: str) -> bool:
        """Record a refund once per order. Returns False if already refunded."""
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO refunds(order_id,amount,approved_by,created_at) VALUES (?,?,?,?)",
                (order_id, str(amount), approved_by, _now()),
            )
            self._db.commit()
            return cur.rowcount == 1

    def refunds(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM refunds ORDER BY created_at").fetchall()]
