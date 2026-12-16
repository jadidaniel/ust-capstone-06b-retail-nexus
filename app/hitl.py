"""Supervisor HITL queue for refunds above the auto cap."""
import sqlite3
import time

from app.agents.order_tools import set_return_status
from app.audit import audit
from app.config import HITL_DB


def _con():
    HITL_DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(HITL_DB)
    con.row_factory = sqlite3.Row
    con.execute(
        "CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT, user_id TEXT,"
        " amount REAL, status TEXT, created REAL, decided_by TEXT)"
    )
    return con


def create_request(order_id: str, user_id: str, amount: float) -> int:
    with _con() as con:
        row = con.execute(
            "SELECT id FROM requests WHERE order_id=? AND status='pending'", (order_id,)
        ).fetchone()
        if row:
            return row["id"]
        cur = con.execute(
            "INSERT INTO requests(order_id,user_id,amount,status,created) VALUES(?,?,?,?,?)",
            (order_id, user_id, amount, "pending", time.time()),
        )
        audit("hitl_created", request_id=cur.lastrowid, order_id=order_id, amount=amount)
        return cur.lastrowid


def list_requests(status: str | None = None) -> list[dict]:
    with _con() as con:
        q = "SELECT * FROM requests" + (" WHERE status=?" if status else "") + " ORDER BY id DESC"
        return [dict(r) for r in con.execute(q, (status,) if status else ())]


def decide(request_id: int, approve: bool, supervisor: str) -> dict:
    """Only a supervisor action (this function) can mark a >$50 refund approved."""
    with _con() as con:
        row = con.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if not row or row["status"] != "pending":
            raise ValueError("request not pending")
        status = "approved" if approve else "rejected"
        con.execute("UPDATE requests SET status=?, decided_by=? WHERE id=?", (status, supervisor, request_id))
        set_return_status(row["order_id"], "Return Approved" if approve else "Return Rejected")
        audit("hitl_decided", request_id=request_id, status=status, supervisor=supervisor)
        return {**dict(row), "status": status, "decided_by": supervisor}
