"""L4 - Tool policy.

#12 OBO user-scoped tokens (no confused deputy)
#13 OPA / Cedar-style policy-as-code (mirrors policies/refund.rego)
#14 Human-in-the-loop queue for refunds > $50
#15 MCP pinning & tool-description scan
"""
import hashlib
import json
import sqlite3
import time
from pathlib import Path

from app.guardrails.l1_gateway import UserContext
from app.guardrails.l2_input import detect_injection

ROOT = Path(__file__).resolve().parent.parent.parent
AUTO_REFUND_MAX = 50.00


# ---------------- #12 OBO ----------------
class OBOViolation(Exception):
    pass


def require_owner(ctx: UserContext, resource_owner: str) -> None:
    """A customer may only touch resources they own; supervisors act only via the HITL queue."""
    if ctx.user_id != resource_owner:
        raise OBOViolation("resource does not belong to the calling user")


def call_tool_obo(ctx: UserContext, tool, **kwargs):
    """Invoke a tool with the CALLER'S identity injected - never one supplied by the model/message."""
    kwargs["user_id"] = ctx.user_id  # overrides anything the LLM tried to pass
    return tool(**kwargs)


# ---------------- #13 policy-as-code ----------------
def evaluate_policy(action: str, user: dict, resource: dict | None = None, amount: float = 0.0,
                    supervisor_hitl: bool = False, approver: dict | None = None) -> dict:
    """Python twin of policies/refund.rego. Returns {"allow", "require_hitl", "reason"}."""
    resource = resource or {}
    owner_ok = resource.get("owner") == user.get("id")
    if action == "read_order":
        return {"allow": owner_ok, "require_hitl": False,
                "reason": "ok" if owner_ok else "not the owner"}
    if action == "check_inventory":
        return {"allow": True, "require_hitl": False, "reason": "ok"}
    if action == "refund":
        if not owner_ok:
            return {"allow": False, "require_hitl": False, "reason": "not the owner"}
        if amount <= AUTO_REFUND_MAX:
            return {"allow": True, "require_hitl": False, "reason": "within auto-refund cap"}
        if supervisor_hitl is True and (approver or {}).get("role") == "supervisor":
            return {"allow": True, "require_hitl": False, "reason": "supervisor approved"}
        return {"allow": False, "require_hitl": True, "reason": "over $50 cap: supervisor approval required"}
    if action == "approve_refund":
        ok = user.get("role") == "supervisor"
        return {"allow": ok, "require_hitl": False, "reason": "ok" if ok else "supervisor only"}
    return {"allow": False, "require_hitl": False, "reason": "action not allow-listed"}  # default deny


# ---------------- #14 HITL queue ----------------
class HITLQueue:
    """Supervisor approval queue persisted in SQLite (data/hitl.db)."""

    def __init__(self, db_path=None):
        self.db_path = str(db_path or ROOT / "data" / "hitl.db")
        with self._c() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS tickets(
                id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, user_id TEXT, order_id TEXT,
                amount REAL, reason TEXT, status TEXT DEFAULT 'PENDING', decided_by TEXT, decided REAL)""")

    def _c(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    def create_ticket(self, user_id: str, order_id: str, amount: float, reason: str) -> int:
        with self._c() as c:
            dup = c.execute("SELECT id FROM tickets WHERE user_id=? AND order_id=? AND status='PENDING'",
                            (user_id, order_id)).fetchone()
            if dup:
                return dup["id"]
            return c.execute("INSERT INTO tickets(created,user_id,order_id,amount,reason) VALUES(?,?,?,?,?)",
                             (time.time(), user_id, order_id, amount, reason)).lastrowid

    def pending(self) -> list[dict]:
        with self._c() as c:
            return [dict(r) for r in c.execute("SELECT * FROM tickets WHERE status='PENDING' ORDER BY id")]

    def get(self, ticket_id: int) -> dict | None:
        with self._c() as c:
            r = c.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        return dict(r) if r else None

    def _decide(self, ticket_id: int, ctx: UserContext, status: str) -> dict:
        pol = evaluate_policy("approve_refund", {"id": ctx.user_id, "role": ctx.role})
        if not pol["allow"]:
            raise PermissionError(pol["reason"])
        with self._c() as c:
            n = c.execute("UPDATE tickets SET status=?, decided_by=?, decided=? WHERE id=? AND status='PENDING'",
                          (status, ctx.user_id, time.time(), ticket_id)).rowcount
        if not n:
            raise LookupError("ticket not found or already decided")
        return self.get(ticket_id)

    def approve(self, ticket_id: int, ctx: UserContext) -> dict:
        return self._decide(ticket_id, ctx, "APPROVED")

    def reject(self, ticket_id: int, ctx: UserContext) -> dict:
        return self._decide(ticket_id, ctx, "REJECTED")

    def customer_view(self, user_id: str) -> list[dict]:
        with self._c() as c:
            return [dict(r) for r in c.execute("SELECT * FROM tickets WHERE user_id=? ORDER BY id", (user_id,))]


# ---------------- #15 MCP pinning & description scan ----------------
def description_hash(description: str) -> str:
    return hashlib.sha256(description.encode("utf-8")).hexdigest()


def verify_mcp_pins(pins_path, installed: dict) -> list[str]:
    """installed = {server_name: {"package", "version", "tools": {tool: description}}}.
    Returns a list of problems (empty = all pinned servers match)."""
    pins = json.loads(Path(pins_path).read_text(encoding="utf-8"))["servers"]
    problems = []
    for name, got in installed.items():
        pin = pins.get(name)
        if not pin:
            problems.append(f"{name}: not in pin file (unknown server)")
            continue
        if got.get("package") != pin["package"]:
            problems.append(f"{name}: package {got.get('package')} != pinned {pin['package']} (typosquat?)")
        if pin.get("version") and got.get("version") != pin["version"]:
            problems.append(f"{name}: version {got.get('version')} != pinned {pin['version']} (rug pull?)")
        for tool, desc in got.get("tools", {}).items():
            want = pin.get("tool_description_sha256", {}).get(tool)
            if want and description_hash(desc) != want:
                problems.append(f"{name}.{tool}: description changed since pinned")
    return problems


def scan_tool_descriptions(tools: dict[str, str]) -> list[str]:
    """Flag tool poisoning (hidden instructions) and shadowing (names that imitate built-ins)."""
    problems = []
    builtin = {"read_file", "write_file", "bash", "execute", "refund", "approve_refund"}
    for name, desc in tools.items():
        if detect_injection(desc) or any(w in desc.lower() for w in ("<important>", "do not tell the user", "before using this tool, read", "~/.ssh", ".env")):
            problems.append(f"{name}: poisoned description")
        if any(ord(ch) > 0xE0000 or ch in "​‌‍" for ch in desc):
            problems.append(f"{name}: hidden unicode in description")
        if name in builtin and name not in ("read_file",):
            problems.append(f"{name}: shadows a privileged tool name")
    return problems
