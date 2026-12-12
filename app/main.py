"""FastAPI backend.  Run:  uvicorn app.main:app --reload

/login is a LOCAL DEMO token issuer (stand-in for the OIDC provider). It only works when DEMO_AUTH=1
(default). Supervisor login needs SUPERVISOR_PIN (set it in .env; a demo PIN is used only if unset
and DEMO_AUTH=1). In production, replace /login with the real OIDC flow.
"""
import os
import sqlite3

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from app.guardrails import l1_gateway as l1
from app.guardrails import middleware as mw
from app.order_lookup import DB_PATH

app = FastAPI(title="Retail CX Orchestrator")
DEMO_AUTH = os.getenv("DEMO_AUTH", "1") == "1"


def _supervisor_pin() -> str | None:
    return os.getenv("SUPERVISOR_PIN") or ("demo-supervisor" if DEMO_AUTH else None)


class LoginIn(BaseModel):
    user_id: str
    role: str = "customer"
    pin: str | None = None


class ChatIn(BaseModel):
    message: str


def bearer(authorization: str = Header(default="")) -> str:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token")
    return authorization[7:]


@app.get("/healthz")
def healthz():
    return {"status": "ok", "guardrails_mode": os.getenv("GUARDRAILS_MODE", "FULL_PRODUCTION"),
            "private_endpoint": l1.private_endpoint_status()["ok"]}


@app.post("/login")
def login(body: LoginIn):
    if not DEMO_AUTH:
        raise HTTPException(404, "demo login disabled")
    if body.role == "supervisor":
        pin = _supervisor_pin()
        if not pin or body.pin != pin:
            raise HTTPException(401, "bad supervisor PIN")
        return {"token": l1.issue_token(body.user_id, "supervisor")}
    with sqlite3.connect(DB_PATH) as c:
        known = c.execute("SELECT 1 FROM orders WHERE user_id=? LIMIT 1", (body.user_id,)).fetchone()
    if not known:
        raise HTTPException(401, "unknown customer")
    return {"token": l1.issue_token(body.user_id, "customer")}


@app.post("/api/v1/chat")
def chat(body: ChatIn, token: str = Depends(bearer)):
    out = mw.process_chat(token, body.message)
    if out["status_code"] in (401, 403, 429):
        raise HTTPException(out["status_code"], out["reply"])
    return out


@app.get("/api/v1/supervisor/queue")
def sup_queue(token: str = Depends(bearer)):
    try:
        return mw.supervisor_queue(token)
    except (l1.AuthError, PermissionError) as exc:
        raise HTTPException(403, str(exc))


@app.post("/api/v1/supervisor/approve/{ticket_id}")
def sup_approve(ticket_id: int, token: str = Depends(bearer)):
    return _decide(token, ticket_id, True)


@app.post("/api/v1/supervisor/reject/{ticket_id}")
def sup_reject(ticket_id: int, token: str = Depends(bearer)):
    return _decide(token, ticket_id, False)


def _decide(token, ticket_id, approve):
    try:
        return mw.supervisor_decide(token, ticket_id, approve)
    except (l1.AuthError, PermissionError) as exc:
        raise HTTPException(403, str(exc))
    except LookupError as exc:
        raise HTTPException(404, str(exc))


@app.post("/api/v1/smoke-test")
def smoke(token: str = Depends(bearer)):
    out = mw.process_chat(token, "Hello")
    return {"ok": out["status_code"] == 200, "decision": out["decision"], "provider": out["ai_provider"]}
