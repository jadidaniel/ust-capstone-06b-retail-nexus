"""FastAPI service. Run: uvicorn app.main:app --reload"""
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from app import hitl
from app.audit import read_audit
from app.orchestrator import handle

app = FastAPI(title="Retail CX Orchestrator")


class ChatIn(BaseModel):
    message: str


class DecideIn(BaseModel):
    approve: bool
    supervisor: str


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/api/v1/chat")
def chat(body: ChatIn, x_user_id: str = Header(default="")):
    # In production x_user_id comes from a verified OIDC token (OBO), not a client header.
    return handle(x_user_id, body.message)


@app.get("/api/v1/hitl")
def hitl_list(status: str | None = None):
    return hitl.list_requests(status)


@app.post("/api/v1/hitl/{request_id}/decide")
def hitl_decide(request_id: int, body: DecideIn):
    try:
        return hitl.decide(request_id, body.approve, body.supervisor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/v1/audit")
def audit_log(limit: int = 50):
    return read_audit(limit)
