"""FastAPI service. Identity comes ONLY from a verified bearer token (OBO), never from the body."""
from __future__ import annotations

import os
from dataclasses import asdict
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.auth import Auth
from app.factory import build_orchestrator
from app.orchestrator import Orchestrator


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class DecisionIn(BaseModel):
    approve: bool


def create_app(orchestrator: Orchestrator | None = None, auth: Auth | None = None) -> FastAPI:
    app = FastAPI(title="Retail CX Orchestrator", docs_url=None, redoc_url=None)
    orch = orchestrator or build_orchestrator()
    auth = auth or Auth()

    def current(authorization: str | None = Header(default=None)) -> tuple[str, str]:
        try:
            return auth.verify(authorization)
        except PermissionError:
            raise HTTPException(401, "invalid or missing token") from None

    def supervisor(who: tuple[str, str] = Depends(current)) -> str:
        if who[1] != "supervisor":
            raise HTTPException(403, "supervisor role required")
        return who[0]

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.post("/api/v1/chat")
    def chat(body: ChatIn, who: tuple[str, str] = Depends(current)):
        return asdict(orch.handle(who[0], body.message))

    @app.get("/api/v1/hitl/pending")
    def pending(_: str = Depends(supervisor)):
        return orch.queue.pending()

    @app.post("/api/v1/hitl/{item_id}/decision")
    def decide(item_id: int, body: DecisionIn, sup: str = Depends(supervisor)):
        try:
            return orch.queue.decide(item_id, body.approve, sup)
        except ValueError:
            raise HTTPException(404, "no such pending item") from None

    @app.post("/api/v1/smoke-test")
    def smoke(_: tuple[str, str] = Depends(current)):
        base = urlparse(os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat"))
        try:
            ollama = httpx.get(f"{base.scheme}://{base.netloc}/api/tags", timeout=3).status_code == 200
        except httpx.HTTPError:
            ollama = False
        try:
            orch.store.catalogue()
            db_ok = True
        except Exception:  # noqa: BLE001
            db_ok = False
        return {"claude_configured": bool(os.getenv("ANTHROPIC_API_KEY")), "ollama_reachable": ollama, "db_ok": db_ok}

    return app


app = create_app()
