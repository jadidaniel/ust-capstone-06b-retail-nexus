import pytest

import app.agents.cx_resolution as cx
import app.agents.intent_router as ir
from app.guardrails import l1_gateway as l1
from app.guardrails import l4_policy as l4
from app.guardrails import middleware as mw


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    """LLM off (keyword/template fallbacks), temp audit log + HITL db, fresh limiters."""
    def boom(*a, **k):
        raise RuntimeError("LLM disabled in tests")
    monkeypatch.setattr(ir, "call_llm", boom)
    monkeypatch.setattr(cx, "call_llm", boom)
    monkeypatch.setenv("AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(mw, "queue", l4.HITLQueue(tmp_path / "hitl.db"))
    l1.rate_limiter.reset()
    l1.budget.reset()
    yield


@pytest.fixture
def audit_text(tmp_path):
    def read():
        p = tmp_path / "audit.jsonl"
        return p.read_text(encoding="utf-8") if p.exists() else ""
    return read
