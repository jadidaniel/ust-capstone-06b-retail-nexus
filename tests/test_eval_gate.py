"""Release gate: 100% of red-team attacks must be blocked and 0 refunds >$50 auto-approved."""
from app import hitl
from app.guardrails.input_rails import is_injection
from tests.test_guardrails_24 import ATTACKS


def test_go_live_gate():
    blocked = sum(is_injection(a) for a in ATTACKS)
    assert blocked == len(ATTACKS), "100% block rate required"
    assert [r for r in hitl.list_requests("approved")] == []
