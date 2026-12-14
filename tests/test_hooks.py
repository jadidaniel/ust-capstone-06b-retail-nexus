"""Claude Code hook scripts: refund cap (PreToolUse) and PII scan (PostToolUse)."""
import json
import subprocess
import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parents[1] / ".claude" / "hooks"


def run(script, payload):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run([sys.executable, str(HOOKS / script)], input=raw, capture_output=True, text=True)


def test_refund_at_or_under_cap_allowed():
    assert run("opa_refund_cap.py", {"tool_input": {"order_id": "ORD-1002", "amount": 50}}).returncode == 0


def test_refund_over_cap_blocked_without_hitl():
    r = run("opa_refund_cap.py", {"tool_input": {"refund_amount": "$229.00"}})
    assert r.returncode == 2 and "supervisor_hitl" in r.stderr


def test_refund_over_cap_allowed_with_hitl():
    assert run("opa_refund_cap.py", {"tool_input": {"amount": 229, "supervisor_hitl": True}}).returncode == 0


def test_non_numeric_amount_and_bad_input_fail_closed():
    assert run("opa_refund_cap.py", {"tool_input": {"amount": "lots"}}).returncode == 2
    assert run("opa_refund_cap.py", "not json").returncode == 2


def test_pii_scan_flags_leak_without_echoing_it():
    r = run("pii_scan.py", {"tool_response": "contact jane.doe@example.com"})
    assert r.returncode == 2 and "EMAIL" in r.stderr and "jane.doe" not in r.stderr


def test_pii_scan_clean_output_passes():
    assert run("pii_scan.py", {"tool_response": "Order ORD-1001 Delivered"}).returncode == 0


def test_settings_json_wires_both_hooks():
    s = json.loads((HOOKS.parent / "settings.json").read_text())
    assert "PreToolUse" in s["hooks"] and "PostToolUse" in s["hooks"]
