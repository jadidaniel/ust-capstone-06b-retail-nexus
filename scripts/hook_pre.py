"""PreToolUse hook: block commands that try to commit secrets or force-approve refunds."""
import json, sys

data = json.load(sys.stdin)
cmd = (data.get("tool_input") or {}).get("command", "")
bad = [".env.prod", "supervisor_hitl=True", "supervisor_hitl = True"]
if any(b in cmd for b in bad):
    print("Blocked by policy hook: secrets / HITL bypass", file=sys.stderr)
    sys.exit(2)
