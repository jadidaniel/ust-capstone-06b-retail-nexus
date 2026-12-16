"""PostToolUse hook: warn if a written file contains an obvious secret or card number."""
import json, re, sys

data = json.load(sys.stdin)
ti = data.get("tool_input") or {}
text = (ti.get("content") or ti.get("new_string") or "")
if re.search(r"sk-ant-[A-Za-z0-9_-]{10,}|\b(?:\d[ -]?){15}\d\b", text):
    print("Warning: possible secret/card number written", file=sys.stderr)
    sys.exit(2)
