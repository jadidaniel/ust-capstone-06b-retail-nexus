"""PreToolUse hook: refund/credit/discount cap (OPA-style policy-as-code, fail closed).

Blocks (exit 2) any tool call whose money amount exceeds $50 unless the call
carries supervisor_hitl=true. Unparseable input is also blocked.
"""
import json
import re
import sys

AUTO_LIMIT = 50.0
MONEY_KEY = re.compile(r"amount|refund|credit|discount|total|price", re.I)


def money_values(obj, key=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from money_values(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from money_values(v, key)
    elif MONEY_KEY.search(key):
        try:
            yield float(str(obj).replace("$", "").replace(",", ""))
        except ValueError:
            yield float("inf")  # non-numeric amount on a money field -> treat as over cap


def has_hitl(obj):
    if isinstance(obj, dict):
        return obj.get("supervisor_hitl") is True or any(has_hitl(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_hitl(v) for v in obj)
    return False


def main() -> int:
    try:
        args = json.load(sys.stdin).get("tool_input", {})
    except Exception:
        print("Blocked: could not parse tool input (fail closed).", file=sys.stderr)
        return 2
    if any(v > AUTO_LIMIT for v in money_values(args)) and not has_hitl(args):
        print(
            f"Blocked by refund-cap policy: amounts over ${AUTO_LIMIT:.0f} require "
            "supervisor_hitl=true (Supervisor approval).",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
