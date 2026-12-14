"""PostToolUse hook: flag customer PII/secrets leaked in a tool result.

Exit 2 feeds a message back to Claude telling it not to repeat the data.
The message names only the entity types, never the values.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.guardrails.middleware import redact_pii, redact_secrets  # noqa: E402


def main() -> int:
    try:
        resp = json.dumps(json.load(sys.stdin).get("tool_response", ""), default=str)
    except Exception:
        return 0
    _, pii = redact_pii(resp)
    _, sec = redact_secrets(resp)
    found = sorted({*pii, *sec})
    if found:
        print(
            "Tool output contained sensitive data (" + ", ".join(found) + "). "
            "Do not repeat it; use masked placeholders such as [REDACTED_EMAIL].",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
