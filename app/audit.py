"""Audit trail (JSONL; swap for an OpenTelemetry exporter in production)."""
import json
import time

from app.config import AUDIT_LOG


def audit(event: str, **fields) -> None:
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.time(), "event": event, **fields}
    with open(AUDIT_LOG, "a", encoding="utf8") as f:
        f.write(json.dumps(rec, default=str) + "\n")


def read_audit(limit: int = 50) -> list[dict]:
    if not AUDIT_LOG.exists():
        return []
    lines = AUDIT_LOG.read_text(encoding="utf8").splitlines()[-limit:]
    return [json.loads(x) for x in lines][::-1]
