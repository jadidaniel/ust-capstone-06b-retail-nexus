"""Wire the orchestrator: keys, guardrail config, ReBAC grants, policy text."""
from __future__ import annotations

import logging
import os
import secrets
from datetime import date
from pathlib import Path
from typing import Callable

from app.db import OrderStore
from app.guardrails.middleware import GuardrailConfig, GuardrailPipeline, RelationStore, hash_api_key
from app.hitl import HITLQueue
from app.orchestrator import POLICY_DOC_ID, Orchestrator

log = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[1]


def build_orchestrator(
    db_path: str | None = None,
    hitl_path: str | None = None,
    llm_call: Callable[..., object] | None = None,
    today: Callable[[], date] = date.today,
    rate_limit_per_min: int = 30,
) -> Orchestrator:
    obo_key = os.getenv("OBO_SIGNING_KEY")
    if not obo_key:
        log.warning("OBO_SIGNING_KEY not set; using a random per-process key")
    service_key = os.getenv("GATEWAY_API_KEY") or secrets.token_urlsafe(32)

    cfg = GuardrailConfig(
        obo_signing_key=(obo_key or secrets.token_hex(32)).encode(),
        valid_api_key_hashes={hash_api_key(service_key)},
        rate_limit_per_min=rate_limit_per_min,
        audit_path=os.getenv("AUDIT_LOG_PATH") or None,
    )

    store = OrderStore(db_path)
    rebac = RelationStore()
    users = set()
    for user_id, order_id in store.all_ownerships():
        rebac.add(f"user:{user_id}", "owner", f"doc:{order_id}")
        users.add(user_id)
    for u in users:
        rebac.add(f"user:{u}", "member_of", "team:customers")
    rebac.add("team:customers", "viewer", f"doc:{POLICY_DOC_ID}")

    policy_file = ROOT / "data" / "policies" / "return_policy.md"
    policy_text = policy_file.read_text(encoding="utf-8") if policy_file.exists() else ""

    return Orchestrator(
        store,
        GuardrailPipeline(cfg, rebac=rebac),
        HITLQueue(hitl_path or os.getenv("HITL_DB_PATH") or None),
        service_key,
        llm_call=llm_call,
        today=today,
        policy_text=policy_text,
    )
