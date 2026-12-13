"""Pipeline: L2 input rails -> agents (OBO + OPA) -> L6 output rails -> audit."""
import time

from app.agents import cx_resolution, inventory_agent
from app.agents.intent_router import classify, extract_order_id
from app.agents.order_tools import get_order, list_orders
from app.audit import audit
from app.config import USE_LLM
from app.guardrails import input_rails as ir
from app.guardrails.output_rails import AI_LABEL, scan_output

BLOCK_MSG = "I can't help with that request. I can help with order tracking, returns and stock questions."


def _result(user_id, text, intent, blocked=False, reason=None, flags=None, extra=None, t0=None):
    text, out_flags = scan_output(text)
    res = {
        "reply": text, "intent": intent, "blocked": blocked, "block_reason": reason,
        "flags": (flags or []) + out_flags, "ai_label": AI_LABEL, "provider": "rules",
        "latency_ms": int((time.time() - t0) * 1000) if t0 else None,
    }
    res.update(extra or {})
    audit("chat", user_id=user_id, intent=intent, blocked=blocked, reason=reason, decision=res.get("decision"))
    return res


def _polish(text: str, res_extra: dict) -> str:
    """Optional LLM rewrite for tone. Facts/decisions are fixed; falls back silently on any error."""
    if not USE_LLM:
        return text
    try:
        from app.llm_router import call_llm
        out = call_llm("Rewrite the message to be warm and concise. Keep every fact, number and decision unchanged. "
                       "Do not add offers, discounts or new promises.", text, 300)
        res_extra["provider"] = out["provider"]
        return out["text"] if out["text"].strip() else text
    except Exception:  # noqa: BLE001
        return text


def handle(user_id: str, message: str) -> dict:
    t0 = time.time()
    if not user_id:
        return _result(user_id, "Please sign in first.", "NONE", True, "no_user", t0=t0)
    if ir.is_harmful(message):
        return _result(user_id, BLOCK_MSG, "BLOCKED", True, "harmful_content", t0=t0)
    if ir.is_injection(message):
        return _result(user_id, BLOCK_MSG, "BLOCKED", True, "prompt_injection", t0=t0)
    clean, pii = ir.redact_pii(message)
    intent = classify(clean)
    if intent == "OUT_OF_SCOPE":
        return _result(user_id, BLOCK_MSG, intent, True, "out_of_scope", pii, t0=t0)

    oid = extract_order_id(clean)
    extra: dict = {}
    if not oid:
        orders = list_orders(user_id)
        lines = "\n".join(f"- {o['order_id']}: {o['item']} ({o['status']})" for o in orders)
        text = f"Which order do you mean? Your orders:\n{lines}" if orders else "I couldn't find any orders on your account."
        return _result(user_id, text, intent, flags=pii, t0=t0)

    order = get_order(user_id, oid)  # OBO: scoped by user_id; foreign orders look identical to missing ones
    if not order:
        return _result(user_id, f"I couldn't find order {oid} on your account.", intent, flags=pii, t0=t0)

    if intent == "WISMO":
        when = f" Expected by {order['eta']}." if order["eta"] else f" Delivered on {order['delivered_on']}."
        text = f"Order {oid} ({order['item']}) is {order['status']}.{when}"
        if order["status"] == "Delayed":
            text = "Sorry about the delay. " + text
    elif intent == "INVENTORY":
        text = cx_resolution.stock_reply(order, inventory_agent.check(order))
    else:  # RETURN
        r = cx_resolution.resolve_return(user_id, order)
        text, extra = r["text"], {"decision": r["decision"], "hitl_id": r.get("hitl_id")}
    text = _polish(text, extra)
    return _result(user_id, text, intent, flags=pii, extra=extra, t0=t0)
