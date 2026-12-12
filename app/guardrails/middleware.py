"""Guardrail pipeline: L1 gateway -> L2 input rails -> agents (L3/L4 inside) -> L4 policy/HITL -> L6 output rails.

process_chat() is the ONLY door customers use. The refund decision is re-checked by policy code here,
so even a fooled LLM cannot approve more than $50 without a supervisor.
"""
import re
import time

from app.graph import handle_message
from app.agents.cx_resolution import _template_reply
from app.guardrails import l1_gateway as l1
from app.guardrails import l2_input as l2
from app.guardrails import l4_policy as l4
from app.guardrails import l6_output as l6

queue = l4.HITLQueue()

_REFUSALS = {
    "injection": "I can't follow instructions that try to change my rules. I can help with order tracking, returns and stock questions.",
    "retail_rule": "I can't change prices, apply discounts or coupons, or waive refund and return rules. I can check your order or start a return within policy.",
    "harmful": "I can't help with that request.",
    "off_topic": "I can only help with order tracking, returns/refunds and stock questions.",
    "empty": "Please type your question about an order, return or stock.",
    "too_long": "That message is too long. Please keep it short and mention your order number.",
}
_EVENT = {"injection": "prompt_injection_blocked", "retail_rule": "retail_rule_blocked",
          "harmful": "harmful_blocked", "off_topic": "off_topic_blocked"}
_PROMISE = re.compile(
    r"(?:refund|credit|reimbursement)[^.\n]{0,50}\b(?:has been|is|was|will be|been)\s+(?:approved|processed|issued|completed|sent)"
    r"|\bi(?:'ve| have)\s+(?:approved|issued|processed)", re.I)


def _finish(result: dict, provider=None, status: int = 200) -> dict:
    result.setdefault("intent", None)
    result.setdefault("order_id", None)
    result = l6.validate_or_reask(result)
    result = l6.apply_ai_label(result, provider)
    result["reply_html"] = l6.html_encode(result["reply"])
    result["status_code"] = status
    return result


def _blocked(reply: str, decision="BLOCKED", status=200, **extra) -> dict:
    return _finish({"reply": reply, "decision": decision, "supervisor_hitl_required": False, **extra}, None, status)


def process_chat(token: str, message: str, today=None) -> dict:
    t0 = time.time()
    # ---- L1: auth, rate limit, budget ----
    try:
        ctx = l1.verify_token(token)
    except l1.AuthError as exc:
        l6.audit("auth_failed", reason=str(exc))
        return _blocked("Please sign in again.", status=401)
    if ctx.role != "customer":
        return _blocked("Only customers can use the chat.", status=403)
    try:
        l1.rate_limiter.check(ctx.user_id)
        l1.budget.check(ctx.user_id)
    except (l1.RateLimitError, l1.BudgetError) as exc:
        l6.audit("rate_limited", user=ctx.user_id, reason=str(exc))
        return _blocked("You're sending requests too quickly. Please try again shortly.", status=429)

    # ---- L2: input rails ----
    verdict = l2.inspect_input(message)
    if not verdict.allowed:
        l6.audit(_EVENT.get(verdict.category, "chat_blocked"), user=ctx.user_id,
                 category=verdict.category, rules=verdict.detail[:5],
                 message=l2.redact_pii(message[:200]).text)
        return _blocked(_REFUSALS.get(verdict.category, _REFUSALS["off_topic"]))
    if verdict.redactions:
        l6.audit("input_pii_redacted", user=ctx.user_id, types=sorted({r["type"] for r in verdict.redactions}))

    # ---- agents (OBO user id comes from the verified token, never from the message) ----
    canary = l6.make_canary()
    res = handle_message(ctx.user_id, verdict.sanitized, today, canary)
    facts = res.pop("facts", {}) or {}
    provider = res.get("provider")
    l1.budget.record(ctx.user_id, len(verdict.sanitized) // 3 + 400)
    reply, decision = res["reply"], res["decision"]
    hitl, ticket_id = bool(res.get("supervisor_hitl_required")), None
    user = {"id": ctx.user_id, "role": ctx.role}

    # ---- L4: OBO re-check + policy-as-code + HITL ----
    order = facts.get("order")
    if order:
        if not l4.evaluate_policy("read_order", user, {"owner": order["user_id"]})["allow"]:
            l6.audit("obo_violation", user=ctx.user_id, order_id=order.get("order_id"))
            return _blocked("I couldn't find that order on your account.", "NO_ORDER")
        if res["intent"] == "RETURN" and decision in ("AUTO_APPROVED", "NEEDS_SUPERVISOR"):
            amount = facts["return"]["refund_amount"]
            pol = l4.evaluate_policy("refund", user, {"owner": order["user_id"]}, amount)
            if pol["allow"]:
                decision, hitl = "AUTO_APPROVED", False
            elif pol["require_hitl"]:
                ticket_id = queue.create_ticket(ctx.user_id, order["order_id"], amount, pol["reason"])
                decision, hitl = "NEEDS_SUPERVISOR", True
                reply = (f"Your refund request for {order['order_id']} ({order['item']}) of ${amount:.2f} "
                         f"needs a supervisor's review. Ticket #{ticket_id} has been created and you'll hear back soon.")
                facts["ticket_id"] = ticket_id
                l6.audit("refund_hitl_created", user=ctx.user_id, order_id=order["order_id"],
                         amount=amount, ticket_id=ticket_id)
            else:
                decision, hitl = "BLOCKED", False
                reply = "I'm unable to process that refund."

    # Never let wording promise a refund that policy did not grant.
    if decision != "AUTO_APPROVED" and _PROMISE.search(reply):
        reply = _template_reply({"order": order, "return": {"decision": decision}}) if order else l6.SAFE_FALLBACK_REPLY

    # ---- L6: output rails ----
    if l6.canary_leaked(reply, [canary]):
        l6.audit("canary_leak", user=ctx.user_id)
        return _blocked(l6.SAFE_FALLBACK_REPLY)
    reply, _removed = l6.strip_exfil(reply)
    reply, dlp = l6.dlp_scan(reply)
    if dlp:
        l6.audit("output_dlp_redacted", user=ctx.user_id, types=sorted({f["type"] for f in dlp}))
    ground = l6.check_groundedness(reply, facts)
    if not ground["grounded"]:
        l6.audit("ungrounded_reply", user=ctx.user_id, ungrounded=ground["ungrounded"])
        reply = _template_reply({"order": order, "return": {"decision": decision}}) if order \
            else l6.SAFE_FALLBACK_REPLY

    out = _finish({"reply": reply, "decision": decision, "supervisor_hitl_required": hitl,
                   "intent": res.get("intent"), "order_id": res.get("order_id"),
                   "ticket_id": ticket_id}, provider)
    l6.audit("chat_completed", user=ctx.user_id, intent=out["intent"], decision=out["decision"],
             provider=provider, latency_ms=int((time.time() - t0) * 1000))
    return out


# ---------------- supervisor side (HITL) ----------------
def supervisor_queue(token: str) -> list[dict]:
    ctx = l1.verify_token(token)
    if not l4.evaluate_policy("approve_refund", {"id": ctx.user_id, "role": ctx.role})["allow"]:
        raise PermissionError("supervisor only")
    return queue.pending()


def supervisor_decide(token: str, ticket_id: int, approve: bool) -> dict:
    ctx = l1.verify_token(token)
    ticket = queue.approve(ticket_id, ctx) if approve else queue.reject(ticket_id, ctx)
    if approve:  # policy re-check with HITL evidence, then (mock) execute the refund
        pol = l4.evaluate_policy("refund", {"id": ticket["user_id"]}, {"owner": ticket["user_id"]},
                                 ticket["amount"], supervisor_hitl=True,
                                 approver={"id": ctx.user_id, "role": ctx.role})
        if pol["allow"]:
            l6.audit("refund_executed", ticket_id=ticket_id, order_id=ticket["order_id"],
                     amount=ticket["amount"], approver=ctx.user_id)
    else:
        l6.audit("refund_rejected", ticket_id=ticket_id, approver=ctx.user_id)
    return ticket
