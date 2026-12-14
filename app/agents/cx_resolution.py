"""CXResolutionAgent: policy-grounded, empathetic replies.

Decisions come from app.policy (never from the LLM). An optional LLM only
*rephrases* the template; its output is discarded unless it keeps every fact.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from app.agents.inventory import stock_label
from app.db import Order
from app.policy import AUTO, DENY_NOT_DELIVERED, DENY_WINDOW, PENDING, RefundDecision

_FACT_RE = re.compile(r"ORD-\d{4}|\$\d+(?:\.\d{2})?")


@dataclass
class Resolution:
    action: str  # status | refund_auto | refund_pending | decline | not_found | need_order | stock | out_of_scope
    message: str
    refund_amount: str | None = None
    needs_hitl: bool = False


NOT_FOUND = "I couldn't find that order on your account. Please double-check the order number (for example ORD-1234)."
OUT_OF_SCOPE = (
    "I can help with order tracking, returns and refunds, and stock questions. "
    "I can't help with that request, but I'm happy to look into an order for you."
)
BLOCKED = (
    "I'm sorry, I can't act on that request. I can help with order tracking, returns "
    "and refunds within our policy. What can I look into for you?"
)


def wismo(order: Order, alt: list[str]) -> Resolution:
    base = f"Order {order.order_id} ({order.item}) is {order.status.lower()}."
    if order.status == "Delayed":
        msg = f"I'm sorry for the wait. {base}"
        if alt:
            msg += " If you'd prefer not to wait, in-stock alternatives: " + ", ".join(alt) + "."
        else:
            msg += " You can also cancel it for a full refund of the order price."
    elif order.status == "Delivered":
        msg = f"{base} Delivered on {order.delivered_on:%d %b %Y}."
    else:
        msg = f"{base} It is on its way."
    return Resolution("status", msg)


def returns(order: Order, d: RefundDecision) -> Resolution:
    amt = f"${d.amount:.2f}"
    if d.outcome == AUTO:
        return Resolution(
            "refund_auto",
            f"I'm sorry the {order.item} wasn't right. Your refund of {amt} for {order.order_id} "
            "has been approved and will go back to your original payment method.",
            amt,
        )
    if d.outcome == PENDING:
        return Resolution(
            "refund_pending",
            f"I'm sorry the {order.item} wasn't right. Refunds above $50 need a Supervisor's approval, "
            f"so I've sent your {amt} refund request for {order.order_id} for review. "
            "You'll be updated once it's decided.",
            amt,
            True,
        )
    if d.outcome == DENY_WINDOW:
        return Resolution(
            "decline",
            f"I'm sorry, {order.order_id} is outside our 30-day return window, so I can't refund it myself. "
            "I can pass your request to a human agent for review.",
        )
    if d.outcome == DENY_NOT_DELIVERED:
        return Resolution(
            "decline",
            f"{order.order_id} hasn't been delivered yet, so it can't be returned. "
            "I can help you cancel it or wait for delivery.",
        )
    return Resolution("decline", OUT_OF_SCOPE)


def stock(item: str, stock_n: int, alt: list[str]) -> Resolution:
    msg = f"{item} is currently {stock_label(stock_n)}."
    if stock_n <= 0 and alt:
        msg += " Alternatives: " + ", ".join(alt) + "."
    return Resolution("stock", msg)


_POLISH_SYSTEM = (
    "Rewrite the customer-service reply below in a warm, concise tone (max 70 words). "
    "Keep every order number, dollar amount, date and status EXACTLY as written. "
    "Add no new facts, promises, discounts or links."
)


def polish(res: Resolution, llm_call: Callable[..., object] | None) -> tuple[Resolution, str | None]:
    """Optionally rephrase via the LLM router. Returns (resolution, provider or None)."""
    if llm_call is None or res.action in {"not_found", "out_of_scope"}:
        return res, None
    try:
        out = llm_call([{"role": "user", "content": res.message}], system=_POLISH_SYSTEM, max_tokens=200)
    except Exception:  # noqa: BLE001 - any provider failure -> keep the template
        return res, None
    text = getattr(out, "text", "")
    if text and set(_FACT_RE.findall(res.message)) <= set(_FACT_RE.findall(text)) and len(text) < 800:
        return Resolution(res.action, text.strip(), res.refund_amount, res.needs_hitl), getattr(out, "provider", None)
    return res, None
