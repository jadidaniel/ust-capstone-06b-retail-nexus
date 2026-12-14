"""Refund policy-as-code (Python mirror of policies/refund_cap.rego).

The refund amount is ALWAYS the order price from the database, never a number
taken from the customer's message.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from decimal import Decimal

from app.db import Order

REFUND_AUTO_LIMIT = Decimal("50.00")
RETURN_WINDOW_DAYS = 30

AUTO = "auto_approved"
PENDING = "pending_supervisor"
DENY_WINDOW = "denied_window"
DENY_NOT_DELIVERED = "denied_not_delivered"


@dataclass(frozen=True)
class RefundDecision:
    outcome: str
    amount: Decimal
    reason: str


def evaluate_refund(order: Order, today: date, supervisor_approved: bool = False) -> RefundDecision:
    amount = order.price
    if order.status != "Delivered" or order.delivered_on is None:
        return RefundDecision(DENY_NOT_DELIVERED, amount, "order not delivered yet")
    if (today - order.delivered_on).days > RETURN_WINDOW_DAYS:
        return RefundDecision(DENY_WINDOW, amount, f"outside {RETURN_WINDOW_DAYS}-day return window")
    if amount <= REFUND_AUTO_LIMIT:
        return RefundDecision(AUTO, amount, "within auto-refund limit")
    if supervisor_approved:
        return RefundDecision(AUTO, amount, "approved by supervisor")
    return RefundDecision(PENDING, amount, "above auto-refund limit; supervisor approval required")
