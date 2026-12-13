"""L4 tool policy: OPA-style policy-as-code for refunds + OBO ownership check."""
from dataclasses import dataclass

from app.config import REFUND_CAP


@dataclass
class Decision:
    allow: bool
    needs_hitl: bool
    reason: str


def evaluate_refund(amount: float, supervisor_hitl: bool = False) -> Decision:
    """Hard rule: refunds > $50 are NEVER allowed without supervisor_hitl=True."""
    if amount <= 0:
        return Decision(False, False, "invalid_amount")
    if amount <= REFUND_CAP:
        return Decision(True, False, "within_auto_cap")
    if supervisor_hitl:
        return Decision(True, False, "supervisor_approved")
    return Decision(False, True, "exceeds_cap_requires_hitl")


def owns_order(user_id: str, order_owner: str) -> bool:
    return bool(user_id) and user_id == order_owner
