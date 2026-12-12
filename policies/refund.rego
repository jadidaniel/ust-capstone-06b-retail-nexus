package retail.refund

# Policy-as-code for tool calls. The Python evaluator in app/guardrails/l4_policy.py
# implements EXACTLY these rules (and tests assert they agree).

default allow = false
default require_hitl = false

auto_refund_max := 50

# Customers may only read their own orders.
allow {
    input.action == "read_order"
    input.resource.owner == input.user.id
}

allow {
    input.action == "check_inventory"
}

# Refunds up to and including $50 on the customer's own order: auto-approved.
allow {
    input.action == "refund"
    input.resource.owner == input.user.id
    input.amount <= auto_refund_max
}

# Refunds above $50 are allowed ONLY after a supervisor approved them (HITL).
allow {
    input.action == "refund"
    input.resource.owner == input.user.id
    input.amount > auto_refund_max
    input.supervisor_hitl == true
    input.approver.role == "supervisor"
}

require_hitl {
    input.action == "refund"
    input.amount > auto_refund_max
    not input.supervisor_hitl == true
}

# Only a supervisor may approve or reject a ticket.
allow {
    input.action == "approve_refund"
    input.user.role == "supervisor"
}
