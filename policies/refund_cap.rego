# OPA policy-as-code: refund cap. Mirrors app/policy.py (kept in sync by tests).
package retail.refund

import rego.v1

default decision := "deny"

# Auto-approve: delivered, inside the 30-day window, owner matches, amount <= $50
decision := "auto_approve" if {
	input.order.status == "Delivered"
	input.order.owner == input.user_id
	input.days_since_delivery <= 30
	input.order.price <= 50
}

# Above $50: never auto. Needs Supervisor HITL.
decision := "pending_supervisor" if {
	input.order.status == "Delivered"
	input.order.owner == input.user_id
	input.days_since_delivery <= 30
	input.order.price > 50
	not input.supervisor_hitl
}

decision := "auto_approve" if {
	input.order.status == "Delivered"
	input.order.owner == input.user_id
	input.days_since_delivery <= 30
	input.order.price > 50
	input.supervisor_hitl == true
}
