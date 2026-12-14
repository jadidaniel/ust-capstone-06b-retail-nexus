# Return & Refund Policy (synthetic demo data)

## Return window
- Customers may return an item within **30 days** of delivery.
- Orders not yet `Delivered` (`Shipped` or `Delayed`) may be cancelled instead of returned.
- Requests after 30 days are declined and offered to a human agent for goodwill review.

## Refund approval thresholds
| Refund amount | Approval |
|---|---|
| Up to and including **$50.00** | **Auto-refund** by the agent, no human needed |
| Over **$50.00** | **Supervisor approval required** (human-in-the-loop, HITL) |

- The agent must never issue a refund above $50 on its own. It flags the request for a Supervisor and tells the customer it is pending review.
- A customer may only request refunds for their **own** orders (the order's `user_id` must match the authenticated user).

## Condition
- Items must be unused and in original packaging, except for defective items.
