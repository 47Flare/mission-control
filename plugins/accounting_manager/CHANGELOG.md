## 0.1.15

- Persist the `receivables.create` Core command receipt in the same Accounting SQLite transaction as the entry, idempotency record and audit row.
- Register a read-only Core receipt resolver and prove broker recovery after a lost post-effect acknowledgement without redispatch.
- Keep host approval disabled; recovery tests use synthetic ledger data only.

## 0.1.14

- Add a synthetic HTTP vertical through Core OAuth, the MCP Streamable HTTP server, the real Core AssistantActionBroker and the composed Accounting PluginManager.
- Keep read actions and confirmed `receivables.create` in the candidate catalog; prove OAuth account selection, Core resource grant, bounded read, pending confirmation and one completed create through MCP.
- Remove `payments.record`, `payments.confirm_report` and `payments.reject_report` from the Assistant Action manifest and PluginManager registration. Plugin-local payment receipts cannot reconcile Core `uncertain` receipts; Dashboard payment operations remain available.
- Preserve host approval disabled and use synthetic accounts/ledgers only.

## 0.1.13

- Bind Assistant Actions to the Core request-scoped OAuth action context.
- Declare platform-billing service and exact Core operation/OAuth scope metadata (`mcp:read` and `mcp:write`).
- Keep host approval disabled; writes remain subject to durable Core confirmation and local Accounting transactions.
- Document the boundary between Core action receipts and plugin financial receipts; no cross-store atomicity or exactly-once claim.
- Use Core's canonical action service ID and typed Registry reference, then validate the local ledger binding before domain operations.
- Verify confirmed write, receipt replay, independent service policy, account/service rebinding denial, and grant revocation with disposable Core action-state and Accounting stores.

## 0.1.12

- Add three read actions and five Superadmin write mappings for receivables, payment allocation and payment-report decisions.
- Reuse AccountingService transactions, scoped idempotency, domain audit and event outbox methods; revalidate account, entitlement, Registry binding and Superadmin Resource Authorization.
- Keep the adapter host-approval allowlist empty. Core action API and durable confirmation/idempotency service remain absent, so no action is approved for DEV execution.
- Add Core parser/lifecycle/broker/Registry integration coverage using only synthetic account/ledger data and the in-memory test confirmation store.
## 0.1.11

- Report manual notices as locally prepared until `publish_from_worker` returns a Core event ID; never claim Core queue acceptance from the POST response.
- Distinguish local pending and Core-enqueued states in the overview and notice history in Portuguese and English.
- Show only a validated attempt count and allowlisted retry error code to Superadmins in the currently selected account/ledger; hide these diagnostics from client views.
- Add route/template and status-transition coverage for local preparation, Core acceptance and diagnostic redaction.

## 0.1.10

- Narrow the candidate to customer `in_app` notifications only, with exact host-pinned service, permission, Registry type, guard and audience.
- Keep D-10 automatic reminders disabled by default; keep D-3 Superadmin reminders visible but disabled until their host audience is approved.
- Reject admin reminder activation/publication and migrate existing admin policies to disabled while preserving an audit trail and old pending notices.
- Add migration 11 and document the host approval gate; no email channel or Superadmin recipient is used during synthetic validation.
- Correct reminder UI status/help text to reflect the actual Core delivery flow and current approval limits.

## 0.1.9

- Complete Core notification delivery integration for D-10 customer and D-3 Superadmin reminders, explicit manual notices, guarded dispatch and sanitized Core status projection.
- Keep all suggested reminder rules disabled until a Superadmin enables them; configured day offsets fire on the exact calendar day.
- Add end-to-end Core dispatcher tests with synthetic account members, synthetic Superadmin email and capture/reject mailers; cover partial payment, settlement, due-date change, Registry revocation, retries and duplicate suppression.
- Localize Core delivery/channel states in the customer and administrative UI; distinguish aggregate `partial` from final delivery.
- Make migration 10 tolerate databases where some additive notification columns already exist.
- Preserve the host limitation that Superadmins cannot poll `notification_status(event_id)`; admin alerts show local enqueue state only.

## 0.1.8

- Request three Core notifications: billing customer notice, billing Superadmin alert, and books Superadmin alert. Each requires explicit host approval; email remains controlled by Core global settings and recipient preferences.
- Register the Core 1.1 notification eligibility guard only for matching host-approved events; it checks canonical Registry binding and current receivable, payment, due-date, policy and expiry state.
- Publish reminder outbox rows idempotently through the host worker and retain local/Core status separately. Core `accepted` is not shown as final email delivery.
- Add an optional disabled D-10 customer / D-3 Superadmin policy seed and editable policy controls. Automatic sends remain off until an administrator enables a rule.
- Keep notices to external parties in autonomous tenant books local-only because those parties are not guaranteed Core identities.
- Add migration 10 for canonical Registry resource references and sanitized Core event/status projections; preserve existing local notices.
- Prepare exact host-owned event approvals and note that Superadmins cannot poll `notification_status(event_id)` through the current client-context API.


## 0.1.7

- Give the plugin stylesheet a unique route at `/dashboard/accounting/assets/` so it does not collide with Core's `/dashboard/static/` handler.
- Add real-Core integration coverage that reads the rendered URL and verifies the CSS route returns the Accounting stylesheet under the plugin read policy.
- No manifest capabilities, event declarations, service policies or financial behavior changed from 0.1.6.

# 0.1.3 review candidate

- Add a Superadmin-only, CSRF-protected explicit ledger provisioning screen and POST action; reads never register resources.
- Persist a scoped local binding and provisioning outbox before calling the Core Registry, then reconcile the local commit only from a discovered active resource.
- Make provisioning idempotency keys globally unique; reject reuse when actor, action, account, ledger scope, service key or service ID differs.
- Use one durable operation ID and a transactional compare-and-set so concurrent retries can make at most one Registry call.
- Persist/reuse the pending operation key in the UI for Core-success/local-commit-failure recovery. A retry is permitted only when discovery finds the active resource; otherwise it remains fail-closed.
- Add migration 7 for ledger bindings and provisioning outbox; local path storage remains test-only.
- Add a Superadmin-only setup link inside the existing Accounting Overview without changing the manifest navigation declaration; add integration coverage for GET non-mutation, explicit POST, recovery, idempotency, concurrency and revoked resources.
- Limitation: active-only Core discovery cannot prove that a missing resource is revoked or that a never-bound ledger has no historical revoked incarnation. No new-incarnation action is implemented; host reconciliation/status remains necessary for previously bound resources.

# 0.1.2 review-candidate update

- Resolve financial ledgers through host Resource Registry discovery and bind authorization/finalizer to the opaque active resource ID.
- Fail closed for missing, revoked, ambiguous or service-mismatched resources; normal requests never create or revive registry rows.
- Require the trusted host composition to approve `resource_read_types=("financial-ledger",)` explicitly.
- Add actual Core Registry ownership, revoked-resource non-recreation and `platform-billing` worker service-revalidation coverage.
- No new financial features; approval and installation remain host-owned.

## 0.1.4
- Added a host-bound internal 47Flare finance context, separate from customer billing and tenant books.
- Preserved per-resource Core authorization and rejected browser-selected account IDs for internal finance.
- Restored the global Mission Control shell on Accounting pages and integrated authorization errors.
## 0.1.6

- Remove all four `notification_events` declarations and customer/admin reminder event IDs from the manifest after Atlas review.
- Keep reminder policies and notices as tenant/ledger-scoped local drafts; the worker no longer publishes or attempts to deliver them.
- Label manual actions and history as local, unsent drafts; no email or in-app notification is sent or enqueued by this candidate.
- Retain only the three financial domain event IDs and the existing periodic worker task for domain outbox delivery/local reminder materialization.
- Document host gates: permission-aware admin recipient resolution, late eligibility/suppression, central account listing pagination/audit, canonical service catalog and scoped documents.

## 0.1.5

- Restore the Mission Control `client_base.html` shell, global navigation, shared theme and request-local language preference on Accounting screens.
- Add practical collection controls to the Superadmin overview: outstanding/overdue balances, partial payment registration and editable manual-notice previews.
- Add scoped reminder policies and a plugin-local reminder outbox; 0.1.6 converts notices to local drafts pending host-owned recipient and cancellation contracts.
- No SMTP, arbitrary recipient address or real customer communication is initiated by 0.1.5.
- 0.1.5 rechecked service binding, receivable status and expiry before enqueue; Atlas review identified that accepted Core events cannot be recalled without a host cancellation contract.
- Limit notification messages to the Core's documented 240-character fields and use HTTP 303 for POST/Redirect/GET.
- Add migration 9 for reminder policy and notice outbox state; keep all new data within tenant account and ledger scope.
- Document unresolved host needs for central all-account collections, authoritative service catalog associations, scoped document attachments, and post-enqueue reminder suppression.
- Add an offline deterministic wheel build script pinned to the repository SDK build lock.
