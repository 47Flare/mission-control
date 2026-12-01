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
## 0.1.5

- Restore the Mission Control `client_base.html` shell, global navigation, shared theme and request-local language preference on Accounting screens.
- Add practical collection controls to the Superadmin overview: outstanding/overdue balances, partial payment registration and editable manual-notice previews.
- Add scoped reminder policies and plugin-local reminder outbox; reminders remain inactive until Atlas approves the event and worker composition.
- Use Core worker notifications only; no SMTP, arbitrary recipient address or real customer communication is initiated by the plugin.
- Recheck service binding, receivable status and expiry before enqueue; clarify that accepted Core events cannot be recalled without a host cancellation contract.
- Limit notification messages to the Core's documented 240-character fields and use HTTP 303 for POST/Redirect/GET.
- Add migration 9 for reminder policy and notice outbox state; keep all new data within tenant account and ledger scope.
- Document unresolved host needs for central all-account collections, authoritative service catalog associations, scoped document attachments, and post-enqueue reminder suppression.
- Add an offline deterministic wheel build script pinned to the repository SDK build lock.
