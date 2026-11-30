# Atlas review package — Accounting Manager 0.1.3

Candidate update on Core API 1.1.0 / Plugin Contract v1.0. No Core code is changed, and this candidate has not been installed or activated in DEV.

## Explicit ledger setup

`GET /dashboard/accounting/provision` is Superadmin-only, requires the validated account context, and never mutates the Registry. The page labels the selected service/scope and presents an empty-ledger action only for a new local scope or an active Registry resource awaiting local reconciliation. A link appears inside the existing Accounting Overview for Superadmins; manifest navigation is unchanged. Server-side route policy and `_provision_access()` remain authoritative.

`POST /dashboard/accounting/provision` requires Core route authorization (`accounting:manage`), Core CSRF validation, authenticated Superadmin identity, `core.account_context`, active service resolution, numeric entitlements and sanitized `context.services.audit`. It commits the local ledger binding and provisioning outbox first, claims one Registry attempt through an `IMMEDIATE` transaction/CAS, then calls the scoped `context.resources.register(account_id, service_id, "financial-ledger", stable_external_ref, {"ledger_scope": ...})`. The returned opaque resource ID/account/provider/service/type/status/scope are checked before the local completion transaction.

The global idempotency key is bound to account, ledger scope, service key/ID, actor and immutable action. Replays with a mismatched tuple are rejected before Registry discovery or any local write. Concurrent calls use the same operation ID; only one wins the Registry-attempt CAS, and a different key cannot start a second operation while a ledger is pending. If Core registration succeeds but the local completion transaction fails, the pending operation and its original key remain durable. A later explicit POST reconciles only after `discover()` returns the matching active resource and verifies the same idempotency tuple. It does not call `register` again.

## Revocation boundary

The published Resource Registry discovery view exposes active resources only. It cannot confirm that a missing resource is revoked rather than unavailable, and it cannot prove that a never-bound ledger has no prior revoked incarnation. Consequently, the plugin never offers or accepts a new-incarnation operation. If a local resource binding or Registry attempt exists but discovery has no matching active row, it blocks and requires Atlas host reconciliation. First-time setup is an explicit Superadmin operation and depends on host assurance that the DEV account/service is ready for its first registration. If host policy requires a proof of no historical incarnation before `register`, the available API is insufficient; an approved Core status/reconciliation contract is required. The plugin does not read or write Core Registry storage directly.

## Validation evidence

The updated integration tests use the published Core source tree and its official parser, PluginManager, CSRF guard, host plugin storage, SQLite Resource Registry, resource-authorization provider, account resolver, entitlements, audit sink and event outbox. New cases cover GET non-mutation, explicit POST, repeated POST, concurrent operation IDs/attempt claim, tuple mismatch across actor/service/account/action, Core-success/local-commit-failure recovery, attempted-call failure, and revoked-binding denial. All data is synthetic. Test totals and artifact hashes are recorded after the final candidate build.
