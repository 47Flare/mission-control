# Accounting Manager 0.1.7

Accounting Manager is an operational finance plugin for Atlas Core API 1.1.0 and Plugin Contract v1.0. Authorization integration targets Core `feature/core-resource-auth-multiservice-01` at `65edf1fa19e4e758f77a5bc283ae9127e4f36777`. It keeps manual revenue, expense, receivable, payment allocation, recurring commitment and correction records. It is not a fiscal or statutory accounting system and does not issue certified invoices, reconcile bank accounts, or import live infrastructure costs.

## Host boundary

The installable runtime requires the host ports listed below. It never accepts a database path and has no runtime fallback to local files. Schema migration runs explicitly from the plugin lifecycle through the host-bound `core.plugin_storage` handle, in ordered transactional versions. `AccountingStore.for_testing(path)` exists only for isolated domain tests.

| Host port | Use |
| --- | --- |
| `core.plugin_storage` | Private durable store scoped by the host to plugin ID `accounting-manager`; migration versions 1–9 |
| `core.account_context` | Revalidated Superadmin account context for customer billing and tenant books |
| `core.platform_context` | Host-bound, membership-free internal 47Flare account context bound to the existing tenant-books service key |
| `core.service_entitlements` | Numeric limits for the active account service |
| `core.resource_authorization` | Per-request Superadmin grant for a `financial-ledger` scope |
| `core.events` | Idempotent enqueue of sanitized client-context events into the Core event outbox |

The plugin also uses Core-scoped `context.resources.resolve_service_id(...)` and `discover(...)`, request authorization, `context.services.audit.emit(...)`, and the Core plugin CSRF guard. Declared services remain `accounting-manager.tenant-books` and `accounting-manager.platform-billing`. The host maps the existing `tenant-books` service key to the membership-free internal account only for `core.platform_context`; customer requests still resolve their explicit account through `core.account_context`. The same service key does not merge ledger scopes or accounts: `ledger_scope` remains bound to each distinct Registry resource. The trusted `PluginDistributionSpec` must separately approve `resource_read_types=("financial-ledger",)`; the adapter and manifest do not grant that capability. Every request discovers existing active resources using the validated account context and permission, then requires exactly one Registry row matching provider, resolved service ID and `ledger_scope`. It authorizes with the opaque `res_...` ID. Ordinary GET/POST requests never register or recreate a revoked resource. Missing, duplicate, inactive or mismatched rows fail closed and require explicit host provisioning/review.

## Explicit ledger setup

The Superadmin-only `/dashboard/accounting/provision` screen is linked from the Accounting Overview for Superadmins; it does not add a new manifest navigation capability. Its explicit, CSRF-protected POST prepares the empty local ledger binding and associates its host Registry resource. GET never calls `register`. Setup requires a revalidated active account context, route authorization for `accounting:manage`, active service association, numeric service entitlements, and a sanitized host audit event. The local binding and pending Registry operation are committed first; the provider's idempotent `register` is then called once using a stable external reference, and a separate local transaction records its opaque resource ID. Because those are independent stores, local state stays pending if the Core call succeeds but the final local commit fails. The next explicit POST can reconcile only when Core discovery returns the same active resource and it carries the original idempotency key/actor/action/service/scope tuple. Concurrent requests share one operation ID and a compare-and-set allows only one Registry call.

The current Core discovery contract returns active resources only and cannot distinguish `revoked` from missing/inactive. The plugin therefore blocks retries when no active resource can be confirmed, and never offers or accepts a new-incarnation action. A previously bound revoked resource stays unavailable until Atlas performs host-owned reconciliation. For an account/scope that has never been bound locally, active-only discovery also cannot prove that the Registry has no historical revoked row; initial setup is an explicit Superadmin action and relies on host provider semantics and DEV account readiness. If Atlas requires proof that no historical incarnation exists before first registration, Core must expose a host-authorized status/reconciliation contract; the plugin does not inspect Registry storage directly.

## Financial scopes

- `platform_internal`: internal 47Flare books.
- `platform_customer`: 47Flare billing records for a customer account.
- `tenant_books`: an independent customer-owned ledger.

Client billing pages, APIs, reports, audit surfaces and CSV exports use a dedicated billing projection containing receivables, allocations, outstanding balances and due dates only. It does not return internal suppliers, expenses, costs, margins or profitability. Client identity, account context, service association, permission and numeric entitlements are revalidated for every request. Superadmin customer/tenant access requires an explicitly selected account context. Internal 47Flare finance uses a host-bound account with no memberships; browser-supplied account IDs are rejected for that scope. Every Superadmin view additionally requires a short-lived Resource Authorization bound to the ledger scope, service key, resource type, operation and session. The request finalizer revalidates using the validated access context's service key and `financial-ledger` resource type; neither is accepted from browser input. Core policies are independently approved for both declared services.

The internal account is not a customer account and is never selected by a caller. The host catalog maps the existing tenant-books service key exclusively for the internal host context to that account; Core rechecks active account status, absence of all memberships, `admin:accounts:view`, active service association, and the authenticated Superadmin identity at each lookup. Tenant billing and tenant books continue to use normal per-account contexts and cannot address internal finance.

## Transactions, audit and events

Money is stored in integer minor units. Entry, idempotency key, local audit record and domain outbox row are written in one SQLite transaction. Corrections append a compensating entry. The local outbox uses a stable event ID and payload reference hash; the Core publisher deduplicates enqueue requests using its own idempotency key. The stores are independent, so there is no cross-store atomicity or exactly-once delivery claim. Local status `enqueued` means Core accepted the event into its durable outbox, not that a downstream consumer processed it.

The request-context Core event API accepts authenticated client context. The plugin also registers the declared `deliver-domain-events` periodic task; the supervised Core `plugin_worker` composition must load the host-approved distribution and explicitly approve the task declaration, event IDs and permissions. It drains Superadmin-generated domain rows through `publish_from_worker`, which validates the same account and Core-resolved service ID captured with the ledger transaction. The `platform_customer` mapping is `accounting-manager.platform-billing`; worker integration tests cover that exact association and service revocation. Financial domain events use the worker API's active-service revalidation. Reminder policies and notice drafts are never published to Core in 0.1.6. If the worker composition is absent, domain rows remain pending and are never marked as enqueued.

## Collections and reminder drafts (0.1.6)

The Superadmin overview provides per-ledger receivables, overdue status, partial-payment registration and a local reminder draft preview. Reminder policies and drafts are stored in the plugin ledger only. The worker may materialize due reminder drafts and cancel local drafts after settlement or expiry, but it does not publish them to Core. Policies can be configured at global, customer, service-reference or receivable level; the most-specific matching rule replaces broader rules. No email address, SMTP credential or recipient is accepted from plugin input. Draft text is capped at 240 characters for compatibility with the current Core notification body-field limit.

This manifest declares only the three financial domain event IDs; there are no notification policies or notification channels in 0.1.6. Local reminder drafts are not sent, queued in Core, or delivered by email or inbox. Do not approve notification delivery until Core provides permission-aware admin recipients and a post-enqueue eligibility/cancellation contract for settled or changed receivables. The existing `core.account_directory` can list active accounts, but the current API has no pagination/limit and its audit read is best-effort; do not use it to claim a bounded, audited central collection queue. The customer service catalog and scoped document upload/attachment APIs are also unresolved; this version only stores external document reference text and does not create a duplicate catalog or file store.

## Mission Control asset routing (0.1.7)

Accounting CSS is served by the plugin blueprint at `/dashboard/accounting/assets/<filename>`, under the plugin's `accounting:read` route policy. This avoids the Core-wide `/dashboard/static` route collision. The stylesheet and layout remain scoped to Accounting pages; no global Core CSS was changed.

## Validation

Build the wheel offline using the SDK's pinned `setuptools==84.2.1` and `wheel==0.48.0`; keep the output directory outside this checkout:

```powershell
& .\sdk\build_accounting_manager.ps1 `
  -PythonPath C:\path\to\build-python.exe `
  -WheelOutputDirectory C:\path\outside\checkout\accounting-manager-wheel
```

The integration suite must run with the actual Core source tree and its runtime dependencies on `PYTHONPATH`. It exercises the official manifest parser, PluginManager lifecycle and route/CSRF guard, host `SQLitePluginStorageProvider`, Resource Registry, `AccountServiceEntitlements`, `SQLiteResourceAuthorizationProvider`, `PluginAuditSink`, and `SQLitePluginEventOutbox`, with synthetic accounts and records only.

Example from PowerShell. Run with the Core checkout as the current directory so Python imports the official `core` package before the plugin worktree:

```powershell
$env:PYTHONPATH="<accounting-worktree>;<accounting-worktree>\plugins;<core-dev-checkout>"
Push-Location "<core-dev-checkout>"
& "<core-runtime-python>" -m unittest discover -s "<accounting-worktree>\tests\accounting_manager" -p 'test_*.py' -v
Pop-Location
```

The domain-only suite can use `AccountingStore.for_testing()` and does not require Atlas. Never use it with customer financial data.
