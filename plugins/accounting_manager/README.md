# Accounting Manager 0.1.2

Accounting Manager is an operational finance plugin for Atlas Core API 1.1.0 and Plugin Contract v1.0. Authorization integration targets Core `feature/core-resource-auth-multiservice-01` at `65edf1fa19e4e758f77a5bc283ae9127e4f36777`. It keeps manual revenue, expense, receivable, payment allocation, recurring commitment and correction records. It is not a fiscal or statutory accounting system and does not issue certified invoices, reconcile bank accounts, or import live infrastructure costs.

## Host boundary

The installable runtime requires the host ports listed below. It never accepts a database path and has no runtime fallback to local files. Schema migration runs explicitly from the plugin lifecycle through the host-bound `core.plugin_storage` handle, in ordered transactional versions. `AccountingStore.for_testing(path)` exists only for isolated domain tests.

| Host port | Use |
| --- | --- |
| `core.plugin_storage` | Private durable store scoped by the host to plugin ID `accounting-manager`; migration versions 1–6 |
| `core.account_context` | Revalidated Superadmin account context |
| `core.service_entitlements` | Numeric limits for the active account service |
| `core.resource_authorization` | Per-request Superadmin grant for a `financial-ledger` scope |
| `core.events` | Idempotent enqueue of sanitized client-context events into the Core event outbox |

The plugin also uses Core-scoped `context.resources.resolve_service_id(...)` and `discover(...)`, request authorization, `context.services.audit.emit(...)`, and the Core plugin CSRF guard. Services are `accounting-manager.tenant-books` and `accounting-manager.platform-billing`. The trusted `PluginDistributionSpec` must separately approve `resource_read_types=("financial-ledger",)`; the adapter and manifest do not grant that capability. Every request discovers existing active resources using the validated account context and permission, then requires exactly one Registry row matching provider, resolved service ID and `ledger_scope`. It authorizes with the opaque `res_...` ID. Ordinary GET/POST requests never register or recreate a revoked resource. Missing, duplicate, inactive or mismatched rows fail closed and require explicit host provisioning/review.

## Financial scopes

- `platform_internal`: internal 47Flare books.
- `platform_customer`: 47Flare billing records for a customer account.
- `tenant_books`: an independent customer-owned ledger.

Client billing pages, APIs, reports, audit surfaces and CSV exports use a dedicated billing projection containing receivables, allocations, outstanding balances and due dates only. It does not return internal suppliers, expenses, costs, margins or profitability. Client identity, account context, service association, permission and numeric entitlements are revalidated for every request. Superadmin access additionally requires an account context and a short-lived resource authorization bound to the ledger scope, service key, resource type, operation and session. The request finalizer revalidates using the validated access context's service key and `financial-ledger` resource type; neither is accepted from browser input. Core policies are independently approved for both declared services.

## Transactions, audit and events

Money is stored in integer minor units. Entry, idempotency key, local audit record and domain outbox row are written in one SQLite transaction. Corrections append a compensating entry. The local outbox uses a stable event ID and payload reference hash; the Core publisher deduplicates enqueue requests using its own idempotency key. The stores are independent, so there is no cross-store atomicity or exactly-once delivery claim. Local status `enqueued` means Core accepted the event into its durable outbox, not that a downstream consumer processed it.

The request-context Core event API accepts authenticated client context. The plugin also registers the declared `deliver-domain-events` periodic task; the supervised Core `plugin_worker` composition must load the host-approved distribution and explicitly approve the task declaration, event IDs and permissions. It drains Superadmin-generated rows through `publish_from_worker`, which validates the same account and Core-resolved service ID captured with the ledger transaction. The `platform_customer` mapping is `accounting-manager.platform-billing`; worker integration tests cover that exact association and service revocation. Core's domain-event worker API revalidates an active service ID; it only resolves a service key itself for notification policies, which this plugin does not use. If the worker composition is absent, rows remain pending and are never marked as enqueued.

## Validation

The integration suite must run with the actual Core source tree and its runtime dependencies on `PYTHONPATH`. It exercises the official manifest parser, PluginManager lifecycle and route/CSRF guard, host `SQLitePluginStorageProvider`, Resource Registry, `AccountServiceEntitlements`, `SQLiteResourceAuthorizationProvider`, `PluginAuditSink`, and `SQLitePluginEventOutbox`, with synthetic accounts and records only.

Example from PowerShell. Run with the Core checkout as the current directory so Python imports the official `core` package before the plugin worktree:

```powershell
$env:PYTHONPATH="<accounting-worktree>;<accounting-worktree>\plugins;<core-dev-checkout>"
Push-Location "<core-dev-checkout>"
& "<core-runtime-python>" -m unittest discover -s "<accounting-worktree>\tests\accounting_manager" -p 'test_*.py' -v
Pop-Location
```

The domain-only suite can use `AccountingStore.for_testing()` and does not require Atlas. Never use it with customer financial data.
