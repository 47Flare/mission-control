# Accounting Manager 0.1.15

Accounting Manager is an operational finance plugin for Atlas Core API 1.1.0 and Plugin Contract v1.0. Authorization integration targets Core `feature/core-resource-auth-multiservice-01` at `65edf1fa19e4e758f77a5bc283ae9127e4f36777`. It keeps manual revenue, expense, receivable, payment allocation, recurring commitment and correction records. It is not a fiscal or statutory accounting system and does not issue certified invoices, reconcile bank accounts, or import live infrastructure costs.

## Host boundary

The installable runtime requires the host ports listed below. It never accepts a database path and has no runtime fallback to local files. Schema migration runs explicitly from the plugin lifecycle through the host-bound `core.plugin_storage` handle, in ordered transactional versions. `AccountingStore.for_testing(path)` exists only for isolated domain tests.

| Host port | Use |
| --- | --- |
| `core.plugin_storage` | Private durable store scoped by the host to plugin ID `accounting-manager`; migration versions 1–13 |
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

The request-context Core event API accepts authenticated client context. The plugin also registers the declared `deliver-domain-events` periodic task; the supervised Core `plugin_worker` composition must load the host-approved distribution and approve the task and event declarations. It drains financial events and, once the host approves the exact notification policies, publishes eligible notices through `publish_from_worker` with deterministic idempotency keys. Core resolves recipients and revalidates the active service and canonical Registry resource. If the worker composition is absent, local events/notices remain pending.

## Notifications (0.1.11 candidate)

This candidate requests exactly one notification policy: `accounting-manager.billing.customer-notice`, on `accounting-manager.platform-billing`, permission `accounting:read`, Registry type `financial-ledger`, guard `accounting.notice.eligibility`, audience `none`, channel `in_app` only. The Core composition must pin these exact fields. The manifest no longer declares either `admin-alert` notification or event. D-3 Superadmin suggestions remain visible as disabled, marked as awaiting Atlas approval; the backend rejects attempts to enable or manually queue them. Migration 11 disables legacy Superadmin reminder policies and marks already-pending admin notice rows as failed with `host_notification_approval_pending`, preserving their history.

The D-10 customer rule is seeded disabled. It can only notify authorized Core account members; a party contact email is never read or sent. Manual customer notices use the same event, show an editable preview, and are revalidated immediately before Core delivery. Only in-app delivery is requested. Email and both Superadmin audiences remain unapproved and disabled in this release. Autonomous tenant-books external contacts remain local drafts.

A manual notice POST creates a local `pending` outbox row only. The UI calls it “prepared locally; awaiting Core queue” until the worker receives a Core event ID; only then does the history say “queued in Core”. The Superadmin history for the selected account/ledger shows a non-negative attempt count and only allowlisted error codes. These diagnostics are hidden from client views. Scheduler success means the callback returned; it does not prove that every local notice was accepted by Core.

The worker uses the existing supervised `deliver-domain-events` task (60-second interval, 30-second timeout). Exact day offsets fire only on that calendar date; missed offsets are not sent as catch-up. The guard checks settlement/outstanding balance, cancellation, due-date drift, policy state, service association, and canonical Registry binding. Core revalidates recipient/service/resource immediately before inbox delivery. The customer's own context may poll the allowlisted aggregate status; `accepted` is not labelled delivered. Local and Core stores are independent, with no cross-store atomicity or exactly-once claim. Tests use synthetic accounts and a capture/reject mailer; no real recipient is contacted.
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

## Assistant Actions (0.1.15 experimental candidate)

The manifest declares three read actions (`receivables.list`, `receivables.aging`, `billing.summary`) and two write actions (`receivables.create`, `receivables.reverse`). Each declares `accounting-manager.platform-billing` and an operation mapped to Core OAuth scopes (`mcp:read` or `mcp:write`). Writes require Core confirmation. All target the validated `platform_customer` ledger and require one active Registry resource plus a matching active local ledger binding. Read output is purpose-built and contains no internal suppliers, expenses, costs, margins, or profitability. No action accepts an account, identity, service, or resource selector from model parameters. Customer IDs and entry IDs are resolved only inside the validated ledger.

Payment mutations (`payments.record`, `payments.confirm_report`, and `payments.reject_report`) are deliberately absent from the Assistant Action manifest and PluginManager registration. The Accounting store's payment receipts are local to the plugin and cannot reconcile Core's durable `uncertain` state; these operations remain available only through the existing Dashboard routes until a Core receipt resolver is integrated and tested.

Handlers use the Core v1 `AssistantActionContext` only during dispatch. They require the exact plugin, service key, action, live identity and selected account; resolve the canonical service ID and typed Registry resource through Core ports; and require the matching active local ledger binding, including its financial scope. Core revalidates the action, service association and Registry resource before each scoped authorization callback, and the plugin repeats resource authorization immediately before domain work. For `receivables.create`, the Accounting entry, local idempotency record, domain audit row and Core-command receipt commit in one Accounting transaction. Core's confirmation ledger and authorization coordinator remain separate stores; the read-only resolver reconciles their uncertain state from that durable domain receipt without redispatch. This prevents a second handler execution after a verified receipt but does not claim a distributed transaction across Core and Accounting.

Declaration is not activation: the adapter sets `approved_assistant_actions=()`; no Assistant Action is approved by this plugin. A trusted host must approve exact IDs, operations and confirmation classes via the current Core distribution contract. `resource_read_types=("financial-ledger",)` remains a separate trusted host approval. The synthetic Core broker vertical covers a confirmed write, durable receipt replay, revocation and uncertain/no-redispatch. This candidate remains disabled until host policy approval and final preflight.

Integration coverage uses the official Core manifest parser, PluginManager lifecycle, AssistantActionBroker, Resource Authorization provider and SQLite Resource Registry with synthetic accounts/data. The HTTP vertical also runs the real Core OAuth/PKCE endpoints and MCP Streamable HTTP server. End-to-end write tests use Core's durable action state store and a disposable Accounting SQLite store. No external payment or customer notification is performed.
