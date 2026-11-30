# Host-owned review request — Accounting Manager 0.1.2

Target: Core API 1.1.0, Plugin Contract v1.0. Verified Core reference: `feature/core-resource-auth-multiservice-01` @ `65edf1fa19e4e758f77a5bc283ae9127e4f36777`; DEV release `atlas-core-resource-auth-multiservice-01-65edf1f`. This is a plugin capability request only; it does not change or activate Core configuration.

## Manifest identity and plugin permissions

- Plugin ID: `accounting-manager`
- API range: `1.1.0`–`1.1.0`
- Permissions: `accounting:read`, `accounting:manage`, `accounting:payments_manage`, `accounting:reports_read`
- Services: `accounting-manager.tenant-books`, `accounting-manager.platform-billing`
- Resource Registry type: `financial-ledger` v`1.0.0`, metadata `ledger_scope: string`
- Events: `accounting-manager.revenue.recorded`, `accounting-manager.expense.recorded`, `accounting-manager.payment.received`
- Periodic task: `deliver-domain-events`, interval 60 seconds, timeout 30 seconds

## Ports and scopes requested

| Port/capability | Required host scope |
| --- | --- |
| `core.plugin_storage` | Handle bound to this plugin ID; explicit migration API, transactions and connections (schema versions 1–6). No path/configuration supplied by the plugin. |
| `core.account_context` | Revalidated selected active account for authenticated Superadmin with `admin:accounts:view`. This context is not financial authorization by itself. |
| `context.resources.resolve_service_id` | Resolve each declared service against the validated account context, the operation permission and current active association on every request. |
| `core.service_entitlements` | `limits_for_service` for each declared service and operation permission; return only numeric limits, re-evaluated on every request. |
| `core.resource_authorization` | Multi-policy view bound to the plugin's declared services, `financial-ledger`, permissions and operations below. Grants remain session/account/service/resource/operation bound and are revalidated and revoked per request. |
| `context.resources.discover` | Host-approved `resource_read_types=("financial-ledger",)` on the trusted `PluginDistributionSpec`/`PluginSource`. The plugin only discovers existing active resources in the validated account context and filters by provider, resolved service ID and `ledger_scope`; it never registers a ledger during request handling. |
| `context.services.audit` | Official scoped AuditSink. Only sanitized operation metadata; no amount, customer names, descriptions or opaque grant reference. |
| `core.events` | Approved event IDs and permissions. Client-context enqueue and worker-context publishing only; retain Core idempotency and service/account revalidation. |
| Dashboard Shell / request middleware | Standard plugin menu/route composition, Core authorization and CSRF enforcement. |

Trusted composition entry must use `PluginDistributionSpec` for plugin `accounting-manager`, distribution `47flare-accounting-manager`, entry point `accounting-manager` → `accounting_manager:create_plugin`, module `accounting_manager`, manifest `accounting_manager/manifest.json`, `initialize_on_startup=True`, `port_keys` listed above, and explicit host allowlist `resource_read_types=("financial-ledger",)`. Do not derive or approve that read scope from the plugin adapter/manifest. No relation read scope is requested. Host provisioning must create the active account/service-bound Registry rows; ordinary plugin routes only discover and authorize them.

## Resource authorization policy matrix

The host should approve two independent policies, not one wildcard policy:

| Policy service key | Allowed ledger scope/resource ID | Permission → operation | Methods |
| --- | --- | --- | --- |
| `accounting-manager.tenant-books` | `tenant_books` | `accounting:read` → `accounting.read`; `accounting:manage` → `accounting.manage`; `accounting:payments_manage` → `accounting.payments_manage`; `accounting:reports_read` → `accounting.reports_read` | GET/HEAD for read/report; POST for mutations |
| `accounting-manager.tenant-books` | `platform_internal` (only the explicitly selected 47Flare account) | Same four operations and permissions | GET/HEAD for read/report; POST for mutations |
| `accounting-manager.platform-billing` | `platform_customer` | Same four operations and permissions | GET/HEAD for read/report; POST for mutations |

Each policy applies to an opaque, already-provisioned Resource Registry ID (`res_...`), not the public ledger-scope label. Resolve with `context.resources.discover("financial-ledger", permission=..., context=validated_account_context)` and require exactly one result whose `account_id`, `provider_id=accounting-manager`, resolved `service_id`, active status and metadata `ledger_scope` match the validated request. No result, duplicates, mismatch, inactive/revoked row or unknown service/resource pair must fail closed. A grant for one service must not revalidate under the other service. Client accounts do not receive Superadmin resource grants; they need ordinary request authorization and their own active service association. Ledger provisioning is an explicit host-owned operation, outside ordinary reads/writes; request handling must never call Registry `register` because that can create a new incarnation after revocation.

## Event and worker composition

Approve these event IDs only for their declared plugin operations: `accounting-manager.revenue.recorded` (`accounting:manage`), `accounting-manager.expense.recorded` (`accounting:manage`), and `accounting-manager.payment.received` (`accounting:payments_manage`). Payload includes a hashed reference only, never financial values or personal data.

Include `deliver-domain-events` in the authorized generic Core periodic-task composition for this plugin. The trusted distribution spec must approve the exact task declaration and event IDs/permissions; the generic `core.plugin_worker` composition loads the approved spec, enabled plugin and manifest declarations, derives the `PeriodicTask` and handler registered once through `context.register_periodic_task`, and runs it in worker mode. No worker-specific adapter or scheduler change is requested. Pending plugin outbox rows retain the account and Core-resolved service ID captured with the financial operation; `publish_from_worker` revalidates that account/service/plugin association before accepting each event. Platform customer ledger maps only to `accounting-manager.platform-billing`. If the worker/task is unavailable, pending plugin outbox rows remain pending. Core acceptance means enqueued, not delivered to a consumer; independent plugin/Core stores do not provide cross-store atomicity or exactly-once delivery.

## Review sequence

1. Review the attached/source manifest, distribution entrypoint and this exact capability matrix. The trusted host composition must set `resource_read_types=("financial-ledger",)` explicitly; it must not derive approval from the manifest or adapter.
2. Provision one active `financial-ledger` Registry resource for each required `(account, service, ledger_scope)` and never let ordinary requests recreate revoked resources.
3. Approve or deny each service policy, port, permission, event and periodic task through the established host-owned distribution and composition process.
4. Return the approved capability/distribution reference and limits. The plugin side will then run the official manifest/distribution verifier; DEV install remains a separate explicit host operation.
