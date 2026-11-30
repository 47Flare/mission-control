# Host-owned requirements for Accounting Manager 0.1.1

Target: Core API 1.1.0 / Plugin Contract v1.0, DEV runtime reference `bf1ca98cbd9cfe40beee201f406a3c1a3dc5f97f`. The plugin does not change Core. These are pre-approval requirements for a compatible allowlist and install composition.

## Required scoped ports

| Port | Plugin request | Required scope |
| --- | --- | --- |
| `core.plugin_storage` | Host storage handle | Bound to `accounting-manager`; supports explicit migrations 1–6, connection and transactional APIs |
| `core.account_context` | `SuperadminAccountContextResolver` | Active account plus current `admin:accounts:view` authorization on every resolution |
| `core.service_entitlements` | `AccountServiceEntitlements` view | Declares both service keys and the plugin permissions; resolves active service each call and returns numeric limits |
| `core.resource_authorization` | `SQLiteResourceAuthorizationProvider` scoped view | Resource type `financial-ledger`; operations below; grants are session/resource/operation bound, revalidated and revoked per request |
| `core.events` | `SQLitePluginEventOutbox` view | Declares event IDs and permissions; client calls enqueue through `publish`; worker task calls `publish_from_worker` with stored service ID and Core revalidation |

The plugin also requires the Core-scoped Resource Registry view with `resolve_service_id`, Core request authorization, `PluginAuditSink`, Dashboard Shell composition and the standard CSRF guard.

## Services and authorization operations

Manifest service keys:

- `accounting-manager.tenant-books`
- `accounting-manager.platform-billing`

Manifest resource target: `financial-ledger`, with `resource_id` equal to one of `platform_internal`, `platform_customer`, `tenant_books`. The host resource validator must bind that identifier to the active account and the service association supplied by the grant request.

Required operation policies are:

| Operation ID | Plugin permission | HTTP methods | Service key |
| --- | --- | --- | --- |
| `accounting.read` | `accounting:read` | GET, HEAD | Selected service for the requested ledger |
| `accounting.manage` | `accounting:manage` | POST | Selected service for the requested ledger |
| `accounting.payments_manage` | `accounting:payments_manage` | POST | Selected service for the requested ledger |
| `accounting.reports_read` | `accounting:reports_read` | GET, HEAD | Selected service for the requested ledger |

## Blocking Core policy shape

Core API 1.1.0 `SQLiteResourceAuthorizationProvider` selects a single `PluginResourceAuthorizationPolicy` by plugin ID. One policy carries only one `service_key`. Accounting Manager needs Superadmin operations against both service keys, and the plugin intentionally fails closed if the selected key is not covered by the host grant policy.

Please provide a host-approved scoped provider that can resolve multiple policies for one plugin by `(service_key, resource_type, operation)`, while preserving per-call account, service, permission, session and resource revalidation; alternatively provide an equivalent host-owned authorization resolver with those same bindings. Do not make the plugin authorize `platform-billing` work using a `tenant-books` grant.

## Worker and lifecycle

Manifest task `deliver-domain-events` runs every 60 seconds with a 30-second timeout. Its handler is registered through `context.register_periodic_task` and drains the plugin-local outbox with `context.events.publish_from_worker`. The worker's event port must be in worker mode and validate the live account/service association for every enqueue. Local outbox status changes to `enqueued` only after Core accepts the idempotency-keyed event. It does not claim downstream delivery or cross-store atomicity.

The host must include this task in the supervised plugin worker composition and approve the event IDs (`accounting-manager.revenue.recorded`, `accounting-manager.expense.recorded`, `accounting-manager.payment.received`) and permissions. Event payload contains only a hashed reference, never monetary values, customer names or descriptions. If the worker is unavailable, the plugin preserves pending local rows and does not mark them as enqueued.

## Approval boundary

Do not allowlist, install or distribute the wheel until the multi-service Superadmin authorization policy is resolved and verified with the real host composition. DEV worker installation/activation is a separate host operation; this plugin package does not perform it.
