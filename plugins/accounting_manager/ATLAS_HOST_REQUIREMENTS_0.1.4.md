# Host-owned requirements — Accounting Manager 0.1.4

## Existing capabilities used

- Services: `accounting-manager.tenant-books` and `accounting-manager.platform-billing`, each with an independent resource policy.
- Resource type: `financial-ledger` v1.0.0, metadata `ledger_scope: string`.
- Permissions: `accounting:read`, `accounting:manage`, `accounting:payments_manage`, `accounting:reports_read`.
- Resource operations: `accounting.read` (`GET`, `HEAD`); `accounting.manage` (`POST`); `accounting.payments_manage` (`POST`); `accounting.reports_read` (`GET`, `HEAD`). Approve separately per service, no cross-service fallback. `platform_internal` uses a host-bound, membership-free 47Flare account resolved through `core.platform_context` using the existing `tenant-books` service key; `platform_customer` uses `platform-billing`; customer-owned books use `tenant-books`.
- Ports: `core.plugin_storage`, `core.account_context`, `core.platform_context`, `core.service_entitlements`, `core.resource_authorization`, `core.events`; scoped `context.resources.resolve_service_id`, `discover` and explicit POST-only `register`; `context.services.audit`.
- Resource read scope: trusted host composition must explicitly approve `resource_read_types=("financial-ledger",)`; do not infer it from the manifest or adapter.
- Events: `accounting-manager.revenue.recorded`, `accounting-manager.expense.recorded` (`accounting:manage`); `accounting-manager.payment.received` (`accounting:payments_manage`). Periodic task: `deliver-domain-events`, every 60s, timeout 30s.
- Setup link: shown in the existing Accounting Overview only for Superadmin; no new manifest navigation entry. Both GET/POST remain server-authorized; POST also requires Core CSRF.

## Provisioning behavior and host dependency

The plugin stores a local pending operation before calling the Core Registry, uses a stable external reference, then commits the opaque returned ID. Registry and plugin storage are separate transactions. A later POST can recover a Core-success/local-commit-failure only when the Registry returns the same active resource and the original idempotency tuple. Global keys reject reuse across account/scope/service/actor/action. A compare-and-set permits one Registry call under concurrency.

Core `discover()` is active-only. It cannot prove a missing resource is revoked or prove there is no historic revoked row for a scope never bound locally. The plugin denies recreation after any local binding/attempt and exposes no new-incarnation switch. Atlas must provision only clean synthetic DEV accounts for first-time explicit setup, or provide an approved status/reconciliation contract before requiring the plugin to distinguish revoked from unavailable. No direct Core database access is requested.

The trusted `PluginDistributionSpec` must approve `core.platform_context` and bind `accounting-manager.tenant-books` only to the internal membership-free account, in addition to the existing ports, service associations/entitlements, both independent resource policies, resource read type, exact event IDs/permissions, and periodic task. No third service is added. There is no request to modify Core or install the candidate as part of this package.
