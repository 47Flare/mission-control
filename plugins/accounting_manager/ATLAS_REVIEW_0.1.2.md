# Atlas review package — Accounting Manager 0.1.2

Target Core API 1.1.0 / Plugin Contract v1.0. The authorization integration was verified against Core branch `feature/core-resource-auth-multiservice-01`, commit `65edf1fa19e4e758f77a5bc283ae9127e4f36777` (release `atlas-core-resource-auth-multiservice-01-65edf1f`). No Core source was changed.

## Resolution of the previous Atlas findings

1. **Manifest:** uses the official `PluginManifest` shape, list-shaped (empty) `configuration_schema`, namespaced plugin configuration convention, official `events`, services `accounting-manager.tenant-books` and `accounting-manager.platform-billing`, a `financial-ledger` resource type and the `deliver-domain-events` periodic task. The exact Core parser accepts it.
2. **SDK adapter:** `core_adapter.py` uses the official parser and source lifecycle; requested ports are limited to host capabilities actually used by the plugin.
3. **Storage/migrations:** no configurable database path or runtime local fallback. Activation requires `core.plugin_storage`; lifecycle explicitly runs ordered migrations 1–6 through the host handle. `for_testing()` is isolated to unit tests.
4. **Identity, authorization and entitlements:** every request resolves a validated client or Superadmin account context, service association and numeric entitlement. Route permission and CSRF checks remain server-side. Superadmin resource grants are authorized, revalidated and revoked by Core; missing context, deny, revocation or unavailable capability fails closed.
5. **Multi-service Superadmin access:** each host-approved service policy is independently bound to `(plugin_id, service_key, resource_type)`. Finalizer revalidation passes `service_key` and `resource_type` from the validated access context. Integration tests prove Superadmin can use both approved policies and a grant issued under `tenant-books` cannot be reused under `platform-billing`.
6. **Financial scope separation:** internal platform books, platform customer billing and customer-owned books have distinct scopes. Customer billing uses a dedicated backend projection/template and isolated CSV; tests assert internal supplier costs and margins do not appear.
7. **Audit and events:** local audit/outbox records are transactional with ledger changes; Core `PluginAuditSink` is used for host audit. Core event publication is idempotency-keyed and carries only hashed references. The periodic task is registered through the generic Core lifecycle; no plugin-specific scheduler was added to Core. No cross-store atomicity or exactly-once delivery is claimed.
8. **Dashboard integration:** navigation, Dashboard Shell routes, PT/EN UI, server-side permissions and CSRF are exercised through the official PluginManager in tests. Runtime DEV installation and visual approval have not been performed.

## Review boundary

This package is submitted for host-owned review of the manifest, policies, ports/scopes, service entitlements, event IDs and periodic task composition. It is not installed or enabled. Host approval must separately configure the two service policies, resource/account bindings, event allowlist and worker task membership before the official preflight or DEV installation.

## Evidence

The integration suite uses the actual Core source at the commit above, including the official parser, PluginManager, `SQLiteResourceAuthorizationProvider`, `AccountServiceEntitlements`, `SuperadminAccountContextResolver`, host storage, resource registry, audit sink and event outbox. Account fixtures, identities and financial entries are synthetic. The committed test report is produced by running `tests/accounting_manager` with that Core source tree first on Python's import path.
