# Atlas review response — Accounting Manager 0.1.1

Reference contracts: Plugin Contract v1.0 and Core API 1.1.0 from the DEV source snapshot `bf1ca98cbd9cfe40beee201f406a3c1a3dc5f97f`. This is a plugin-side correction; no Core code is changed.

## Previous findings

1. **Manifest:** corrected to Core's typed `PluginManifest`: list-shaped configuration schema (empty because host settings are not needed), no unsupported manifest keys, declared `events`, namespaced service keys, and a versioned `financial-ledger` resource type used for scoped Superadmin grants. The integration suite loads it through `core.plugin_registry.manifest_from_mapping`.
2. **Storage and migrations:** removed `database_path` and `platform_account_id`; runtime initialization requires `core.plugin_storage` and calls its sequential migration API. Local path storage is available only through the explicit `for_testing()` test constructor. Missing storage aborts actual PluginManager activation.
3. **Authorization and entitlements:** each request checks authenticated identity, validated client or Superadmin account context, Core route permissions, active service association, current Core numeric entitlements and limits. Superadmin operations call and revalidate/revoke `core.resource_authorization` for a ledger-scoped resource ID. Unknown roles, missing contexts, permission/service denies and revocations fail closed. The test suite uses the official Core entitlement and resource-authorization providers.
4. **Financial scope separation:** platform internal, platform billing and customer-owned books have separate scope keys. Client billing uses a dedicated backend projection and template; client billing CSV contains receivable totals only. Tests seed an expense canary and verify it is absent from rendered pages, CSV and forbidden customer expense routes.
5. **Audit and events:** local domain audit and outbox writes share the ledger transaction. Host audit uses the Core `PluginAuditSink`. The local outbox is idempotent and sends only hashed event references; Core enqueue is idempotent. Superadmin events are drained by the declared supervised periodic task through the worker-context event publisher. There is no claim of cross-store atomicity or exactly-once delivery.

## Open host-owned compatibility requirement

The current Core `ResourceAuthorizationProvider` binds one `PluginResourceAuthorizationPolicy` per plugin ID, including one service key. Accounting Manager declares and resolves both `accounting-manager.tenant-books` and `accounting-manager.platform-billing`, while Superadmin operations require scoped grants in either service. A host policy bound to `tenant-books` can authorize `platform_internal` and `tenant_books`; it cannot authorize Superadmin `platform_customer` through the same provider view. Do not work around this by authorizing against the wrong service. The Core host must approve multiple service-key policies per plugin, or an equivalent request-scoped resolver, before that administrative view can be enabled.

The Core event publisher in a request context requires client identity. This is handled by the declared periodic task and the Core supervised worker's `publish_from_worker` API; host deployment still needs to enable that worker composition. The worker never impersonates a client.

Until those two host conditions are satisfied and integration-tested against the exact host composition, Accounting Manager 0.1.1 is not ready for Atlas approval, GitHub publication, installation or DEV distribution.
