# Domain ownership consolidation — migration and cutover contract

**Status:** local integration candidate; no DEV migration, allowlist activation, or cutover was performed.

## Review result

The V1 `report_parity(operation_id, snapshot_id, checksum)` accepted a syntactically valid checksum from the plugin after a snapshot. It did not bind that value to an approved import plan, prove that target rows had committed, or read the target back. A dry-run digest could therefore satisfy the former retirement gate. The checksum-only path remains fail-closed with `domain_migration_import_evidence_required` and cannot authorize cutover.

This candidate adds a persisted, immutable Core-approved import plan, a narrow host callback to the active approved Domain Watcher instance, typed readback evidence, pre-cutover rollback recording, and a single authority marker. The Core validates the evidence against the approved snapshot, plan digest, counts, history digests, Registry snapshot and current writer/freeze state. The callback is not an independent Core read of plugin-private SQLite: it is code executed from the active host-approved plugin distribution, reading only that plugin's own store. This is a deliberate trust boundary. Approval of the port/distribution must therefore include review of the verifier implementation and exact artifact provenance. A plugin-supplied request field or generic declaration alone is never accepted as proof.

## Host-owned contract and approvals

The Core exposes two distinct, opt-in host ports to the `domain-watcher` source. Neither is activated by a plugin manifest alone:

| Port | Host callback surface | Purpose |
| --- | --- | --- |
| `core.domain_migration` | `migration_import_plan`, `migration_import_state`, `migration_writer_state`, `verify_import` | Read the immutable plan/state and invoke the bounded readback verifier |
| `core.domain_ownership_provider` | `domain_ownership_provider` | Provide the post-cutover canonical read view |

The Core's migration service independently requires an authenticated Superadmin with `admin:core` for plan approval, verification, snapshot and cutover operations. Plugin callbacks have a fixed host-plugin actor and are limited to the approved source, active instance and callback allowlist in `PluginManager.invoke_domain_plugin_hook`; this is not general plugin RPC. The host also rejects verifier evidence whose plugin version differs from the active host-approved manifest. The compatibility reader still revalidates the actual caller, selected account, active service association, permission and resource scope on each request.

Before any DEV use, the host must separately approve these port keys for the exact reviewed distribution and confirm the worker/runtime composition. The artifact digest/provenance is part of that host approval and distribution verification; it is not inferred from the plugin's self-reported version. A manifest cannot self-approve either port. The operational approval, allowlist activation and migration are out of scope for this local candidate.

## Required state machine

Every transition is persisted against one `operation_id` and audited. Invalid or interrupted transitions fail closed.

1. **`freeze_coordinated`** — Core domain writer is frozen; Domainer writer drains in-flight writes, freezes, and acknowledges the same operation.
2. **`snapshot_validated`** — complete immutable snapshot; adapter validates every section and whole-snapshot checksum, watermarks, pagination and expiry.
3. **`dry_run_complete`** — reconciliation report only. It is not import evidence and cannot authorize parity, retirement or cutover.
4. **`conflicts_resolved`** — ambiguous/rejected mappings are resolved or explicitly excluded; account/resource ownership remains unchanged.
5. **`plan_approved`** — authenticated Superadmin approves a canonical immutable plan digest bound to `operation_id`, snapshot ID/checksum, watermarks, selected crosswalk proposal IDs, expected canonical target digest and domain/history counts. Core reloads the snapshot and validates candidate rows, active services, Registry resource IDs/provider epochs/types and relations before persisting approval and audit.
6. **`import_in_progress`** — Domainer imports only that approved plan while both write authorities remain frozen. An interrupted operation is not inferred complete from a retry.
7. **`import_persisted`** — importer commits the transaction and reads committed rows back. It records a durable import marker; a generic plugin receipt or dry-run output cannot advance the Core state.
8. **`parity_verified`** — Core invokes the allowlisted `verify_import(operation_id, snapshot_id, plan_digest)` on the active approved plugin instance. The result is a bounded typed structure containing matching operation/snapshot/plan digests, snapshot checksum and watermarks, canonical target digest/count, history counts/digests, frozen writer state and plugin version. Core checks these against its persisted approved plan and current Registry/freeze state, then persists verification evidence itself. The target digest and history readback are computed from the plugin's committed store by the reviewed verifier implementation; Core does not open the plugin's private database or accept a caller-selected path/query/callback. Exact distribution provenance and verifier review are therefore required for this trust boundary.
9. **`cutover`** — one atomic Core control transition enables the Domainer read provider and retires the legacy Core reader while both writers are still frozen. The marker selects exactly one read authority; no dual-writer window is allowed.
10. **`post_cutover_validated`** — synthetic A/B reads through the compatibility facade, routes, Registry links and audit agree. Only then may the Core-gated Domainer writer transition to active and the operation be finalized.

The old `report_parity` method remains present only for compatibility and rejects checksum-only attestations. The plan approval and verifier APIs are exposed through the port adapter, not directly by a plugin-provided route payload. Plans and evidence are immutable per operation; conflicting retries fail rather than overwrite prior approval.

## Compatibility after cutover

`core.domain_ownership` remains the stable consumer-facing port. Before cutover, the directory reads the existing Core source. After the atomic retirement marker, it reads only the active Domainer provider through a Core-minted, request-scoped authorized context. It filters results to the caller's plugin/service and fails closed if the provider is unavailable; it never falls back to stale Core rows after retirement.

The integration candidate redirects the legacy Core domain association routes to the Domainer interface only after the cutover marker, and only if the provider plugin and its separate host port approval are active. Existing technical route IDs and permission checks are preserved; before that point routes continue their previous behavior. Domain monitoring routes (such as alerts/probes) are separate from domain ownership and are not redirected by this change.

The inspected Maily source did not consume `core.domain_ownership` directly; it uses its own email-domain/hosting-assignment paths and compatibility callbacks. The stable Core facade protects future/other consumers, but Maily's actual SMTP/domain behavior still needs a coordinated integration check before a DEV cutover. The commercial entry **“Domainer — Domínios”** should become the single visible entry only after route and feature parity is independently validated; no navigation metadata is changed by this candidate.

## Rollback and recovery

- **Before import:** keep the operation ID/audit; request Domainer unfreeze and its acknowledgement for the same operation, then unfreeze Core. Expired snapshots/dry-runs need no business-data restore.
- **After crosswalk staging, before import:** staged metadata is not authority. Explicitly supersede/discard it with an audited operation, then coordinate unfreeze.
- **After import, before cutover:** keep Core as sole read authority and keep both writers frozen. Domainer's importer verifies exact imported rows and dependencies before rollback; Core accepts only `rolled_back` evidence bound to the approved operation/plan. Core records rollback before allowing Domainer unfreeze, then Core can be unfrozen. If rollback cannot prove the state, remain frozen and recover forward; never restore a pre-import snapshot over uncertain plugin data.
- **Interrupted cutover:** read the durable Core marker and verified evidence, not process logs. If the marker is pre-cutover, follow pre-cutover recovery. If retired, Domainer is the only reader; complete forward validation.
- **After cutover:** a simple rollback or snapshot restore is prohibited because it can lose new Domainer writes. Recovery is forward-only. Returning authority to Core requires a separately designed and approved reverse migration: freeze Domainer and Core, take a new snapshot including post-cutover writes, reconcile and verify it into the target authority, then atomically switch the single authority marker. Both writers are never enabled together.

## Local integrated validation

The local candidate combines Atlas Core `bc70116` / integration `15d03a6` with Domain Watcher `b6b8e3c` and follow-up `9676969`; source worktrees were preserved. Synthetic integration tests use real Core stores/services, Registry, Domain Watcher importer and adapter with temporary SQLite databases and two accounts. They cover freeze, snapshot, dry-run vs approved plan, import commit/readback, Core evidence verification, rejection of early writer activation, cutover compatibility reads scoped to A/B, provider-unavailable fail-closed behavior, rollback before cutover and recovery/unfreeze. These tests do not instantiate the complete deployed Plugin Manager, browser shell or production-like service units, so they are not DEV operational certification.

Focused local validation: Core plugin hook approval test plus `tests.test_domain_routes`, `tests.test_domain_importer`, `tests.test_domain_migration_e2e`, `tests.test_domain_migration_adapter`, `tests.test_domain_migration_plugin`, `tests.test_domain_migration`, `tests.test_domain_ownership` and `tests.test_domain_watcher` — 102 tests passed, 1 skipped because the optional external Core candidate worktree was not supplied. The integrated E2E is synthetic and uses no commercial domains or accounts.

## DEV rehearsal and cutover gate

A future DEV dry-run requires separate operational approval. Use synthetic resources, a unique maintenance operation ID, coordinated freeze, complete snapshot, Domainer dry-run, conflict review and then coordinated unfreeze. It must not import, call parity/verification, retire legacy reads, alter Registry relations or change host allowlists.

An actual import/cutover requires a further explicit approval after exact distribution provenance, both separate host port approvals, verifier review, service/worker composition, Maily compatibility and the recovery plan are confirmed. No allowlist was activated and no DEV migration/cutover was performed by this candidate.
