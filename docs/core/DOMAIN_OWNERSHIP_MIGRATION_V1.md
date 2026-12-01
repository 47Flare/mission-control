# Domain Ownership Migration V1 (candidate; parity fail-closed)

**Status:** implementation candidate on `feature/domainer-consolidation-03`; not deployed or approved for a DEV data migration. The existing Core ownership UI and read-only `core.domain_ownership` port remain in service.

## Purpose and boundary

This contract prepares a controlled reconciliation between Core's legacy ownership records and Domain Watcher's domain inventory. It is not a third domain inventory, does not transfer ownership, and does not write to Resource Registry. All imports and cutover decisions remain with a later, separately approved operation.

Package assignments, service entitlements, permission grants/denies and revocation history remain in their current Core stores and are not rewritten by snapshot or staging. Resource and relation IDs are preserved by staging references only. The later import must continue resolving the current entitlement and authorization state by account/service at execution time; a crosswalk never carries a grant to another account or changes a grant.

The host provides `plugin_ports["core.domain_migration"]`. PluginManager scopes it through `for_plugin(plugin_id)` and the view currently permits only `domain-watcher`. The runtime host catalog must explicitly approve this exact port for Domain Watcher. A manifest declaration alone cannot approve it. The current Core candidate does not change the private runtime catalog or grant the port to any active plugin.

## Superadmin operations

Routes under `/dashboard/admin/core/domain-migration` require an authenticated Superadmin, `admin:core`, and CSRF on POST:

| Route | Effect |
|---|---|
| `GET /status` | Read persisted freeze status. |
| `POST /freeze` | Freeze all Core ownership writes; body contains a required reason. Returns an operation ID. |
| `POST /snapshot` | Create an immutable snapshot for the current operation after Domain Watcher acknowledged `frozen`. |
| `GET /snapshots/{id}` | Read manifest, checksums, watermarks and expiry. |
| `GET /snapshots/{id}/{section}?cursor=&limit=` | Read a bounded page (maximum 100). |
| `POST /snapshots/{id}/crosswalk` | Stage up to 500 proposals for review. Does not mutate Registry. |
| `GET /snapshots/{id}/crosswalk` | Read staged proposals. |
| `POST /unfreeze` | Resume Core writes only after Domain Watcher reports `unfrozen` for the same operation. |
| `POST /retire-legacy-reads` | Explicitly retire the legacy read port after a complete snapshot, plugin parity attestation and both writers frozen. Requires exact confirmation `RETIRE_CORE_DOMAIN_SOURCE`; not used in this mission. |

Every operation is audited through the existing Core audit sink. Audit failure rejects the operation or response; routes return fixed allowlisted error codes only. No raw TXT challenge is exported. Actor identifiers in the export are pseudonymized. Snapshots expire after 24 hours by default (bounded 5 minutes–7 days), and expired snapshots cannot be read or staged against.

## Freeze protocol

1. Superadmin records a reason and freezes Core writers. This durable flag is in `domain-ownership.sqlite3` and survives process restart.
2. Core routes and internal writer methods reject mutations while frozen. Reads continue; pending verification expiry is deferred while frozen so a read does not mutate the frozen dataset.
3. Domain Watcher must stop its writers and call its scoped port `report_writer_state(operation_id=..., state="frozen")`.
4. Only then may Core take the snapshot. Crosswalk staging requires both writers frozen for the same operation.
5. To roll back before cutover, Domain Watcher first reports `unfrozen`; Superadmin then calls `/unfreeze` with the operation ID and a reason.
6. The old `report_parity(checksum)` method is now a compatibility tombstone and always rejects with `domain_migration_import_evidence_required`. A dry-run or plugin-supplied checksum is not proof of import. The startup schema upgrade clears any checksum written by the old contract. Retirement remains unavailable until a later host-owned verifier contract records persisted-import evidence. Registry watermark validation remains an additional gate, not a substitute for import proof.

The plugin-side acknowledgement is a trusted host port and is available only after private host allowlisting. The current Domain Watcher candidate has not yet integrated this port or writer freeze; until that work is reviewed and composed, the complete freeze protocol cannot run. The whole Mission Control is never placed in maintenance.

## Snapshot schema

Schema version 1 has six sections:

- `core_domains`: canonical domain, account, state, verification method/time/expiry, attempt count, historical Core ID, and challenge digest only while pending. Actor references are hashed; administrative free-text reason and raw challenge are omitted.
- `core_service_links`: existing link IDs, plugin, service/resource IDs and type, account, state and timestamp.
- `core_ownership_events`: Core event history with pseudonymous actor hashes.
- `registry_resources`: only Domain Watcher `domain` and Maily `maily.domain` records, preserving canonical IDs, account, provider epoch/status/revision/service and only the allowlisted FQDN metadata field.
- `registry_relations`: relations referencing those resource types, preserving IDs and endpoint/type/status/epoch facts.
- `registry_audit`: Registry audit entries for the selected resource and relation IDs; it contains no arbitrary metadata payload.

Each section has count and SHA-256; the manifest also has a deterministic whole-snapshot SHA-256, creation/expiry, operation ID and Core/Registry audit watermarks. Rows are stored before the manifest is marked complete, in one Core SQLite transaction. Pages are immutable, ordered and bounded. Snapshot integrity is currently validated through persisted section/whole checksums at creation; consumers should verify them when assembling all pages. The snapshots are private Core data and are not an unrestricted Registry export API.

The Core and Registry are separate SQLite databases. The snapshot reads each database in a consistent SQLite transaction after Core and plugin writer acknowledgement; it records Registry/Core audit watermarks. There is no global transaction across both files. A future cutover must also freeze or otherwise establish a stable Registry writer boundary and reconcile changes against these watermarks. This candidate deliberately does not claim a cross-database atomic point-in-time cutover.

## Crosswalk staging

Each proposal must name an existing source Core ID (or `null` for plugin-only rows), plugin domain ID, account, canonical domain and Registry resource ID. Core canonicalizes the domain and checks both source and Registry facts against the snapshot, including account equality, provider, type, active status, provider epoch, allowlisted metadata and active service. Unknown, inactive, stale, cross-account or mismatched proposals are recorded `rejected` with a fixed reason code. Valid proposals remain `pending_review`; duplicate mappings are flagged for review. The operation never calls Registry `register`, `update`, `invalidate`, `relate` or `unrelate`.

Conflicts are not auto-resolved. No proposal can move a resource between accounts. Staging is idempotent on snapshot/plugin-domain/resource identity and returns the persisted proposal ID.

## Plugin Storage v1→v2 validation

Core's existing `core.plugin_storage` port scopes storage by plugin. Its `SQLitePluginStorage.migrate()` runs contiguous migrations under `BEGIN EXCLUSIVE`, rejects downgrade/missing versions, verifies the migration retains the transaction and commits `user_version` atomically; exceptions roll back schema and data. The Domain Watcher candidate migration adds a sidecar `domain_classifications`, inserts one classification per existing domain with `INSERT OR IGNORE`, and leaves existing domain/monitor identifiers and rows intact. A synthetic lifecycle test is required against the Core provider before the plugin release is composed. No DEV plugin database is migrated by this candidate.

## Legacy routes and read compatibility

The Core candidate still registers `register_domain_routes()` in standalone composition. The Core administrative and client domain pages are mounted and remain the legacy write authority; they have not been disabled or redirected. Removing them before parity is unsafe.

The existing `core.domain_ownership` capability is still read-only and independently host-approved per plugin. The candidate has a persistent `legacy_read_retired` marker, but this version cannot set it: the former checksum-only path is disabled. A future cutover must install the host-owned Domainer read adapter before retirement, so legacy Core routes and port consumers switch to the current Domainer authority without a stale parallel inventory. This mission does not invoke retirement. The old routes remain mounted and functional until import proof, read-adapter readiness, and cutover are separately approved.

## Verification state

This branch has synthetic Core tests for durable freeze, blocked writes with continuing reads, snapshot pagination/manifest checksums, plugin acknowledgement, audit requirement, scoped port and rollback. It is not published to DEV. The Domain Watcher consolidation commit is `6ea62e6197d2354ada117c5a3f7463f9cbb130b2` on `feature/domain-watcher`; it has not been merged, installed or migrated. No customer data, Registry rows, DNS, plugin storage or runtime configuration was changed.
