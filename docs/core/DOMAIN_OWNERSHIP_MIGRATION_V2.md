# Domain ownership consolidation — migration and cutover contract

**Status:** local integration candidate; no DEV migration, allowlist activation, or cutover was performed.

## Review result

The V1 `report_parity(operation_id, snapshot_id, checksum)` accepted a syntactically valid checksum from the plugin after a snapshot. It did not bind the value to an approved import plan, prove that target rows had committed, or read the target back. A dry-run digest could therefore satisfy the former retirement gate. This is not sufficient evidence for authority cutover.

The Core candidate disables that checksum-only path. `report_parity` now fails closed with `domain_migration_import_evidence_required`; schema upgrade clears legacy checksum fields and sets `plugin_import_verified=0`; `retire_legacy_reads` requires that bit in addition to the existing snapshot, freeze, plugin acknowledgement and Registry watermark checks. No current API sets the bit, intentionally. Thus retirement cannot succeed until the verifier protocol below is implemented and approved.

## Required state machine

Each transition is persisted against a single `operation_id` and audited with the initiating identity or the fixed host-plugin actor. Invalid transitions fail closed.

1. `freeze_coordinated`: Core writer frozen, Domainer writer drained/frozen, both acknowledgements refer to the same operation.
2. `snapshot_validated`: complete immutable snapshot; all section and whole-snapshot checksums, watermarks and expiry verified by the adapter.
3. `dry_run_complete`: reconciliation report and proposed import plan produced. This state is informational and cannot authorize cutover.
4. `conflicts_resolved`: all rejected/ambiguous mappings resolved or explicitly excluded; account/resource ownership remains unchanged.
5. `plan_approved`: Superadmin approves an immutable plan digest, snapshot ID/checksum, watermarks, selected crosswalk proposal IDs, expected canonical target digest and record counts. Approval records actor, authorization result and time.
6. `import_in_progress`: Domainer imports only the approved plan while both write authorities remain frozen. An interrupted operation stays here and is never inferred complete from retries.
7. `import_persisted`: Domainer has committed the import and provides a request to the host verifier. A plugin-supplied receipt alone does not move the state.
8. `parity_verified`: a host-owned verifier bound to the active, host-approved Domain Watcher distribution reads the committed rows through a plugin-scoped read-only storage handle and independently recomputes canonical digest/counts. Core compares them with the approved plan and verifies the unchanged snapshot/watermarks, Registry IDs/relations and current freeze acknowledgements. The verifier result is bound to operation, snapshot, plan digest, plugin distribution digest and verifier version. Any mismatch rejects.
9. `cutover`: one atomic Core control transition enables the Domainer read adapter and retires the legacy Core reader while both writers remain frozen. There is never a window with two writers.
10. `post_cutover_validated`: authorized A/B reads, routes, Registry links and audit agree with the verified import; only then may the Domainer writer be unfrozen and the migration finalized.

The verifier callback must be registered by the host from the verified plugin instance during composition; the request body cannot supply a callback, storage path, SQL, expected digest or verifier identity. It must not expose the plugin database to Core or read another plugin's storage. The host invokes a narrow `verify_import(operation_id, snapshot_id, plan_digest)` interface and accepts a bounded, typed result only. Core verifies the callback is from the active approved distribution and stores the result itself. Until the plugin implements that interface and the host composes it, parity and cutover remain unavailable.

## Compatibility after cutover

The Core `core.domain_ownership` port remains the stable consumer-facing contract. Its host-owned directory must become a compatibility facade: it revalidates the caller identity, selected account context, service association, permission, active plugin and audit on every read, then resolves the canonical domain view from the active Domainer provider. It must not serve a stale Core inventory after cutover, fall back to cached rows if Domainer is unavailable, or disclose cross-account/resource data. Before cutover it continues to read the current Core source. The cutover marker chooses exactly one read authority.

Code inspection of the Maily `agent/maily` worktree found legacy consumers at `/dashboard/domains`, `/dashboard/client/domains`, and compatibility functions in `domain_manager.py`/`email_manager.py`; the inspected Maily source does not call `core.domain_ownership` directly. Maily's domain ownership checks also use its own email-domain/hosting-assignment data. Therefore a future integration must test both the Core port facade and these legacy routes/callbacks, and coordinate with Maily before redirects. Keep existing technical endpoint IDs; once parity is independently verified, old domain routes can forward to the single commercial entry **“Domainer — Domínios”** while retaining current permission checks. Do not remove routes or duplicate menu entries before route parity is established.

## Rollback and recovery

- **Before import:** ask Domainer to unfreeze and acknowledge the same operation, then unfreeze Core. Snapshot and dry-run can expire; no business rows need restoration.
- **After crosswalk staging, before import:** retain the audit trail, discard or supersede the staged plan through an explicit operation, then coordinated unfreeze. Staged metadata is not authority.
- **After import, before cutover:** keep Core as sole authority and both writers frozen. Prefer a verified compensating/reverse import that preserves IDs/history. If import is proven not visible and the plugin's transaction rolled back, record that evidence before unfreezing. Never overwrite plugin storage with a snapshot restore while uncertain.
- **Interrupted cutover:** recovery reads the durable state and verified receipt, not process logs. If the atomic authority marker remains pre-cutover, recover as above. If it is post-cutover, keep Domainer as the only reader/writer and complete forward validation or a separately approved reverse migration.
- **After cutover:** a snapshot restore is unsafe because it loses Domainer writes made after cutover. Freeze Domainer and Core, take a new forward snapshot, preserve post-cutover events, reconcile them into the chosen authority, then perform a reviewed reverse cutover with an atomic single-writer marker. Never reactivate both writers together.

## Current validation and remaining work

The integrated local candidate combines Atlas Core `bc70116` with Domain Watcher `b6b8e3c`. Synthetic Core tests reject premature checksum attestations, preserve legacy reads and allow the safe pre-import rollback. The Core/Domain Watcher compatibility runner validates the real Core snapshot contract, paging, checksums and watermarks using temporary SQLite files. This is preparation only: the current Domain Watcher `run_dry_run` returns `planned_only_not_reported`; no approved import plan, importer, host verifier callback, Domainer read port, cutover API or post-cutover route adapter exists in `b6b8e3c`. No migration/cutover can be validated end-to-end until those pieces and their host approvals are implemented.

The DEV dry-run should be a read-only rehearsal after a separate approval: use a maintenance operation ID, coordinate freezes, take and validate the snapshot, run the Domainer dry-run, compare the proposed crosswalk, then unfreeze both writers. It must not call `report_parity`, retire reads, import, or change Registry relations. Capture only sanitized operation/snapshot/checksum/watermark/count evidence. A real import/cutover requires a new explicit approval after the verifier, facade and rollback tests pass.
