# Core domain ownership migration v2

**Implementation:** Core DEV release `atlas-domainer-append-only-e7dc804`
(with client shell and ownership link validation from
`atlas-client-experience-core-1e231b1`).
**Scope:** contract and operator handoff only. It does not authorize a DEV
data migration, Domainer activation, or cutover.

## Trust boundaries and host approval

The host-owned standalone catalog at
`/opt/47flare-core-standalone/instance/plugins.json` is the port approval
plane. `port_keys` are read only from this private catalog; a plugin manifest
cannot approve itself. The loader separately verifies the installed
distribution, entry point, module and manifest. Plugin lifecycle state,
service association, permissions, Registry scope and resource liveness remain
independent gates.

The two capabilities are distinct:

| Capability | Core contract | Exposure |
|---|---|---|
| `core.domain_migration` | `DomainOwnershipMigrationView` | Narrow plugin view bound to `domain-watcher`; it does not expose administrative resolution methods. |
| `core.domain_ownership_provider` | approved plugin hook `domain_ownership_provider` | Core calls the active provider through a host-owned hook after authorization; it is not an unrestricted Registry or storage port. |

On 2026-12-15 the active catalog entry for `domain-watcher` did **not** include
either capability. No allowlist change is included in this release. Approving a
future Domainer distribution must be a separate reviewed host operation tied to
its exact distribution identity/version and must add only the two reviewed
keys to that entry. Do not copy the plugin manifest's `port_keys` into the host
catalog automatically.

The supported current configuration mechanism is the private catalog plus a
new Core process composition, as described in
`PLUGIN_INSTALL_UNINSTALL_V1.md`. Back up the catalog before an approved
change, validate it with the Core loader/preflight, record the exact
distribution, old/new hashes, operator, reason and operation ID in the
deployment record, and retain the prior catalog for rollback. There is no
standalone HTTP API that edits this catalog. A catalog edit must not be
presented as an audited runtime approval unless its operator record and
resulting composition are verified.

## Migration port contract

The plugin view is obtained from the Core composition as
`plugin_ports["core.domain_migration"]` only when the exact host source has the
port and the plugin requests the fixed binding `domain-watcher`. Its current
methods are:

```python
report_writer_state(*, operation_id, state)
report_parity(*, operation_id, snapshot_id, checksum)
snapshot_manifest(snapshot_id)
read_snapshot_page(*, snapshot_id, section, cursor=0, limit=100)
stage_crosswalk(*, snapshot_id, proposals)
staged_crosswalk(*, snapshot_id)
crosswalk_resolutions(*, snapshot_id)
approve_import_plan(*, operation_id, snapshot_id, plan_digest)
assert_import_plan_approved(*, operation_id, snapshot_id, plan_digest)
verify_import(*, operation_id, snapshot_id, plan_digest)
record_import_rollback(*, operation_id, snapshot_id, plan_digest)
assert_writer_unfreeze_allowed(*, operation_id)
```

The Superadmin Core routes own the administrative actions: freeze, snapshot,
crosswalk resolution, plan approval, rollback and retirement of legacy reads.
POST routes require an authenticated Superadmin, `admin:core`, and CSRF. The
plugin cannot resolve its own crosswalk proposals, choose a different account
or service, or write directly into the Core Registry.

The operational sequence is:

1. Coordinate a single operation ID and freeze both Core and plugin writers.
2. Create and validate a complete immutable snapshot; retain its checksum,
   event watermark and Registry audit watermark.
3. Generate a dry-run reconciliation plan and stage ambiguous proposals.
4. Resolve proposals through the Core Superadmin route. Core verifies the
   source domain, active account/service, current provider epoch, resource
   type/ID, exact FQDN metadata and ownership. Resolutions are appended and
   audited without free-text reasons or raw resource identifiers in the
   shared audit sink.
5. Approve a plan bound to the operation, snapshot checksum/watermarks,
   crosswalk revision and exact resolution IDs. Any new proposal/decision
   advances the revision and makes an older plan stale.
6. Import into the Domainer store while both writers remain frozen.
7. Verify post-import parity; only a verified plan may proceed to the
   host-controlled cutover state transition.
8. Retire the legacy read source and enable the approved provider as the sole
   writer. Validate reads and links through Core before releasing the freeze.

A dry-run checksum or a plugin callback that repeats the approved digest is
not proof that rows were durably persisted. In the current implementation,
`verify_import` checks the plugin's reported evidence against the plan,
snapshot, watermarks and expected target digest, then records that report in
Core. It does not independently attest Domainer's persisted store. **Therefore
this release is not cutover-ready.** Before migration/cutover, add an
independently verifiable import receipt or read-back proof, bound to operation,
snapshot, approved plan, target-state digest/count, Registry relations, freeze
state and the authenticated actor. Verification must use a narrow host-owned
provider/receipt contract; Core must not inspect Domainer's private database.

## Crosswalk, resource links and ownership reads

The Core route is
`POST /dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/crosswalk/<proposal_id>/resolve`.
The corresponding `DomainOwnershipMigrationView` can stage proposals and read
the latest decisions, but cannot resolve them. Core rejects cross-account,
inactive, stale-epoch, mismatched-service/type/provider/resource and duplicate
links. The decision history is append-only and the current Core release
enforces it with SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers.

`core.domain_ownership_provider` is an approved hook. Its provider callback is
limited to the active `domain-watcher` source. The Core consumer revalidates
identity, account context, service, permission, plugin state and each Registry
resource before and after the provider call. It rejects duplicate or malformed
links and verifies allowlisted domain metadata. When the legacy read source is
retired, the Domainer provider is the sole source; Core does not silently fall
back to the legacy inventory.

## Rollback boundary

- **Before import:** unfreeze the plugin and Core using the same operation ID;
  retain the snapshot and audit history.
- **After staging, before import:** discard only the uncommitted plan by
  invalidating it with a new crosswalk revision; preserve proposal/decision
  history.
- **After import, before cutover:** use the plugin's verified rollback
  operation while frozen, record rollback in Core, verify state, then unfreeze.
- **Interrupted cutover:** keep both writers frozen until the operation state,
  legacy-read retirement marker and provider state are reconciled. Never
  activate two writers.
- **After cutover:** use forward recovery. Do not restore the old snapshot over
  new Domainer writes. Reconcile/forward-import post-cutover changes, or keep
  the new provider as sole authority until a reviewed recovery plan exists.

## Current acceptance state

- The Core contracts and route exist in the active release.
- The active `domain-watcher` catalog does not approve the migration/provider
  ports; no plugin receives them yet.
- Crosswalk plans are revision-bound and cross-account decisions are denied.
- Core ownership reads validate Registry links and have no post-retirement
  fallback.
- Maily currently consumes the Core ownership directory through its existing
  hosting authorization contract; no Maily release or cutover is part of this
  change.
- Independent persisted-import proof and a separately reviewed host catalog
  approval remain prerequisites. No real migration or cutover was performed.
