# Domainer unblock 10A — Core integration and crosswalk contract

## Runtime and scope

Read-only status reconfirmed 1 December 2026 using `dev/plugin-dev.ps1 status`: active Core release `atlas-accounting-notifications-host-01-ee87785`; Core and worker active; public health 200; nine installed plugins Desired=Applied, including Domain Watcher 0.2.6. No host catalog, plugin state, Registry row, customer record, migration, import, or cutover was changed.

The integration branch remains `integration/domainer-consolidation-05`, preserving the requested commits `2ed7ef3`, `30c2abf`, `d0fb582`, and `1a724ae`. The active runtime baseline is the merge parent `ee87785`. This work is local and is not a DEV release.

## Core capabilities prepared

The candidate retains the two separately gated ports:

* `core.domain_migration` — frozen snapshot, paginated read, import-plan approval and verification controls, writer lifecycle, crosswalk staging/decision readback, rollback and cutover checks.
* `core.domain_ownership_provider` — post-cutover read provider; Core still applies the existing per-request identity, selected account, permission, service and Registry resource checks.

`PluginManager` requires each port independently in the host `PluginSource.port_keys`. Neither capability is derived from the Domain Watcher manifest. The test `test_domain_hooks_require_live_plugin_and_independent_host_port_approval` proves that one approval does not grant the other and a missing key denies callback invocation. Both keys remain absent from the live DEV composition.

## Crosswalk resolution added

Core now provides a host-owned administrative decision path. The endpoint contract and adapter shape are in [`core/DOMAIN_OWNERSHIP_MIGRATION_V2.md`](core/DOMAIN_OWNERSHIP_MIGRATION_V2.md). Decisions are append-only and tied to the immutable snapshot/proposal. Core checks the frozen operation, active same-account legacy row, canonical FQDN, exact `external_ref` identity of the Registry resource, provider/type/status/epoch, active service association, and current `is_active_resource` result. Duplicate source/resource assignments are rejected. The decision records the Superadmin actor hash and reason in Core storage and emits an audit event; plugin readback omits the reason and identity.

Every substantive staging/decision change advances `crosswalk_revision` and clears stale parity. Repeating an already staged proposal is idempotent and does not advance it. The import-plan digest must include the current revision and sorted unique `crosswalk_resolution_ids`; Core checks each resolution against exactly one target candidate and service link. Approval, verification, rollback, writer resume and cutover fail closed if the revision changed. The new route requires Superadmin, `admin:core`, CSRF and an exact JSON schema; it does not write the Registry or private plugin storage.

### Contract for the Domainer agent

Through `context.services.plugin_ports["core.domain_migration"]`:

```python
view.crosswalk_resolutions(snapshot_id=snapshot_id)
# {"revision": int, "resolutions": tuple[{
#   "resolution_id": "dwr_<32 hex>", "proposal_id": "dwp_<32 hex>",
#   "source_domain_id": "dom_<32 hex>", "account_id": str,
#   "canonical_domain": str, "resource_id": "res_<32 hex>",
#   "state": "linked", "created_at": str,
# }]}
```

The Superadmin resolution form/API is host-owned at:

```http
POST /dashboard/admin/core/domain-migration/snapshots/{snapshot_id}/crosswalk/{proposal_id}/resolve
Content-Type: application/json
X-CSRF-Token: <normal Core token>

{"source_domain_id":"dom_<32 hex>","account_id":"<selected account>",
 "resource_id":"res_<32 hex>","reason":"<required short operator reason>"}
```

The Core route is the only decision writer; the plugin must not accept a client-supplied approval, mutate Registry rows, or write a Core store. After any changed resolution or new proposal, Domainer must rerun the dry-run and issue a new immutable plan containing `crosswalk_revision` and sorted `crosswalk_resolution_ids`. A previously approved plan cannot be edited or reused. This contract only resolves an exact same-account source-to-current-Registry-domain link; it does not authorize ownership transfer or silent exclusion of a source domain.

## Host approval and publication gate

The documented host-owned approval is an entry on the `domain-watcher` source in private `instance/plugins.json`, adding only the two exact `port_keys`. The runbook in `core/DOMAIN_OWNERSHIP_MIGRATION_V2.md` records provenance required, backup/hash/audit fields, strict loader validation, and rollback. No approval was applied: the final Domainer distribution incorporating the parallel conflict-resolution interface has not yet been reviewed or pinned to a final commit/version/SHA. The current installed 0.2.6 wheel must not receive migration callbacks simply because the Core port exists.

The official promoter is present in the trusted sibling worktree `C:\Users\Montas\Documents\47flare\worktrees\codex-worker-composition-recovery-02\dev\core-release.ps1` (runbook `docs/core/MC_DEVOPS_CORE_01.md`). It supports publishing an explicit file overlay, performs lock/preflight/consistent backups/atomic promotion/post-health and rollback. This branch is not yet published to GitHub: the required normal `git push origin integration/domainer-consolidation-05` failed in Git Credential Manager with `NtCreateDirectoryObject 0xC0000022` and could not read the GitHub username. The official promoter requires the reviewed commit to be present in the remote-tracking branch and a clean source worktree; the promoter was not invoked and no checks were bypassed. After the operator restores the existing GitHub CLI/GCM execution context, push normally and confirm remote HEAD `c7efe4345aee52ff98f4b761348b1a06cd2894cc`. Preserve this checkout's pre-existing untracked `.devdata/`; after push, use a fresh clean clone/checkout of that branch as the promoter's `-Repository`. Then invoke the sibling `core-release.ps1 publish` with `-Branch integration/domainer-consolidation-05`, `-Commit c7efe4345aee52ff98f4b761348b1a06cd2894cc`, `-Release atlas-domainer-unblock-10a-c7efe43`, `-ExpectedCurrent atlas-accounting-notifications-host-01-ee87785`, `-Files core\contracts.py core\domain_migration.py core\domain_migration_routes.py core\domain_ownership.py core\domain_routes.py core\plugins.py core\standalone.py`, and `-Python` the stdlib Python. Do not include Domainer files, deploy a wheel, or activate either port in this Core release. The active release and all nine plugins remain unchanged.

The normal GitHub push is also not confirmed. The known GCM failure is environmental (`NtCreateDirectoryObject 0xC0000022`); no credentials or helper configuration were changed. Local changes and requested history are preserved.

## Regression comparison

The full suite has not yielded a valid complete baseline/candidate result, so no global clean-pass claim is made. Equivalent module runs, same Python/environment, with baseline extracted from `git archive ee87785` and candidate checkout:

| Module group | Baseline | Candidate | Difference |
|---|---:|---:|---|
| `test_core_plugins` | 25 pass | 26 pass | +1 host-port regression test, pass |
| `test_domain_ownership` | 8 pass | 10 pass | +2 tests, pass |
| `test_operational_dashboard` | 3 pass | 3 pass | none |
| `test_domain_routes` | 9 pass | 9 pass | none |
| `test_standalone_composition` | 20 pass | 20 pass | none |
| `test_core_resource_registry` | 22 pass | 22 pass | none |
| `test_panel` | 12 pass, 1 error | 13 pass, 1 same error | Existing fixture expects removed `<div class="popup menu">` locator; same failure in both trees. Candidate's added timestamp test passes alone. |

Candidate migration-focused run after the latest changes: 123 tests, 122 passed, 1 skipped (optional external Core tree not set). It includes freeze/snapshot, crosswalk exact identity, live Registry validation, A/B rejection, audit, idempotent revision, stale-plan invalidation, import/readback, cutover, rollback, plugin gating, strict route body and CSRF. No failures. The optional external Core compatibility test remains skipped because the separate candidate source tree is not supplied in this worktree.

## Remaining work

1. Reconcile the parallel Domainer conflict-resolution UI commit; review its exact final artifact/version/SHA and rerun integrated synthetic tests.
2. Obtain the official Core release promoter here and publish the Core capability candidate over the active `ee87785` line with backup/rollback. This remains the concrete publication blocker.
3. Use the official host config operation to approve each port only for the reviewed final Domain Watcher distribution. Until then both remain unapproved.
4. Validate live composition and run only a synthetic DEV dry-run after publication and separate operational approval. No import/cutover is authorized in 10A.
