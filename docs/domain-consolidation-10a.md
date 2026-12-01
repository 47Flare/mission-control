# Domainer unblock 10A — Core integration and crosswalk contract

## Runtime and scope

Read-only status before publication reconfirmed 1 December 2026: Core release `atlas-accounting-notifications-host-01-ee87785`; Core, worker and Gateway active; public and Gateway health 200; nine installed plugins Desired=Applied, including Domain Watcher 0.2.6. After publication the active release is `atlas-domainer-ownership-10a-1910b71`; the same nine plugin IDs and versions remain Desired=Applied, and Core, worker, Gateway and both health checks remain active/200. No host catalog, plugin state, Registry row, customer record, migration, import, or cutover was changed.

The isolated implementation branch is `integration/domainer-unblock-10a`, based on `integration/domainer-consolidation-05` and preserving requested commits `2ed7ef3`, `30c2abf`, `d0fb582`, and `1a724ae`. Its crosswalk addition is `5b69a561bab3007909b96c2c0df0dcb224aa3ce0`. The Core overlay was built from active baseline `ee87785` as commit `1910b71a06b9db5ad5c6177197604b698a577f9e` on `integration/domainer-core-release-10a`.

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

### Core release actually published

The official promoter was located and used from the published `codex/core-promoter-dynamic-composition` revision `aaa630c`. Its dynamic composition check supports the live nine-plugin composition (the older local promoter hard-coded eight and would have rejected the current host state). The separate official plugin build helper is published on `feature/mc-devops-01` at `2afa4f6f262336425177e80584773b9f93f7674b` and contains `-ProjectSubdirectory`; its subdirectory path tests are part of that published revision. The promoter's focused suite passed 9 tests. During promotion, the host-installed helper SHA-256 was verified as `399e14a71be8519f07cce2dac2481da37711a29463d37ae0ef565241d8a9aa42` both in the promoter output and by a post-release read-only hash query.

The official `core-release.ps1 publish` created the pre-change backup at `/opt/47flare-core-standalone/private-backups/core-atlas-domainer-ownership-10a-1910b71-20261201T115722Z`, recorded the operation in the host audit, applied only seven Core files, verified Core/Gateway health and worker heartbeat, and retained rollback link `/opt/47flare-core-standalone/current-rollback-atlas-domainer-ownership-10a-1910b71`. Release `atlas-domainer-ownership-10a-1910b71` is active. The two ports are implemented and available in this Core release, but neither was approved in the host plugin source catalog. Plugin composition and installed Domain Watcher 0.2.6 did not change. This Core publication did not activate callbacks, migrate data, import, or cut over authority.

The overlay branch was pushed normally to `integration/domainer-core-release-10a` so the promoter could verify source provenance. A normal push attempt for the integration branch still fails before GitHub authentication: Git Credential Manager exits with `NtCreateDirectoryObject 0xC0000022`, and Git then reports it cannot read the HTTPS username. No credentials, tokens, helper configuration, or security mechanisms were changed. The integration work and requested history remain local. The blocked operation is only publication of `integration/domainer-unblock-10a`; an operator needs to repair/approve the existing GCM execution environment and run a normal non-force push to its intended branch. No force push is indicated.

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

Candidate migration-focused run after the latest changes: **149 tests, 148 passed, 1 skipped**, no failures. The optional skip is an external Core compatibility test whose separate source tree was not supplied. Coverage includes freeze/snapshot, crosswalk exact identity, live Registry validation, A/B rejection, audit, idempotent revision, stale-plan invalidation, import/readback, cutover, rollback, plugin gating, strict route body and CSRF.

The Core promoter suite ran 9 tests and passed. The baseline/candidate module comparison above identified no new failing case in the selected key modules; the `test_panel.Tests.test_client_navigation_matches_individual_associations` selector failure is present in both baseline and candidate. The all-module sweep did not finish in one invocation: one group hit that known panel error and another stalled in the browser roundtrip test. Therefore no full-suite pass is claimed; focused modules were split and run successfully.

## Remaining work

1. Reconcile the parallel Domainer conflict-resolution UI commit; review its exact final artifact/version/SHA and rerun integrated synthetic tests.
2. Use the official host config operation to approve each port only for the reviewed final Domain Watcher distribution. Until then both remain unapproved.
3. Validate callbacks and run only a synthetic DEV dry-run after that separate distribution approval. No import/cutover is authorized in 10A.
