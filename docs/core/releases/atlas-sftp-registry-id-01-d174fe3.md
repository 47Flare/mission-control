# SFTP parent Registry ID lookup — DEV release

Release: `atlas-sftp-registry-id-01-d174fe3`  
Core base: `atlas-mc-admin-usability-aa50ab8`  
Branch: `feature/mc-sftp-registry-id-01`  
Commit: `d174fe3da218cca7d02042b51d59bab3185784ca`

## Change

The Core adds the authenticated Superadmin read endpoint documented in
[`SFTP_PARENT_REGISTRY_ID_LOOKUP.md`](../SFTP_PARENT_REGISTRY_ID_LOOKUP.md).
It uses the active SFTP Manager's scoped Resource Registry view and the
host-approved `core.account_context` resolver. The endpoint checks an active
account, an active hosting resource, the declared `sftp-manager:view` permission,
and exactly one `servers-manager.server.hosts_hosting` parent relation. The
Registry performs the grant/scope/provider/service/resource checks and writes
its normal administrative-read audit event. The JSON response includes only
the parent server Registry ID.

No Registry schema, plugin, service association, grant, host policy, or account
data was changed. The release was cloned from the complete active Core release
and overlaid only `core/phase_b_routes.py` and `core/plugins.py`; the active
administration UI changes were preserved from the concurrently published
`atlas-mc-admin-usability-aa50ab8` release.

## Validation

- Focused SFTP endpoint and Resource Registry tests: 23 passed.
- `py_compile` and `git diff --check`: passed.
- Core service: active; public `https://mc.47flare.com/core/health`: HTTP 200.
- Plugin Manager: all eight listed plugins Desired=Applied=Active in
  composition `9fb5db0de540`.
- Authenticated browser request for the synthetic A hosting returned exactly
  one parent Registry ID. A foreign hosting lookup is covered by the regression
  test and returns 404.

## Backup and rollback

The previous release remains preserved at
`/opt/47flare-core-standalone/releases/atlas-mc-admin-usability-aa50ab8` and
`/opt/47flare-core-standalone/current-rollback-atlas-sftp-registry-id-01-d174fe3`
points to it. The protected deployment manifest is in
`/opt/47flare-core-standalone/private-backups/mc-sftp-registry-id-01-20261127T224202Z`.
Rollback is a code-only atomic `current` symlink restoration followed by a
restart of `47flare-core-standalone.service`; do not restore an older SQLite
snapshot because this release has no database migration.
