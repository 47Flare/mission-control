# MC-SFTP-STORAGE-01 — DEV release

Release: `atlas-sftp-storage-01-c0d8f73`  
Base release: `atlas-mc-logs-01-e5a2697`  
Branch: `feature/mc-sftp-storage-01`  
Commit: `c0d8f73f76dfdb773abf72de6d01e78aa710dbba`

## Change

The Core's host-owned SFTP adapter now routes the SFTP Manager repository by
an explicit account/hosting binding and an opaque `repository_id` in each
format-2 host profile. IDs are validated and resolved below the fixed private
root `/var/lib/47flare-sftp-manager-profiles`; clients cannot supply paths or
select repository IDs. The resolver rejects missing/ambiguous bindings,
unknown IDs, symlinks, hard links and non-private ownership/modes.

The legacy `demo6-dev` profile still uses the unchanged repository
`/var/lib/47flare-sftp-manager-demo6/access.sqlite3`. Format 1 remains
compatible. The active synthetic profile `sftp-synthetic-a` is explicitly
assigned `repository_id: synthetic-a` and resolves to
`/var/lib/47flare-sftp-manager-profiles/synthetic-a.sqlite3`.

The new file was initialized once using the installed SFTP Manager 0.3.1
repository initializer as `flarecore`. It is empty, schema version 3, and
contains `principal_id`. Core startup does not initialize or migrate plugin
databases. This isolates a configured profile/binding; it does not require a
database per customer.

Only `core/sftp_manager_host.py`, its focused tests and the host-configuration
documentation changed. No plugin wheel or CT 47001 agent was changed.

## Validation

- Core SFTP host and manifest contract tests: 24 passed, 1 skipped because
  Windows could not create the symlink used by that test.
- Standalone composition regressions: included in the combined run; 38 tests
  passed, 1 skipped.
- Candidate loader preflight against the exact current host config plus the
  new repository: passed as `flarecore`.
- Runtime: Core and plugin worker active; HTTPS health 200.
- Plugin Manager composition `bf21d161082e`: all eight plugins Desired and
  Applied active, including SFTP Manager 0.3.1.
- New synthetic repository: schema 3, `principal_id` present, zero accesses.
- Existing demo6 SQLite source SHA-256 was the same before and after this
  publication. It was not migrated or written by this release.
- No SFTP key or access was created, no transfer/revocation was run, and the
  CT 47001 agent was not contacted; those real tests are handed back to the
  SFTP Manager agent.

## Backup and rollback

Private backup: `/opt/47flare-core-standalone/private-backups/mc-sftp-storage-01-20261128T031631Z`.
It contains the pre-change host configuration and a consistent SQLite Online
Backup API snapshot of the demo6 repository, integrity-checked before
promotion.

Rollback pointer:
`/opt/47flare-core-standalone/current-rollback-atlas-sftp-storage-01-c0d8f73`
→ `/opt/47flare-core-standalone/releases/atlas-mc-logs-01-e5a2697`.

Rollback is a code/config rollback: restore the host config from the private
backup, atomically point `current` at the rollback target, and restart only
`47flare-core-standalone.service` and `47flare-core-plugin-worker.service`.
Keep the new empty synthetic repository for audit; do not restore the demo6
backup over later writes.
