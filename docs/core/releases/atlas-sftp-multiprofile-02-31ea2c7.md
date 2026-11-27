# Atlas SFTP multiprofile 02 — DEV release

**Code commit:** `31ea2c7214f0b367f34e469719ab089a6763b335`  
**Branch:** `feature/mc-sftp-multiprofile-02`  
**Active release:** `atlas-mc-client-access-sftp-multiprofile-02-31ea2c7`

## Change

The Core host-owned SFTP composition now accepts up to 32 explicitly configured profiles in legacy `format: 1` `agent_config.hostings`. Each binding must refer to a configured administrative profile and the exact agent-side `hosting_id`; its Registry account, hosting and server IDs are projected from that profile's explicit bindings. Unknown profiles, duplicate/invalid identifiers, mismatched hosting IDs, malformed relations, and cross-account Registry resolutions remain rejected. `format: 2` multi-agent behavior is unchanged. The existing `demo6-dev` profile and its active binding were preserved.

Only `core/sftp_manager_host.py` was overlaid in the release tree. The candidate was cloned from the then-current release `atlas-mc-client-access-01-6c4dd9a`; all other release files compared identical. The actual private `sftp-manager-host.json` was not changed. At publication time it still contained only the existing `demo6-dev` profile and one active binding; the second synthetic profile has not yet been configured in DEV.

## Validation

- 30 focused Core tests passed: SFTP host composition and standalone composition, including two synthetic format-1 profiles, preserving `demo6-dev`, unknown/malformed profile rejection, binding mismatch, and Registry relation/account isolation.
- 9 existing Servers Manager Registry-binding tests passed, including cross-account access denial, active relation checks and revocation.
- Python compilation and `git diff --check` passed.
- Candidate preflight loaded the real private DEV configuration using the production loader and confirmed format 1, one active binding, and `demo6-dev` preservation.
- After promotion, Core and plugin worker were active with zero restart count at verification; public HTTPS `/core/health` returned 200.
- Plugin Manager composition prefix `4da645be91b5`; all eight plugins reported Desired=Applied=true: backup-manager 1.2.1, core2-reference 1.0.0, domain-watcher 0.2.5, maily 1.7.3, servers-manager 1.5.7, sftp-manager 0.3.0, sql-manager 0.7.19, ticker 1.4.3.

The synthetic multi-profile checks validate Core configuration and Registry authorization contracts. No second agent profile was configured, and no live SFTP login/upload/download was performed in this Core-only mission. The SFTP agent should now add the explicitly authorized synthetic profile/binding and execute those operational tests.

## Backup and rollback

Before promotion, 12 SQLite databases were copied with SQLite's online backup API; each copy passed `integrity_check` and `foreign_key_check`. Private backup directory (0700; files 0600):

`/opt/47flare-core-standalone/private-backups/mc-sftp-multiprofile-02-20261127T233244Z`

Rollback symlink:

`/opt/47flare-core-standalone/current-rollback-atlas-mc-client-access-sftp-multiprofile-02-31ea2c7`

It points to the exact prior release `atlas-mc-client-access-01-6c4dd9a`. The promotion used the existing `plugin-operations.lock`, atomically switched `current`, restarted only Core and the plugin worker, and included automatic symlink rollback on service/health failure. Do not restore the SQLite snapshot for a code rollback; the change has no database migration.
