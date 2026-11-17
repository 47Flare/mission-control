# Atlas DEV — generic service entitlements

## Release

- Release: `atlas-service-entitlements-7eda848`
- Deployed Core commit: `7eda848b848083ccf5555737e2eca635604daddd`
- Branch: `feature/atlas-service-entitlements`
- Branch is published to `origin/feature/atlas-service-entitlements`; no merge or force-push.
- Previous active release: `atlas-domain-watcher-events-e3fcb3b`, commit `e3fcb3b3972d86d277a4aa688c3322e41e4a8b5b`.
- Active directory: `/opt/47flare-core-standalone/releases/atlas-service-entitlements-7eda848/app`.
- Rollback link: `/opt/47flare-core-standalone/current-rollback-atlas-service-entitlements-7eda848` points to the previous release. Both release trees are preserved.
- Artifact tar SHA-256: `8725dab76ce3248926d8cc20df7eda71c38fd1275b0e9038370d4c9ce15dbe9a` (verified again in CT 47000 before extraction).
- Core API remains `1.1.0`; no SQLite schema migration was added or executed.

## Changes

The Core now supports optional quantitative limits in immutable package versions, grouped by manifest `service_key`, limit name, integer value and explicit unit. The Superadmin package form and API accept the generic JSON mapping. The new optional `core.service_entitlements` port is scoped by Plugin Manager to an approved plugin and its manifest permissions. Every read checks identity, account context, permission and the plugin's active service association. Limits are read from the account's active assigned package versions; the most restrictive value wins and inconsistent units fail closed. Plugins enforce the limits against their own systems. The Core adds no Stalwart, email, quota-enforcement or provisioning logic.

The new optional port must be included in a plugin distribution's declared `port_keys` and explicitly approved by the host catalog before that plugin receives it. No Maily code, catalog entry, credentials, plugin state, user grants, Caddy configuration or other service was changed.

## Backup and rollback

Private backup created before promotion:

`/opt/47flare-core-standalone/private-backups/atlas-service-entitlements-20261117T025910Z`

The backup used SQLite Online Backup API for all nine operational databases. Every copy passed `integrity_check=ok` and `foreign_key_check=0`. The backup directory is private (mode 0700), files are mode 0600. `standalone.json`, `plugins.json`, `session.key` and `plugin-config.key` were also copied privately. The private backup manifest contains per-database SHA-256 values; those files and keys remain outside Git.

SHA-256 values of the consistent SQLite backups:

| Backup file | SHA-256 |
|---|---|
| `sqlite/plugin-config.sqlite3` | `0fd1d83df7dc3a28098c2d27a4227983290219ad7e1accd4db1539b3f7ad81a1` |
| `sqlite/plugin-data/47flare/servers-manager/inventory.sqlite3` | `a39be6a1322743d39c330d6c335fb6850e3399d82e7a98c3c4aff4fcac4ae139` |
| `sqlite/plugin-data/domain-watcher/plugin.sqlite3` | `3dfe72935ff14a2be11c21313327377cf9d3549ea9b39929242788a742477464` |
| `sqlite/plugin-data/ticker/plugin.sqlite3` | `d26e36013a5c629bca3a37bba9ccf34bbc06c2b78f88bd707eb9ddd55b3ccc94` |
| `sqlite/plugin-events.sqlite3` | `6d7c5d09bdf25abe0eaeda3e8fc4d8276b959b358cc67dcfde7cedb1dcdc9ce2` |
| `sqlite/plugin-scheduler.sqlite3` | `7331130548e627181da81b3cd134ee16898185388c1e4de05ed5ab7b34175262` |
| `sqlite/plugin-state.sqlite` | `692efb8e0ed4a777302825d3888083b477efbd06b3ca0db14de03a877189b82f` |
| `sqlite/resource-registry.sqlite3` | `24f88d470c4ef6c48c96261e802336abfeb0e7f4c4b61174021f0841a637b834` |
| `sqlite/standalone.sqlite3` | `dea98565ad79bea8054cfe72e142e90337ccdcdf8548abdffe5a6cbe6fe1fd8c` |

Rollback: atomically point `/opt/47flare-core-standalone/current` back to `/opt/47flare-core-standalone/releases/atlas-domain-watcher-events-e3fcb3b` and restart only `47flare-core-standalone.service`. The worker was inactive before and after this release and was not modified or restarted. Since the release makes no schema changes, keep the current SQLite data during code rollback; do not restore backups unless a separate data-integrity need is established.

## Validation

- Core suite on the candidate: 1,181 tests passed, 18 skipped with `FLAREBO_LAB=1`. The final focused service-entitlements, package/admin, phase B and Resource Registry suite passed 38 tests.
- `/core/health`: HTTPS 200. `/dashboard/login`: HTTPS 200.
- In the authenticated Chrome session, Plugin Manager showed `Current=Desired=Applied=Active` for `core2-reference`, `domain-watcher`, `servers-manager` and `sftp-manager`. The package administration page rendered the new quantitative-limits field and existing package catalog/assignments.
- Unauthenticated `/dashboard/admin/plugins` and `/dashboard/admin/core/packages` return 401, preserving authentication. The legacy hostname `https://47flare.com/dashboard/admin/plugins` still returns 404; the modular Core is at `https://core.47flare.com`.
- Core service is active as `flarecore` and listens on `192.168.1.100:18770`. The worker remains inactive as it was before this change.
- No customer account, email setting, plugin grant, external service or plugin activation was changed.

## Maily handoff

Use the modular host at `https://core.47flare.com`, not the legacy `https://47flare.com/dashboard` vhost. Current Core ports `core.plugin_storage`, `core.account_context` and `context.resources.own_services()` / `resolve_service_id(...)` are available in the deployed line. For numeric package ceilings, request the new `core.service_entitlements` port, add its key to the approved host catalog, and consume `limits_for_service(service_key, permission=..., context=...)`. Maily must still migrate its own code to these generic contracts; this release does not install or activate Maily. Domain lookups use an explicitly approved Resource Registry read scope and remain account- and permission-scoped.
