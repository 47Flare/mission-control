# Atlas MC Core Baseline 01 — DEV release

**Release:** `atlas-mc-core-baseline-01-7e85f93`  
**Branch:** `feature/mc-core-baseline-01`  
**Code commit:** `7e85f93c506d52548513c8f3a0a5f238759aa6c0`

## Baseline and provenance

The previous `current` symlink resolved to `/opt/47flare-core-standalone/releases/atlas-mc-devops-lock-e1213a4`. The candidate was made by cloning that complete active release on the DEV host and overlaying only the three listed Core modules. It was not built by replacing the running Core with an older Git branch. The active instance configuration and operational databases remained outside the release tree.

Before publication, the source files for the running Core were compared against the reconstructed local baseline. The candidate-to-active application-tree comparison showed exactly these three changed files:

| File | Purpose |
|---|---|
| `core/resource_authorization.py` | Shared host-owned validation for the administrative Gateway policy and SQL operation contract. |
| `core/standalone.py` | Runtime wiring and fail-closed readiness checks for resource-scoped `view` and `sql-write` operations. |
| `core/gateway_preflight.py` | Preflight uses the same policy validator as runtime and reports the effective target contract. |

No active files were removed. OAuth implementation/configuration, password recovery, Dashboard Shell, DevOps/Plugin Manager, worker and plugin code were preserved. The active instance files `plugins.json` and `application-gateway.json` were not modified.

## Validation and deployment

The exact candidate was preflighted with the active instance configuration, runtime virtualenv and selected plugin composition before activation. Preflight passed with Core API 1.1.0 and the active composition ID. Promotion cloned the active release, atomically changed `current`, restarted only the Core, Gateway host and plugin worker services, and automatically reverted the symlink if health validation failed.

After promotion:

- Core and worker services were active; HTTPS health returned 200 on both `mc.47flare.com` and `core.47flare.com`.
- Gateway synthetic health returned 200; host, proxy, upstream and firewall services were active.
- The Plugin Manager reported all seven plugins Current/Desired/Applied/Active:
  `core2-reference 1.0.0`, `domain-watcher 0.2.5`, `maily 1.7.3`, `servers-manager 1.5.2`, `sftp-manager 0.2.6`, `sql-manager 0.7.14`, `ticker 1.4.3`.
- `/dashboard/login` and `/dashboard/forgot-password` returned 200. The Google route redirected to Google and its callback URI matched `https://mc.47flare.com/auth/google/callback`. The protected OAuth configuration and OAuth implementation were unchanged. No real OAuth login was performed as part of this publication.
- Host configuration hashes remained unchanged: `application-gateway.json` SHA-256 `0af670ce2e07566db05bb0016a27e6f6e73c6449479d94de4850788c46aa5edd`; `plugins.json` SHA-256 `b5f972c2e2f2f0033aaf083087b2d3aad59b212014123a8eb1886320d8569637`.

Focused checks passed: 100 Core/Gateway/composition/lifecycle tests; 45 OAuth/recovery/authentication tests; 38 SQL Manager focused tests (4 skipped). The broad SQL Manager legacy suite had fixture/setup incompatibilities (107 errors across 761 tests; the focused plugin integration module also has stale `SQLiteResourceRegistry.for_plugin(account_context_resolver=...)` fixture calls). These do not establish a runtime regression, but the broader suite is not green.

## SQL administrative integration status

This release adds the Core contract and preflight/runtime validation only. The active Gateway targets still have `admin_operation: null`, so administrative SQL authorization remains fail-closed. Host policy was not changed. SQL Manager 0.7.14 remains installed; 0.7.16 was not installed. No real SQL operation, A/B administrative isolation, or phpMyAdmin test was performed in this mission.

See [Core Resource Authorization v1](../ADMIN_RESOURCE_AUTHORIZATION_V1.md) for the contract and activation requirements.

## Backup and rollback

Before promotion, 13 SQLite databases were snapshotted through SQLite Online Backup API; all snapshots passed `PRAGMA integrity_check` and foreign-key checks. They reside in the private host backup directory `/opt/47flare-core-standalone/private-backups/mc-core-baseline-01-7e85f93`, with directory mode 0700 and files mode 0600. The operational databases were not restored or changed.

Rollback symlink: `/opt/47flare-core-standalone/current-rollback-atlas-mc-core-baseline-01-7e85f93`, pointing to the prior release `atlas-mc-devops-lock-e1213a4`. The standard Core release rollback procedure can atomically restore this target and restart the same three services. The candidate release and its overlay artifact were retained for audit.
