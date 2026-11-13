# Atlas Core admin completion — final validation

Date: 2026-11-13

## Release and deployment

- Branch: `feature/atlas-core2-admin-completion`.
- Commit: `7fba531eab8f665e6f2edbcc170c3be71793543c`.
- DEV release: `atlas-core2-admin-csp-7fba531`.
- CT: 47000; unit: `47flare-core-standalone.service`.
- Release artifact SHA-256: `4768c2c87a49b1abd20dd206c170961f5ed4df782c540f48727e261a61c5e141`.
- No schema migration or operational database write was performed by this release.

## Backup and rollback

Pre-promotion private backup: `/opt/47flare-core-standalone/private-backups/20261113T182222Z-atlas-core2-admin-csp-7fba531/`.
All four SQLite online-backup copies passed `PRAGMA integrity_check` (`ok`). The private manifest contains data/config hashes; they are intentionally not copied into Git.

Rollback: remove `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-core2-admin-csp-final.conf`, run `systemctl daemon-reload`, then restart `47flare-core-standalone.service`. The preceding release remains `atlas-core2-admin-csp-b22f07a`.

## Verification

- Full test suite with `FLAREBO_LAB=1`: 1101 passed, 17 skipped.
- HTTPS `/dashboard/login`: 200; `/core/health`: 200.
- Chrome Superadmin session opened the Core administration page. Accounts, customers, memberships, services, packages, server inventory, grants, overrides, audit, and Plugin Manager were inspected without modifying real user/account records.
- The synthetic QA identity remains pending and has no authentication method. The live grant selector intentionally lists only active users, and the permission table showed no individual grants and no overrides. Therefore no live grant was applied and no residual grant exists.
- Isolated HTTP journey test covers official synthetic activation, `servers:view`, authorized resource listing, foreign-account resource exclusion/404, revocation, and immediate 403 after revocation. It passed as part of the full suite.
- The code path also rejects a pending user in the backend grant operation; the UI does not expose a grant action for that identity.

## Limits

- No active business plugin or live resource-registry entries were available, so plugin-specific settings/resources could not be validated in the operational UI.
- The synthetic live account/package/service remain QA records. The associated synthetic user remains pending; no invitation was sent.
- This closes the authorized audit without changing Patricia or any other real account/user.
