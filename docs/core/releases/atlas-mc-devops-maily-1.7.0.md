# DEV plugin deployment — Maily 1.7.0

Date: 2026-11-27 (UTC). Core release remained `atlas-mc-devops-lock-e1213a4`; no Core code or service configuration was replaced.

## Provenance and approval

- Source branch: `feature/maily-client-admin-ux`, published commit `3f23900ebbd8cfee9bfc8d4a35f7af95bc1788e7`.
- Source archive rebuilt locally; 49 wheel payload members matched the candidate byte for byte. The ZIP SHA differs because build metadata and timestamps are not stable.
- Approved wheel SHA-256: `71797c752c4e9253c474642d7cf23928e2663f6e03216cec78e6e45d547ea2ba`.
- Predecessor Maily 1.6.9 wheel SHA-256: `c2e091c4d05e5ae225669473328559953715107a560ff0f332dd26ca803f8ac6`. A clean build from the published ancestor `0f9a748` matched its 49 payload members.
- The manifest changed only in version; entry point, dependencies, Python requirement, Core API, permissions and services were unchanged.

## Real installation and rollback exercise

The executor ran only in CT 47000. It confirmed the pinned predecessor and wheel hash, made 13 SQLite Online Backup API copies with integrity checks, installed offline into a copy of the shared venv, stopped only Core and plugin worker, swapped the venv and restarted both. Health returned HTTPS 200.

1. Installed 1.7.0: backup `/opt/47flare-core-standalone/backups/plugin-maily-20261127T010904Z`; seven plugins Desired=Applied enabled, composition prefix `1bec91d4f55f`.
2. Tested rollback 1.7.0 → 1.6.9 with the preserved wheel: backup `/opt/47flare-core-standalone/backups/plugin-maily-20261127T011313Z`; seven plugins Desired=Applied enabled, composition prefix `16365f6b2b4d`.
3. Reinstalled 1.7.0 via `dev/plugin-dev.ps1 deploy`: backup `/opt/47flare-core-standalone/backups/plugin-maily-20261127T011340Z`; seven plugins Desired=Applied enabled, composition prefix `1bec91d4f55f`; Core and worker active, HTTPS health 200.

An initial helper test prefixed the SHA to the wheel basename. Pip rejected that name before stopping services; the helper was fixed to preserve the original wheel filename. A separate test with an obsolete predecessor was refused before service interruption. The Chrome automation timed out while binding the already open Mission Control tab; the authenticated Maily page was not visually verified in this run. An unauthenticated `/dashboard/email` returned HTTP 401 as expected, which alone does not prove the page content.

## Recovery

The final backup retains the 1.6.9 venv at `/opt/47flare-core-standalone/backups/plugin-maily-20261127T011340Z/venv-previous` and all 13 consistent SQLite backups. Use `plugin-dev.ps1 deploy` with version 1.6.9, predecessor 1.7.0, the preserved predecessor wheel and published source commit `0f9a748` for a normal rollback. Keep current SQLite state unless a data failure is proven; do not restore an older snapshot over later writes. Verify Core/worker, health and Desired/Applied after any rollback.
