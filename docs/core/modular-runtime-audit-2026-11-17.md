# Atlas modular runtime audit — 2026-11-17

## Runtime actually answering requests

CT 47000 hosts two separate Flask applications. The standalone modular Core is `47flare-core-standalone.service`, runs as `flarecore`, uses `/opt/47flare-core-standalone/current/app`, and listens on `192.168.1.100:18770`. At the audit, `current` resolved to `atlas-domain-watcher-events-e3fcb3b`. Its release record identifies commit `e3fcb3b3972d86d277a4aa688c3322e41e4a8b5b` from `feature/atlas-notification-dispatcher`. The branch head is `0aa45c75bbeb48e2220a73797e9b14b0251adb3e`; its remote branch is synchronized. The release has no Core database migration for the notification fix. Core API is `1.1.0`.

The separate legacy BO service is `47flare-bo-auth.service`, runs as `flarebo` from `/opt/47flare-bo-current`, and listens on `192.168.1.100:8766`. Its `/dashboard` site is not the modular standalone Core.

Observed over public HTTPS, with no authenticated session: `https://core.47flare.com/core/health` is 200; `/dashboard/login` is 200; `/dashboard/admin/plugins` is 401. On `https://47flare.com`, `/dashboard/` redirects to its legacy login and `/dashboard/admin/plugins` is 404. The 404 in the Maily M2 report therefore came from querying the legacy dashboard hostname/path. It is not evidence that the standalone Plugin Manager route is absent. The unauthenticated 401 proves the modular route is registered and protected; it does not substitute for a Superadmin browser validation.

## Branch and release reconciliation

- `feature/atlas-notification-dispatcher` is the synchronized published Core line used by the active standalone release.
- `feature/atlas-core2-integration` at `5b60aaa5b9f33e39c4a2c193e784efd1b26849df` is clean and synchronized, but is an ancestor 37 commits behind the notification-dispatcher branch. It is not the active release branch.
- `feature/atlas-resource-registry` at `b4f8953` is clean and synchronized.
- `feature/atlas-generic-plugin-host-capabilities` at `59f77b6` has no upstream configured.
- `feature/atlas-core2-admin-completion` at `c39e54e` is five commits ahead while incorrectly tracking `origin/feature/atlas-resource-registry`; it must not be pushed or merged without branch-ownership review.
- `feature/atlas-core2-consolidation` at `f81eeab` has no upstream configured. The existing `CORE2-INTEGRATION-AUDIT.md` documents incompatible manifest/schema and Fase B store/route changes. Do not merge it wholesale into the published line.

## Contracts in the published modular line

The active code defines `core.plugin_storage` (host-owned private per-plugin SQLite with transactional, versioned migrations), `core.account_context` (Superadmin account resolution rechecks active account and `admin:accounts:view`), and `context.resources.own_services()` / `resolve_service_id(service_key, ...)` (plugin-owned active association, selected account, permission and service state). Removal deletes the service association and writes an audit record. Recreating it allocates a fresh `svc_` UUID; consumers must not treat a service association ID as a durable identity across a remove/recreate cycle.

The Resource Registry supports typed discovery, including the `domain` resource type declared by a provider such as Domainer. A consuming plugin needs a host-approved readable-type scope, an active provider/resource, the authorized account context, and its own effective permission. Discovery is not global and does not permit direct cross-plugin database reads. The Registry tests cover account isolation, denied permissions and provider deactivation.

Packages and account assignments are versioned. Package features/capabilities set an entitlement ceiling; package assignment does not grant an individual user's permission. The published runtime does **not** yet provide a generic numeric per-service limits contract.

## Maily compatibility

The Maily M2 report was based on the legacy vhost and did not inspect the standalone runtime. Its recorded source snapshot also expects Maily-specific `identity`, `authorization`, `clients`, `hosting`, and `repository` ports and does not consume the current generic storage/account/service ports. These are Maily adaptation tasks, not reasons to add Maily-specific Core interfaces. Maily should use `core.plugin_storage`, `core.account_context`, and `context.resources.own_services()` / `resolve_service_id`, request only host-approved ports/resource read types in its distribution, and keep authentication, permission and account checks on every operation. Its service/domain reads must use a manifest-approved Resource Registry scope. No Maily distribution was installed or activated during this audit.

## Candidate generic quantitative contract

This branch adds an additive optional `core.service_entitlements` capability. Immutable package versions can store generic numeric ceilings under a manifest service key, with plugin-defined limit names and explicit units. The host validates active identity, account context, declared/effective permission and active service association before returning a read-only projection; multiple active package ceilings combine by minimum and unit conflicts fail closed. The plugin remains responsible for enforcing the resulting values against its own external system. This code is a **local candidate** until its commit and release record are published; the active CT release does not contain this port. No Maily catalog allowlist or installation is changed here.

The extension reuses the existing package-version JSON and does not require a database schema migration. Its focused tests and the Core suite must pass before publishing it. A published release must explicitly identify the new port and host allowlist requirement.

## Verification summary

- Live HTTPS status checks: Core health 200; login 200; protected Plugin Manager route 401; same route on legacy dashboard 404.
- Published branch test record: active release documentation records 1,178 full Core tests passing (18 skipped) and later 197 + 51 focused tests after the final worker fix.
- Candidate branch: 1,181 full repository tests passed with `FLAREBO_LAB=1` (18 skipped); after the final test additions and route compatibility adjustment, 37 focused service-entitlements, phase B, administration and Resource Registry tests passed.
- No services were restarted, no SQLite data changed, no plugin was installed/activated, and no mail service or customer data was accessed.
