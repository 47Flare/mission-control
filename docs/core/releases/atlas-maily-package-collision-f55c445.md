# Atlas DEV — Maily namespace collision fix

## Release

- Release directory: `atlas-maily-package-collision-f55c445`.
- Core source commit: `f55c445` on `feature/atlas-maily-package-collision`.
- Source base: deployed `atlas-resource-registry-admin-context-ffcb0ea`.
- Standalone archive SHA-256: `6da2dd68f792036fa2e901aca141e95c40b4565adccb8a6a4d12099c1a97d717`.
- Previous release preserved at `current-rollback-atlas-maily-package-collision-f55c445` → `atlas-resource-registry-admin-context-ffcb0ea`.
- Maily wheel installed from the pre-existing host-private artifact, version 1.6.0, SHA-256 `5e6390f9cd0a7aa35a3cc8d405df60979c8dc2eb9e5f70569a6cb66d5e1ffd8f`.

## Cause and fix

A plain `git archive` included the repository's historical top-level `maily/`
in `app/maily`, while the private venv also contained `47flare-maily-plugin`.
The active host also contained a duplicate `ticker_gateway/` source tree beside
the installed Ticker 1.4.1 distribution. The verified loader correctly
rejected both ambiguous package roots.

The new release builder excludes those two legacy package directories from the
modular standalone archive only. The tracked source and lazy compatibility
facades remain available to the legacy BO. No loader, Maily functional code,
Ticker code, allowlist, network, Caddy, Stalwart, or API key was changed.

## Backup and recovery

Before deployment, a fresh private backup was created at:

`/opt/47flare-core-standalone/private-backups/atlas-maily-package-collision-20261117T182316Z`

It contains SQLite Online Backup API copies of 10 databases, standalone and
plugin configuration (including private keys), the previous Maily 1.5.0 wheel,
and the final 1.6.0 wheel. All database copies passed `integrity_check=ok` and
had zero foreign-key violations. Per-file hashes and details are in the
private-only manifest and are intentionally not copied to Git.

To roll the Core code back, restore `current` to the preserved release and
restart only the standalone service. Keep the Maily 1.6.0 wheel and schema 2
store; do not restore the SQLite backup over subsequent writes and do not
downgrade the plugin automatically. The old release contains the duplicate
roots and would again fail closed to load Maily/Ticker; use it only as Core
recovery while resolving a forward fix.

## Validation

- Packaging, loader-disabled, no-Maily startup, Core-only route and unauthenticated request checks: **9 passed**.
- Test archive contains no `app/maily` or `app/ticker_gateway`; Core and legacy facade files remain present.
- Pre-publication real-host loader check: Maily 1.5.0 and Ticker 1.4.1 each resolved through their verified distributions using the candidate app tree.
- Post-install loader check: Maily 1.6.0 factory and Ticker 1.4.1 factory loaded through the official verified importers; source set includes both.
- Isolated standalone composition with synthetic local identity: both plugins reached `enabled`; the authenticated synthetic Superadmin received HTTP 200 from `/dashboard/email`; Maily/Ticker modules were verified.
- Live Plugin Manager applied snapshot after restart: Maily, Ticker, Core2 Reference, Domain Watcher, Servers Manager, SFTP Manager and SQL Manager all show Desired=Applied=Active in the same new composition.
- Maily private store is schema 2 and `integrity_check=ok` after its normal plugin initialization.
- `pip check` passed; recent service logs contain no initialization error.
- Core service is active with no restart loop. Public `https://core.47flare.com/core/health` returned HTTP 200 with TLS verification successful (`ssl_verify_result=0`). Unauthenticated requests to `/dashboard/email` and `/dashboard/admin/plugins` returned HTTP 401.
- The worker service remains inactive (it was not started or changed).

### Follow-up test reconciliation — 2026-11-17

The two modular dashboard fixture errors were corrected in the Atlas test
suite. Maily-enabled synthetic compositions now explicitly inject the separate
Maily feature-service adapter, matching the host composition contract; this
does not alter loader trust checks or Maily runtime code.

- Relevant regression set (plugin catalog/composition, service entitlements,
  Resource Registry, Core administration): **60 passed**.
- Packaging contract tests, run separately from the sandboxed legacy runner:
  **3 passed**.
- Entitlement, Resource Registry and Maily Core M3 regression set:
  **27 passed**.
- Full legacy/Core unittest discovery: **1,295 run, 18 skipped, 9 failures,
  7 errors**. The packaging tests' two subprocess errors were runner guards and
  passed separately. Remaining legacy failures/errors are outside the
  modular-composition change: old tests expect Maily's pre-injection adapter or
  a configured Stalwart write path, expect older email/dashboard copy or
  package version metadata, or exercise legacy domain fixtures that return
  503. No real Stalwart request or write was made. The full suite is therefore
  not green and those legacy mismatches remain explicitly open.

Current read-only public check: `/core/health` returned HTTP 200 with TLS
verification successful; anonymous `/dashboard/email` and
`/dashboard/admin/plugins` returned HTTP 401. The prior live applied snapshot
and isolated synthetic Superadmin page check are recorded above; this
follow-up did not use or fabricate a published session.
