# Domainer — Release Candidate 08

**Technical plugin ID:** `domain-watcher`
**Candidate version:** `0.2.7`
**Branch:** `integration/domainer-consolidation-05`
**Status:** local candidate only; not published or installed in DEV.

## Candidate contents

This candidate combines the persistent ownership importer/readback work and Core migration integration described in [`core/DOMAIN_OWNERSHIP_MIGRATION_V2.md`](core/DOMAIN_OWNERSHIP_MIGRATION_V2.md). It retains the existing plugin ID, service key, permission IDs and Registry type. The commercial menu label is **Domainer — Domínios**; monitoring is presented inside the same product experience.

The host must separately approve `core.domain_migration` and `core.domain_ownership_provider` for the reviewed distribution. Manifest declarations do not grant those ports. The Core importer/cutover contract is not considered deployed by this plugin wheel alone.

## Build and verification

The Python project is in the explicit subdirectory `domain_watcher/`:

```powershell
python -m pip wheel --no-deps --wheel-dir artifacts/domain-watcher .\domain_watcher
Get-FileHash artifacts/domain-watcher\47flare_domain_watcher-0.2.7-py3-none-any.whl -Algorithm SHA256
```

Run from the repository root in an isolated build environment. The build backend is pinned in `domain_watcher/pyproject.toml`; do not install build dependencies into the Core runtime. The current `dev/plugin-dev.ps1` has no project-subdirectory parameter, so it cannot yet rebuild this package from an archived repository commit during `deploy`. Until the separately maintained helper supports an explicit contained project path, use this command only to prepare/review the local wheel; do not bypass the official deployment path. Compare the wheel payload against a clean build from the exact source commit with `dev/compare_wheel_payload.py` (after building both wheels), and run official `plugin-dev.ps1 verify` for hash verification.

## Local validation

The integrated branch passed the focused synthetic suites listed in the migration contract (102 tests passed, 1 optional external-worktree test skipped), plus 35 Core plugin/route regressions. `py_compile` and `git diff --check` passed. The optional skip is `test_actual_core_candidate_v1_compatibility`, which requires a separate Core candidate worktree; the synthetic E2E uses the integrated Core code directly.

These are local tests, not a deployed browser/DEV validation. No real-domain import, allowlist activation, installation or cutover was performed.

## Release gates

Before a future DEV promotion, the host operator must confirm source commit and artifact SHA-256, approve both port keys separately, preflight Core and worker composition, create backup/rollback, and test the interface with synthetic accounts. First DEV activity should be a read-only dry-run only. Import and cutover need separate explicit operational approval after reviewing the evidence and recovery plan.

## Interface review evidence

Source review confirms the Dashboard Shell `_nav.html` and `/dashboard/preferences.js` are used; the plugin adds no duplicate navigation or theme implementation. The plugin menu uses the translated commercial label “Domainer — Domínios” / “Domainer — Domains”, with technical plugin ID `domain-watcher`. The main view includes domain inventory/search/filtering, Superadmin account/domain administration, TXT verification routes, monitoring tables/history, settings link and notification preferences. Client routes are permission-scoped and use the selected account context. Existing route and template tests passed, including customer account isolation. A deployed browser capture was not available because this candidate is deliberately not installed in DEV; responsive behavior and shell preferences therefore remain source/test reviewed, not visually certified against the live Dashboard.
