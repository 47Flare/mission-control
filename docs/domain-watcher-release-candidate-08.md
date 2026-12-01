# Domainer — Release Candidate 08

**Technical plugin ID:** `domain-watcher`
**Candidate version:** `0.2.7`
**Branch:** `integration/domainer-consolidation-05`
**Status:** local candidate only; not published or installed in DEV.

**Plugin source commit:** `71ac019` (`chore(domainer): prepare release candidate 0.2.7`)
**Wheel:** `devdata/domainer-rc08/checkout/47flare_domain_watcher-0.2.7-py3-none-any.whl`
**SHA-256:** `eba450537b708ae4d7c047d5b5a91006c9e36f3ee9fff147f232e9671b7b277b`
**Size:** 74,642 bytes

## Candidate contents

This candidate combines the persistent ownership importer/readback work and Core migration integration described in [`core/DOMAIN_OWNERSHIP_MIGRATION_V2.md`](core/DOMAIN_OWNERSHIP_MIGRATION_V2.md). It retains the existing plugin ID, service key, permission IDs and Registry type. The commercial menu label is **Domainer — Domínios**; monitoring is presented inside the same product experience.

The host must separately approve `core.domain_migration` and `core.domain_ownership_provider` for the reviewed distribution. Manifest declarations do not grant those ports. The Core importer/cutover contract is not considered deployed by this plugin wheel alone.

## Build and verification

The Python project is in the explicit subdirectory `domain_watcher/`:

```powershell
python -m pip wheel --no-deps --wheel-dir artifacts/domain-watcher .\domain_watcher
Get-FileHash artifacts/domain-watcher\47flare_domain_watcher-0.2.7-py3-none-any.whl -Algorithm SHA256
```

Run from the repository root in an isolated build environment. The build backend is pinned in `domain_watcher/pyproject.toml`; do not install build dependencies into the Core runtime. The candidate `dev/plugin-dev.ps1` now supports the explicitly allowlisted `-ProjectPath domain_watcher`; the default `.` retains root-project behavior. It checks containment, Git tree entries, project metadata, plugin manifest and wheel payload from the published source commit. The change is local to this integration branch and must be integrated/published before it can be used as the official deployment helper.

## Local validation

The focused combined regression after the version bump passed **127 tests, 1 skipped**. The optional skip is `test_actual_core_candidate_v1_compatibility`, which requires a separate Core candidate worktree; the synthetic E2E uses the integrated Core code directly. `py_compile` and `git diff --check` passed. The official `plugin-dev.ps1 verify` returned `SHA256_OK`; a clean wheel built from `git archive 71ac019` compared `PAYLOAD_IDENTICAL members=27`. An isolated `pip --no-deps --target` install imported the packaged manifest as `domain-watcher` 0.2.7 and found all three templates.

The requested full repository regression ran 1,770 tests: 59 failures, 22 errors, 26 skips. A controlled run from a clean archive of baseline `15d03a6`, using the same interpreter, dependencies and lab settings, ran 1,755 tests: 59 failures, 22 errors, 26 skips. The named failure/error sets are identical (no baseline-only or candidate-only failure); the 15-test increase is the candidate's tests. This shows no newly introduced full-suite failure, but the repository-wide suite is not green. The known failures include environment/network-guard and stale catalog expectations; the focused Domainer tests passed.

These are local tests, not a deployed browser/DEV validation. No real-domain import, allowlist activation, installation or cutover was performed.

## Release gates

Before a future DEV promotion, the host operator must confirm source commit and artifact SHA-256, approve both port keys separately, preflight Core and worker composition, create backup/rollback, and test the interface with synthetic accounts. First DEV activity should be a read-only dry-run only. Import and cutover need separate explicit operational approval after reviewing the evidence and recovery plan.

## Interface review evidence

Source review confirms the Dashboard Shell `_nav.html` and `/dashboard/preferences.js` are used; the plugin adds no duplicate navigation or theme implementation. The plugin menu uses the translated commercial label “Domainer — Domínios” / “Domainer — Domains”, with technical plugin ID `domain-watcher`. The main view includes domain inventory/search/filtering, Superadmin account/domain administration, TXT verification routes, monitoring tables/history, settings link and notification preferences. Client routes are permission-scoped and use the selected account context. Existing route and template tests passed, including customer account isolation. A deployed browser capture was not available because this candidate is deliberately not installed in DEV; responsive behavior and shell preferences therefore remain source/test reviewed, not visually certified against the live Dashboard.

## Known limitations and current deployment gate

- Crosswalk proposals are validated/staged, but plans with unresolved or manual-review findings are deliberately refused. There is not yet an administrative resolution workflow. Cases involving divergent ownership, ambiguous Registry resources, or missing association remain hard blockers; no import/cutover may proceed for them.
- The live DEV status check reports Core release `atlas-accounting-notifications-host-01-ee87785`, Core/worker active, public health 200, and Domain Watcher 0.2.6. This integration branch is based on a different Core history and lacks substantial changes present in the active release, including current Core additions; the candidate is not yet reconciled onto the live baseline.
- Both migration ports are independent host grants and remain unapproved/uncomposed in DEV. Plugin manifests cannot approve them. The current Core candidate's callbacks and verifier therefore cannot be exercised in the live composition yet.
- The `plugin-dev.ps1` subdirectory fix is implemented and tested locally, but is not yet merged/published as the official helper.
- No deployed browser screenshots, viewport-level responsive certification, or live Superadmin/customer session tests were performed; those require a separate DEV installation and validation window.
