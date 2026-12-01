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

Run from the repository root in an isolated build environment. The build backend is pinned in `domain_watcher/pyproject.toml`; do not install build dependencies into the Core runtime. The current `dev/plugin-dev.ps1` has no project-subdirectory parameter, so it cannot yet rebuild this package from an archived repository commit during `deploy`. Until the separately maintained helper supports an explicit contained project path, use this command only to prepare/review the local wheel; do not bypass the official deployment path. Compare the wheel payload against a clean build from the exact source commit with `dev/compare_wheel_payload.py` (after building both wheels), and run official `plugin-dev.ps1 verify` for hash verification.

## Local validation

The focused combined regression after the version bump passed **127 tests, 1 skipped**. The optional skip is `test_actual_core_candidate_v1_compatibility`, which requires a separate Core candidate worktree; the synthetic E2E uses the integrated Core code directly. `py_compile` and `git diff --check` passed. The official `plugin-dev.ps1 verify` returned `SHA256_OK`; a clean wheel built from `git archive 71ac019` compared `PAYLOAD_IDENTICAL members=27`. An isolated `pip --no-deps --target` install imported the packaged manifest as `domain-watcher` 0.2.7 and found all three templates.

The requested full repository regression ran 1,770 tests but did **not** pass: 59 failures, 22 errors, 26 skips. The full-run failures span unrelated Core/authentication/dashboard/Maily/packaging tests. Among domain-labelled cases, two G48 legacy-monitoring tests failed in the full discovery run but passed when rerun directly (2/2); the test suite also has a known shared laboratory network guard that blocks an HTTP Gateway localhost test under full discovery, and a source-catalog assertion expecting Maily 1.4.0 while this checkout declares 1.4.9. No Domainer focused test failed. The complete suite is therefore a release-review blocker until Atlas reconciles the repository-level failures; they have not been attributed to this candidate without a baseline comparison.

These are local tests, not a deployed browser/DEV validation. No real-domain import, allowlist activation, installation or cutover was performed.

## Release gates

Before a future DEV promotion, the host operator must confirm source commit and artifact SHA-256, approve both port keys separately, preflight Core and worker composition, create backup/rollback, and test the interface with synthetic accounts. First DEV activity should be a read-only dry-run only. Import and cutover need separate explicit operational approval after reviewing the evidence and recovery plan.

## Interface review evidence

Source review confirms the Dashboard Shell `_nav.html` and `/dashboard/preferences.js` are used; the plugin adds no duplicate navigation or theme implementation. The plugin menu uses the translated commercial label “Domainer — Domínios” / “Domainer — Domains”, with technical plugin ID `domain-watcher`. The main view includes domain inventory/search/filtering, Superadmin account/domain administration, TXT verification routes, monitoring tables/history, settings link and notification preferences. Client routes are permission-scoped and use the selected account context. Existing route and template tests passed, including customer account isolation. A deployed browser capture was not available because this candidate is deliberately not installed in DEV; responsive behavior and shell preferences therefore remain source/test reviewed, not visually certified against the live Dashboard.

## Known limitations in this candidate

- Crosswalk proposals are validated/staged, but plans with unresolved or manual-review findings are deliberately refused. There is not yet a host-reviewed conflict resolution/selection workflow that can turn such a plan into an approved import. The only integrated import scenario is a clean synthetic plan; conflicted inventory must not be imported or cut over.
- The Core release candidate is local to the integration branch, and both host ports remain unapproved/uncomposed in DEV.
- The existing official `plugin-dev.ps1` CLI does not accept a project subdirectory. Wheel build and source payload equivalence are proven locally, but official deploy preflight cannot yet rebuild this package from the repository root archive. Keep deployment blocked until MC-DEVOPS-02 supplies the supported contained project-path option.
- No deployed browser screenshots, viewport-level responsive certification, or live Superadmin/customer session tests were performed; those require a separate DEV installation and validation window.
