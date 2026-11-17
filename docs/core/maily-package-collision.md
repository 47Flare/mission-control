# Maily package namespace in modular standalone

## Cause

The repository keeps the historical top-level `maily/` package for the legacy
BO and for compatibility facades. A normal `git archive` copied that directory
into the standalone application's import root (`app/maily`). The standalone
host separately resolves `47flare-maily-plugin` from its private Python
environment and verifies its entry point, installed `RECORD`, module origin,
manifest and source bytes. Both copies claim the Python root `maily`, so the
loader correctly rejects the ambiguous source instead of weakening its
distribution checks.

The standalone Core itself does not import Maily to start. `core/dashboard.py`
and `core/dashboard_lab.py` inspect plugin state/ports; `core/dashboard_shell.py`
checks an exception's module name. `core/plugin_sources.py` declares the
verified distribution entry point. The old `auth.py`,
`legacy_dashboard_composition.py`, `email_manager.py`, `settings.py`,
`mail_lab_engine.py` and `stalwart_write.py` use legacy imports/facades, but
those paths are not part of standalone composition. The facades import
`maily.compatibility` lazily when called, so they remain in the repository and
in the legacy BO; the standalone release builder excludes the conflicting
plugin package roots from the modular app tree.

## Packaging contract

Build releases with `deploy/build_standalone_release.py`, not a plain
`git archive`:

```powershell
python deploy/build_standalone_release.py --commit <commit> --output <private-release>.tar
```

The active host also has `47flare-ticker-plugin` 1.4.1 installed, while the
release contains an old `ticker_gateway/` source tree with that same import
root. The same audit found two copies, so the standalone bundle excludes both
top-level roots: `maily` and `ticker_gateway`. Neither root is imported by the
Core itself; the verified distribution loader owns both namespaces. The other
optional roots were checked against the live venv: no matching distributions
are installed for `filer_plugin`, `hosting_plugin`, `activity_plugin`,
`sql_eler` or `plugins`.

The helper archives the tracked root tree under `app/`, excluding exactly those
two legacy plugin source directories. It retains Core, host templates, the legacy facade files,
and all other tracked files. It changes no Git source
and does not delete the package from the legacy BO. `tests/test_standalone_release_packaging.py`
asserts these properties.

The verified plugin loader remains unchanged. For Maily or Ticker enabled, the
namespace must resolve through the approved installed distribution and its
hashes. When either is disabled or absent, the Core must not import that
namespace. Installing a wheel does not enable it; host approval and Plugin
Manager still control lifecycle.

## Collision audit

The standalone validator protects the optional roots `filer_plugin`, `maily`,
`sql_eler`, `ticker_gateway`, `hosting_plugin`, `activity_plugin` and `plugins`.
The other top-level directories with matching names also need to remain out of
the standalone application root whenever an independently installed wheel for
that root is selected. Audit the current host catalogue and `sys.path` before
packaging other distribution-backed plugins. This release fix is intentionally
narrow to the two duplicate roots observed on the active host; it does not
broaden the set of approved plugins or change the loader. Other roots are
excluded only if a live-host audit demonstrates a matching installed
distribution.

## Rollback

Keep the previous standalone release intact. Roll back by switching the
standalone service's code release to that preserved directory and restarting
only `47flare-core-standalone.service`. This packaging change has no database,
configuration, grant, or Stalwart effects; do not restore SQLite as part of
code rollback.
