# 47Flare Independent Demo Plugin

This is an independent SDK exercise built from the public G61 SDK materials.
The plugin implements Core API 1.1.0 and contains no imports from `core` or
legacy application modules. It is a laboratory example only.

## Package

- Distribution: `47flare-independent-demo`
- Plugin ID and entry point: `independent-demo`
- Package: `flare_independent_plugin`
- Route: `GET /independent-demo` and `POST /independent-demo/action`
- Permissions: `independent-demo:view` and `independent-demo:manage`

The host owns the approval spec and the enabled plugin set. The wheel does not
approve or activate itself. See `host_config.py` for the minimum host-owned
specification. `test_installed_independent_plugin.py` is a synthetic host
harness based on the public SDK installed-example harness.

## Build and offline proof

Build into a directory outside the checkout:

```powershell
& .\sdk\build_independent_demo.ps1 -PythonPath C:\path\python.exe -WheelOutputDirectory C:\path\g62-wheels -Version 1.0.0
```

For the isolated G62 A→B→A lifecycle exercise, build version `1.1.0` into a
different empty output directory with `-Version 1.1.0`. The builder copies the
public demo into that external directory and changes only the project and
plugin-manifest versions before the deterministic offline wheel build. Never
reuse an existing staging directory or install over the active interpreter.

Create a disposable venv, install Flask only from an approved local wheelhouse,
then install the generated plugin wheel with `--no-index --no-deps`. Run
`pip check`, `sdk/tests/test_installed_independent_plugin.py`, uninstall the
plugin, and run `sdk/tests/test_independent_core_absent.py`. No network access
is required or attempted.

This is not an operational plugin. The host process loads plugin code in-process;
package metadata and RECORD checks do not authenticate the publisher or sandbox
the code.
