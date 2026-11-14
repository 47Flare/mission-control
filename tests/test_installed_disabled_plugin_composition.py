"""Installed optional plugin discovery must remain inert when disabled."""
import base64
import csv
import hashlib
import importlib.metadata
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from core import create_core_app
from core.contracts import CoreServices
from core.plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


class _Host:
    def current_identity(self):
        return None

    def authorize(self, _request):
        raise AssertionError("disabled plugin must not authorize requests")

    def emit(self, *_args, **_kwargs):
        return None


def _install_ticker_metadata(root: Path):
    site = root / "site-packages"
    package = site / "ticker_gateway"
    dist_info = site / "47flare_ticker_plugin-1.0.1.dist-info"
    package.mkdir(parents=True)
    dist_info.mkdir(parents=True)
    files = {
        "ticker_gateway/__init__.py": (
            b"raise RuntimeError('disabled package code was imported')\n"
            b"def create_plugin():\n    raise AssertionError('loader was called')\n"
        ),
        "ticker_gateway/manifest.json": (
            b'{"name":"ticker","version":"1.0.1",'
            b'"entrypoint":"ticker_gateway:create_plugin",'
            b'"api_min":"1.1.0","api_max":"1.1.0","dependencies":[]}\n'
        ),
        "47flare_ticker_plugin-1.0.1.dist-info/METADATA":
            b"Metadata-Version: 2.1\nName: 47flare-ticker-plugin\nVersion: 1.0.1\n\n",
        "47flare_ticker_plugin-1.0.1.dist-info/entry_points.txt": (
            b"[47flare.core.plugins]\nticker = ticker_gateway:create_plugin\n\n"
        ),
    }
    for relative, content in files.items():
        path = site.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    rows = []
    for relative, content in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        rows.append((relative, f"sha256={digest}", str(len(content))))
    rows.append(("47flare_ticker_plugin-1.0.1.dist-info/RECORD", "", ""))
    output = io.StringIO()
    csv.writer(output, lineterminator="\n").writerows(rows)
    (dist_info / "RECORD").write_text(output.getvalue(), encoding="utf-8")
    return site, importlib.metadata.PathDistribution(dist_info)


def _install_hosting_metadata(root: Path):
    site = root / "site-packages"
    package = site / "hosting_plugin"
    dist_info = site / "47flare_hosting_plugin-1.0.0.dist-info"
    package.mkdir(parents=True)
    dist_info.mkdir(parents=True)
    files = {
        "hosting_plugin/__init__.py": (
            b"raise RuntimeError('disabled Hosting package was imported')\n"
            b"def create_plugin():\n    raise AssertionError('loader was called')\n"
        ),
        "hosting_plugin/manifest.json": (
            b'{"name":"hosting","version":"1.0.0",'
            b'"entrypoint":"hosting_plugin:create_plugin",'
            b'"api_min":"1.1.0","api_max":"1.1.0","dependencies":[]}\n'
        ),
        "47flare_hosting_plugin-1.0.0.dist-info/METADATA":
            b"Metadata-Version: 2.1\nName: 47flare-hosting-plugin\nVersion: 1.0.0\n\n",
        "47flare_hosting_plugin-1.0.0.dist-info/entry_points.txt": (
            b"[47flare.core.plugins]\nhosting = hosting_plugin:create_plugin\n\n"
        ),
    }
    for relative, content in files.items():
        path = site.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    rows = []
    for relative, content in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        rows.append((relative, f"sha256={digest}", str(len(content))))
    rows.append(("47flare_hosting_plugin-1.0.0.dist-info/RECORD", "", ""))
    output = io.StringIO()
    csv.writer(output, lineterminator="\n").writerows(rows)
    (dist_info / "RECORD").write_text(output.getvalue(), encoding="utf-8")
    return site, importlib.metadata.PathDistribution(dist_info)


class InstalledDisabledPluginCompositionTests(unittest.TestCase):
    def test_verified_installed_hosting_is_disabled_without_import_or_routes(self):
        with tempfile.TemporaryDirectory(prefix="installed-disabled-hosting-") as directory:
            site, distribution = _install_hosting_metadata(Path(directory))
            saved_modules = {
                name: module for name, module in tuple(sys.modules.items())
                if name == "hosting_plugin" or name.startswith("hosting_plugin.")
            }
            for name in saved_modules:
                sys.modules.pop(name, None)
            saved_path = list(sys.path)
            checkout_roots = {
                Path(__file__).resolve().parents[1],
                Path(__file__).resolve().parents[1] / "tests",
            }
            sys.path[:] = [
                entry for entry in sys.path
                if Path(entry or ".").resolve() not in checkout_roots
            ]
            sys.path.insert(0, str(site))
            try:
                from core.plugin_distributions import (
                    resolve_installed_plugin as resolve_installed,
                )

                def resolve_fixture(**kwargs):
                    return resolve_installed(**kwargs, allowed_roots=[site])

                host = _Host()
                services = CoreServices(identity=host, authorization=host, audit=host)
                with (patch("core.plugin_distributions.distributions",
                            return_value=(distribution,)),
                      patch("core.plugin_sources.resolve_installed_plugin",
                            side_effect=resolve_fixture)):
                    sources = core_plugin_sources(allow_source_tree=False)
                    self.assertEqual([source.manifest.name for source in sources], ["hosting"])
                    app = create_core_app(
                        secret_key="synthetic-installed-hosting-key-32-bytes",
                        services=services,
                        sources=sources,
                        enabled_plugins=(),
                        trusted_plugins=TRUSTED_CORE_PLUGINS,
                    )
                manager = app.extensions["47flare.plugin_manager"]
                self.assertEqual(manager.states["hosting"], "disabled")
                self.assertEqual(manager.diagnostics["hosting"]["code"],
                                 "disabled_by_configuration")
                self.assertNotIn("hosting", manager._instances)
                self.assertNotIn("hosting_plugin", sys.modules)
                self.assertEqual(app.test_client().get("/hosting").status_code, 404)
                self.assertEqual(app.test_client().get("/core/health").status_code, 200)
            finally:
                sys.path[:] = saved_path
                for name in tuple(sys.modules):
                    if name == "hosting_plugin" or name.startswith("hosting_plugin."):
                        sys.modules.pop(name, None)
                sys.modules.update(saved_modules)

    def test_verified_installed_plugin_is_discovered_but_never_imported_when_disabled(self):
        with tempfile.TemporaryDirectory(prefix="installed-disabled-") as directory:
            site, distribution = _install_ticker_metadata(Path(directory))
            saved_modules = {
                name: module for name, module in tuple(sys.modules.items())
                if name == "ticker_gateway" or name.startswith("ticker_gateway.")
            }
            for name in saved_modules:
                sys.modules.pop(name, None)
            saved_path = list(sys.path)
            sys.path.insert(0, str(site))
            try:
                checkout_roots = {
                    Path(__file__).resolve().parents[1],
                    Path(__file__).resolve().parents[1] / "tests",
                }
                sys.path[:] = [
                    entry for entry in sys.path
                    if Path(entry or ".").resolve() not in checkout_roots
                ]
                sys.path.insert(0, str(site))
                host = _Host()
                services = CoreServices(identity=host, authorization=host, audit=host)
                from core.plugin_distributions import (
                    resolve_installed_plugin as resolve_installed,
                )

                def resolve_fixture(**kwargs):
                    return resolve_installed(**kwargs, allowed_roots=[site])

                with (patch("core.plugin_distributions.distributions",
                            return_value=(distribution,)),
                      patch("core.plugin_sources.resolve_installed_plugin",
                            side_effect=resolve_fixture),
                      patch("core.plugin_sources.load_verified_plugin",
                            side_effect=AssertionError("disabled source was loaded")) as load):
                    sources = core_plugin_sources(allow_source_tree=False)
                    self.assertEqual([source.manifest.name for source in sources], ["ticker"])
                    app = create_core_app(
                        secret_key="synthetic-installed-disabled-key-32-bytes",
                        services=services,
                        sources=sources,
                        enabled_plugins=(),
                        trusted_plugins=TRUSTED_CORE_PLUGINS,
                    )
                manager = app.extensions["47flare.plugin_manager"]
                self.assertEqual(manager.states["ticker"], "disabled")
                self.assertEqual(manager.diagnostics["ticker"]["code"],
                                 "disabled_by_configuration")
                self.assertNotIn("ticker", manager._instances)
                self.assertNotIn("ticker_gateway", sys.modules)
                self.assertEqual(app.test_client().get("/ticker/health").status_code, 404)
                self.assertEqual(app.test_client().get("/core/health").status_code, 200)
                load.assert_not_called()
            finally:
                sys.path[:] = saved_path
                for name in tuple(sys.modules):
                    if name == "ticker_gateway" or name.startswith("ticker_gateway."):
                        sys.modules.pop(name, None)
                sys.modules.update(saved_modules)

    def test_plugin_lifecycle_failure_logs_sanitized_message_and_private_stack(self):
        from core.plugins import _log_plugin_lifecycle_failure

        try:
            raise RuntimeError("Blueprint root failed for user@example.test password=synthetic-secret-value at /srv/private/core.py")
        except RuntimeError as exc:
            with self.assertLogs("core.plugins", level="ERROR") as captured:
                _log_plugin_lifecycle_failure("ticker", "register", exc, "attempt-fixture")
        output = "\n".join(captured.output)
        self.assertIn("plugin=ticker", output)
        self.assertIn("attempt_id=attempt-fixture", output)
        self.assertIn("phase=register", output)
        self.assertIn("error_type=RuntimeError", output)
        self.assertIn("message=Blueprint root failed for <email> password=<redacted> at <path>", output)
        self.assertIn("stack=", output)
        self.assertNotIn("synthetic-secret-value", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
