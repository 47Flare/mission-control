"""Provenance checks against disposable, PEP 376 installed distributions."""
import base64
import csv
import hashlib
import importlib.metadata
import importlib.resources
import importlib.util
import io
import marshal
from pathlib import Path
import sys
import struct
import tempfile
import unittest
from unittest.mock import patch
from importlib.metadata import PathDistribution

from core.plugin_distributions import (
    ENTRY_POINT_GROUP,
    _VERIFIED_IMPORTERS,
    _VERIFIED_IMPORTERS_LOCK,
    PluginDistributionError,
    load_verified_plugin,
    resolve_installed_plugin,
    read_verified_manifest,
    verify_loaded_module,
)


class InstalledPluginDistributionTests(unittest.TestCase):
    def tearDown(self):
        with _VERIFIED_IMPORTERS_LOCK:
            importer = _VERIFIED_IMPORTERS.pop("demo_plugin", None)
            if importer in sys.meta_path:
                sys.meta_path.remove(importer)
            for name, module in tuple(sys.modules.items()):
                if ((name == "demo_plugin" or name.startswith("demo_plugin."))
                        and getattr(getattr(module, "__spec__", None), "loader", None) is importer):
                    sys.modules.pop(name, None)

    def install_fixture(self, root, *, version="1.0.0", entrypoint="demo_plugin:create_plugin",
                        manifest=True, module=True, requires="", extra_entrypoints=()):
        site = Path(root) / "site-packages"
        package = site / "demo_plugin"
        package.mkdir(parents=True, exist_ok=True)
        dist_info = site / f"demo_plugin-{version}.dist-info"
        dist_info.mkdir(parents=True, exist_ok=True)
        files = {}
        if module:
            files["demo_plugin/__init__.py"] = b"def create_plugin():\n    return 'fixture-plugin'\n"
            (package / "__init__.py").write_bytes(files["demo_plugin/__init__.py"])
        if manifest:
            files["demo_plugin/manifest.json"] = (
                '{"name":"demo","version":"1.0.0","entrypoint":"demo_plugin:create_plugin",'
                '"api_min":"1.1.0","api_max":"1.1.0","dependencies":[]}\n'
            ).encode()
            (package / "manifest.json").write_bytes(files["demo_plugin/manifest.json"])
        templates = package / "templates"
        templates.mkdir(exist_ok=True)
        files["demo_plugin/templates/view.html"] = b"<p>fixture</p>\n"
        (templates / "view.html").write_bytes(files["demo_plugin/templates/view.html"])
        metadata = (f"Metadata-Version: 2.1\nName: demo-plugin\nVersion: {version}\n"
                    + (f"Requires-Dist: {requires}\n" if requires else "") + "\n").encode()
        ep_lines = [f"demo = {entrypoint}"]
        ep_lines.extend(f"{name} = {value}" for name, value in extra_entrypoints)
        ep_data = (f"[{ENTRY_POINT_GROUP}]\n" + "\n".join(ep_lines) + "\n\n").encode()
        (dist_info / "METADATA").write_bytes(metadata)
        (dist_info / "entry_points.txt").write_bytes(ep_data)
        files["demo_plugin-" + version + ".dist-info/METADATA"] = metadata
        files["demo_plugin-" + version + ".dist-info/entry_points.txt"] = ep_data
        rows = []
        for relative, content in files.items():
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
            rows.append((relative, f"sha256={digest}", str(len(content))))
        record_name = f"demo_plugin-{version}.dist-info/RECORD"
        rows.append((record_name, "", ""))
        output = io.StringIO()
        csv.writer(output, lineterminator="\n").writerows(rows)
        (dist_info / "RECORD").write_text(output.getvalue(), encoding="utf-8")
        return site, importlib.metadata.PathDistribution(dist_info)

    def install_foreign_distribution(self, root, name, version, entries):
        site = Path(root) / "foreign-site"
        dist_info = site / f"{name}-{version}.dist-info"
        dist_info.mkdir(parents=True, exist_ok=True)
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n".encode()
        ep_data = (f"[{ENTRY_POINT_GROUP}]\n" + "\n".join(
            f"{ep_name} = {value}" for ep_name, value in entries
        ) + "\n\n").encode()
        (dist_info / "METADATA").write_bytes(metadata)
        (dist_info / "entry_points.txt").write_bytes(ep_data)
        rows = []
        for relative, content in (
            (f"{name}-{version}.dist-info/METADATA", metadata),
            (f"{name}-{version}.dist-info/entry_points.txt", ep_data),
        ):
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
            rows.append((relative, f"sha256={digest}", str(len(content))))
        rows.append((f"{name}-{version}.dist-info/RECORD", "", ""))
        output = io.StringIO()
        csv.writer(output, lineterminator="\n").writerows(rows)
        (dist_info / "RECORD").write_text(output.getvalue(), encoding="utf-8")
        return PathDistribution(dist_info)

    def update_record(self, site, relative, content):
        record = next(site.glob("*.dist-info/RECORD"))
        with record.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.reader(stream))
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        for row in rows:
            if row[0] == relative:
                row[1:] = [f"sha256={digest}", str(len(content))]
        output = io.StringIO()
        csv.writer(output, lineterminator="\n").writerows(rows)
        record.write_text(output.getvalue(), encoding="utf-8")

    def write_recorded_file(self, site, relative, content, *, unhashed=False):
        path = site.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        record = next(site.glob("*.dist-info/RECORD"))
        with record.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.reader(stream))
        digest = ""
        if not unhashed:
            value = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
            digest = f"sha256={value}"
        replacement = (relative, digest, str(len(content)) if digest else "")
        for row in rows:
            if row[0] == relative:
                row[:] = replacement
                break
        else:
            rows.append(replacement)
        output = io.StringIO()
        csv.writer(output, lineterminator="\n").writerows(rows)
        record.write_text(output.getvalue(), encoding="utf-8")
        return path

    def write_pyc(self, site, source_relative, code, *, timestamp=None, add_record=True):
        source_path = site.joinpath(*source_relative.split("/"))
        pyc_path = Path(importlib.util.cache_from_source(str(source_path)))
        content = compile(code, str(source_path), "exec")
        stamp = int(source_path.stat().st_mtime) if timestamp is None else timestamp
        header = importlib.util.MAGIC_NUMBER + struct.pack(
            "<III", 0, stamp & 0xFFFFFFFF, source_path.stat().st_size
        )
        pyc = header + marshal.dumps(content)
        if add_record:
            relative = pyc_path.relative_to(site).as_posix()
            return self.write_recorded_file(site, relative, pyc, unhashed=True)
        pyc_path.parent.mkdir(parents=True, exist_ok=True)
        pyc_path.write_bytes(pyc)
        return pyc_path

    def resolve(self, distribution, *, module="demo_plugin", value="demo_plugin:create_plugin",
                manifest_path="demo_plugin/manifest.json", allowed_roots=None):
        return resolve_installed_plugin(
            distribution_name="demo-plugin", entry_point_name="demo",
            entry_point_value=value, module_name=module, manifest_path=manifest_path,
            allowed_roots=allowed_roots,
        )

    def test_valid_installed_distribution_resolves_and_loads_its_factory(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    self.assertEqual(read_verified_manifest(verified)["version"], "1.0.0")
                    result = load_verified_plugin(verified)
                    module = sys.modules["demo_plugin"]
                    verify_loaded_module(module, verified)
                    self.assertEqual(result, "fixture-plugin")
                    self.assertIn(
                        "fixture", importlib.resources.files(module).joinpath(
                            "templates"
                        ).joinpath("view.html").read_text(encoding="utf-8")
                    )
                finally:
                    sys.path.remove(str(site))

    def test_verified_module_has_file_location_for_flask_blueprints(self):
        from flask import Blueprint

        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            source = (
                b"from flask import Blueprint\n"
                b"def create_plugin():\n"
                b"    return Blueprint('verified_fixture', __name__, "
                b"template_folder='templates')\n"
            )
            self.write_recorded_file(site, "demo_plugin/__init__.py", source)
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    blueprint = load_verified_plugin(verified)
                    module = sys.modules["demo_plugin"]
                    self.assertEqual(Path(module.__file__), site / "demo_plugin" / "__init__.py")
                    self.assertIsInstance(blueprint, Blueprint)
                    self.assertEqual(blueprint.root_path, str((site / "demo_plugin").resolve()))
                finally:
                    sys.path.remove(str(site))

    def _load_fixture(self, site, dist):
        with patch("core.plugin_distributions.distributions", return_value=[dist]):
            verified = self.resolve(dist, allowed_roots=[site])
            return load_verified_plugin(verified)

    def test_legitimate_cached_bytecode_is_ignored_and_verified_source_runs(self):
        with tempfile.TemporaryDirectory() as root:
            site, _ = self.install_fixture(root)
            source = b"def create_plugin():\n    return VALUE\nVALUE='source'\n"
            self.write_recorded_file(site, "demo_plugin/__init__.py", source)
            self.write_pyc(site, "demo_plugin/__init__.py", source.decode())
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    self.assertEqual(self._load_fixture(site, dist), "source")
                finally:
                    sys.path.remove(str(site))

    def test_timestamp_and_size_matched_adulterated_pyc_never_runs(self):
        with tempfile.TemporaryDirectory() as root:
            site, _ = self.install_fixture(root)
            source = b"def create_plugin():\n    return VALUE\nVALUE='source'\n"
            self.write_recorded_file(site, "demo_plugin/__init__.py", source)
            self.write_pyc(
                site, "demo_plugin/__init__.py",
                "def create_plugin():\n    return VALUE\nVALUE='tampered-pyc'\n",
            )
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    self.assertEqual(self._load_fixture(site, dist), "source")
                finally:
                    sys.path.remove(str(site))

    def test_stale_pyc_is_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            site, _ = self.install_fixture(root)
            source = b"def create_plugin():\n    return VALUE\nVALUE='source'\n"
            self.write_recorded_file(site, "demo_plugin/__init__.py", source)
            source_path = site / "demo_plugin" / "__init__.py"
            self.write_pyc(site, "demo_plugin/__init__.py",
                           "def create_plugin():\n    return VALUE\nVALUE='stale-pyc'\n",
                           timestamp=int(source_path.stat().st_mtime) - 5)
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    self.assertEqual(self._load_fixture(site, dist), "source")
                finally:
                    sys.path.remove(str(site))

    def test_bytecode_created_after_resolution_is_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    self.write_pyc(
                        site, "demo_plugin/__init__.py",
                        "def create_plugin():\n    return VALUE\nVALUE='late-pyc'\n",
                        add_record=False,
                    )
                    self.assertEqual(load_verified_plugin(verified), "fixture-plugin")
                finally:
                    sys.path.remove(str(site))

    def test_source_modified_after_resolution_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    (site / "demo_plugin" / "__init__.py").write_text(
                        "raise RuntimeError('modified source executed')\n", encoding="utf-8"
                    )
                    with self.assertRaisesRegex(PluginDistributionError, "hash mismatch"):
                        load_verified_plugin(verified)
                finally:
                    sys.path.remove(str(site))

    def test_verified_importer_checks_submodules_during_factory_and_after_factory(self):
        with tempfile.TemporaryDirectory() as root:
            site, _ = self.install_fixture(root)
            init = ("def create_plugin():\n"
                    "    from .during import VALUE\n"
                    "    def late():\n"
                    "        from .late import VALUE as LATE_VALUE\n"
                    "        return LATE_VALUE\n"
                    "    return VALUE, late\n").encode()
            self.write_recorded_file(site, "demo_plugin/__init__.py", init)
            during = b"VALUE='during-source'\n"
            late = b"VALUE='late-source'\n"
            self.write_recorded_file(site, "demo_plugin/during.py", during)
            self.write_recorded_file(site, "demo_plugin/late.py", late)
            self.write_pyc(site, "demo_plugin/during.py", "VALUE='during-pyc'\n")
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    plugin_value, late_import = self._load_fixture(site, dist)
                    self.write_pyc(site, "demo_plugin/late.py", "VALUE='late-pyc'\n",
                                   add_record=False)
                    self.assertEqual(plugin_value, "during-source")
                    self.assertEqual(late_import(), "late-source")
                finally:
                    sys.path.remove(str(site))

    def test_missing_distribution_is_rejected(self):
        with patch("core.plugin_distributions.distributions", return_value=[]):
            with self.assertRaisesRegex(PluginDistributionError, "distribution is missing"):
                self.resolve(None)

    def test_duplicate_distribution_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            _, dist = self.install_fixture(root)
            with patch("core.plugin_distributions.distributions", return_value=[dist, dist]):
                with self.assertRaisesRegex(PluginDistributionError, "distribution is duplicated"):
                    self.resolve(dist)

    def test_manifest_absence_and_removed_package_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root, manifest=False)
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "file record"):
                    self.resolve(dist, allowed_roots=[site])
            (site / "demo_plugin" / "__init__.py").unlink()
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "missing or ambiguous"):
                    self.resolve(dist, allowed_roots=[site])

    def test_entrypoint_divergence_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root, entrypoint="evil:run")
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "does not match"):
                    self.resolve(dist, allowed_roots=[site])

    def test_unexpected_extra_entrypoint_in_candidate_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(
                root, extra_entrypoints=(("unreviewed", "unreviewed_plugin:run"),)
            )
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "exactly one Core plugin"):
                    self.resolve(dist, allowed_roots=[site])

    def test_distinct_entrypoint_from_another_distribution_is_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            other = self.install_foreign_distribution(
                root, "other-plugin", "2.0.0", (("other", "other_plugin:create_plugin"),)
            )
            with patch("core.plugin_distributions.distributions", return_value=[dist, other]):
                sys.path.insert(0, str(site))
                try:
                    self.assertEqual(self.resolve(dist, allowed_roots=[site]).entry_point.name, "demo")
                finally:
                    sys.path.remove(str(site))
                    sys.modules.pop("demo_plugin", None)

    def test_same_plugin_entrypoint_claimed_by_another_distribution_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            other = self.install_foreign_distribution(
                root, "other-plugin", "2.0.0", (("demo", "other_plugin:create_plugin"),)
            )
            with patch("core.plugin_distributions.distributions", return_value=[dist, other]):
                with self.assertRaisesRegex(PluginDistributionError, "claimed by multiple"):
                    self.resolve(dist, allowed_roots=[site])

    def test_missing_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root, requires="missing-plugin-dependency>=1")
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "dependency is missing"):
                    self.resolve(dist, allowed_roots=[site])

    def test_record_hash_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            (site / "demo_plugin" / "__init__.py").write_text("tampered", encoding="utf-8")
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "hash mismatch"):
                    self.resolve(dist, allowed_roots=[site])

    def test_missing_record_hash_for_python_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, _ = self.install_fixture(root)
            self.write_recorded_file(
                site, "demo_plugin/__init__.py",
                b"def create_plugin():\n    return 'fixture-plugin'\n", unhashed=True,
            )
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "no RECORD hash"):
                    self.resolve(dist, allowed_roots=[site])

    def test_invalid_manifest_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            invalid = b"{invalid-json"
            (site / "demo_plugin" / "manifest.json").write_bytes(invalid)
            self.update_record(site, "demo_plugin/manifest.json", invalid)
            dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    with self.assertRaisesRegex(PluginDistributionError, "manifest is missing or invalid"):
                        read_verified_manifest(verified)
                finally:
                    sys.path.remove(str(site))

    def test_packaged_resource_hash_is_checked(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            (site / "demo_plugin" / "templates" / "view.html").write_text("changed", encoding="utf-8")
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path.insert(0, str(site))
                try:
                    with self.assertRaisesRegex(PluginDistributionError, "hash mismatch"):
                        self.resolve(dist, allowed_roots=[site])
                finally:
                    sys.path.remove(str(site))

    def test_module_shadowing_is_rejected_before_entrypoint_load(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            shadow = Path(root) / "shadow"
            (shadow / "demo_plugin").mkdir(parents=True)
            (shadow / "demo_plugin" / "__init__.py").write_text("raise RuntimeError('must not run')")
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                sys.path[:0] = [str(shadow), str(site)]
                try:
                    with self.assertRaisesRegex(PluginDistributionError, "shadowed"):
                        self.resolve(dist, allowed_roots=[site])
                finally:
                    sys.path.remove(str(shadow))
                    sys.path.remove(str(site))
                    sys.modules.pop("demo_plugin", None)

    def test_unexpected_install_location_and_manifest_version_mismatch_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            site, dist = self.install_fixture(root)
            with patch("core.plugin_distributions.distributions", return_value=[dist]):
                with self.assertRaisesRegex(PluginDistributionError, "outside the interpreter"):
                    self.resolve(dist)
                manifest = ('{"name":"demo","version":"9.9.9",'
                            '"entrypoint":"demo_plugin:create_plugin"}').encode()
                (site / "demo_plugin" / "manifest.json").write_bytes(manifest)
                self.update_record(site, "demo_plugin/manifest.json", manifest)
                dist = importlib.metadata.PathDistribution(next(site.glob("*.dist-info")))
                sys.path.insert(0, str(site))
                try:
                    verified = self.resolve(dist, allowed_roots=[site])
                    with self.assertRaisesRegex(PluginDistributionError, "version does not match"):
                        read_verified_manifest(verified)
                finally:
                    sys.path.remove(str(site))


if __name__ == "__main__":
    unittest.main()
