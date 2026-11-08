"""Build and smoke-test Ticker wheel install/upgrade/rollback/uninstall.

Build Python must have pip and setuptools. Test Python must be the dedicated
G9 worktree venv; all installation commands are local-wheel-only, no-deps.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DIST_NAME = '47flare-ticker-email-gateway'
PLUGIN_DIR = ROOT / 'ticker_gateway'


def run(command, *, cwd, capture=False):
    environment = os.environ.copy()
    scratch = str(ROOT.parents[1].resolve())
    environment.update({
        'TEMP': scratch,
        'TMP': scratch,
        'TMPDIR': scratch,
        'SOURCE_DATE_EPOCH': '315532800',  # Reproducible ZIP timestamp: 1980-01-01 UTC.
    })
    result = subprocess.run(
        [str(part) for part in command], cwd=cwd, env=environment, check=True,
        text=True, stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )
    return result.stdout.strip() if capture else ''


def python_value(python, code, *, cwd):
    return run([python, '-I', '-c', code], cwd=cwd, capture=True)


def pip(test_python, *arguments, cwd):
    return run([test_python, '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check',
                *arguments], cwd=cwd, capture=True)


def build_wheel(builder, source, output, *, cwd):
    output.mkdir(parents=True, exist_ok=True)
    run([builder, '-m', 'pip', '--isolated', '--disable-pip-version-check',
         'wheel', '--no-deps', '--no-build-isolation', '--wheel-dir', output, source], cwd=cwd)
    wheels = list(output.glob('*.whl'))
    if len(wheels) != 1:
        raise RuntimeError(f'Expected one wheel in {output}, found {len(wheels)}')
    return wheels[0]


def smoke_script(expected_version):
    return f'''\
import importlib.metadata
import json
from pathlib import Path
import socket
import sys
import threading

expected_version = {expected_version!r}
original_socket = socket.socket
original_thread = threading.Thread
def blocked(*args, **kwargs):
    raise AssertionError("Ticker import attempted a socket or thread side effect")
socket.socket = blocked
threading.Thread = blocked
import ticker_gateway
socket.socket = original_socket
threading.Thread = original_thread

import importlib.resources
import sysconfig
package_file = Path(ticker_gateway.__file__).resolve()
site_packages = Path(sysconfig.get_paths()["purelib"]).resolve()
assert package_file.is_relative_to(site_packages), (package_file, site_packages)
assert not any(name.split('.')[0] in {{"core", "maily", "support"}} for name in sys.modules)
assert importlib.metadata.version("{DIST_NAME}") == expected_version
manifest = json.loads(importlib.resources.files("ticker_gateway").joinpath("manifest.json").read_text())
assert manifest["version"] == expected_version
assert manifest["entrypoint"] == "ticker_gateway:create_plugin"
assert manifest["dependencies"] == []

from ticker_gateway import EmailOrigin, create_plugin
from ticker_gateway.parsing import parse_email
raw = (b"From: lab@example.test\\r\\nTo: support@example.test\\r\\n"
       b"Subject: Distribution smoke\\r\\nMessage-ID: <lab-1@example.test>\\r\\n"
       b"Content-Type: text/plain; charset=utf-8\\r\\n\\r\\nHello")
parsed = parse_email(raw)
assert parsed.subject == "Distribution smoke"
assert parsed.message_id == "<lab-1@example.test>"
one = EmailOrigin("INBOX", "44", 7)
two = EmailOrigin("INBOX", "44", 7)
assert one.source_key == two.source_key

adapter = create_plugin()
assert adapter.plugin.support is None and adapter.plugin.mail_service is None
assert adapter.plugin.status.workers_running is False

from flask import Flask, abort
class HostContext:
    config = {{}}
    def __init__(self):
        self.app = Flask("ticker-wheel-smoke")
        self.allowed = False
        self.permissions = []
        self.menus = []
    def add_blueprint(self, blueprint, **options):
        permission = options.pop("permission")
        self.permissions.append(permission)
        @blueprint.before_request
        def authorization_guard():
            if not self.allowed:
                abort(403)
        self.app.register_blueprint(blueprint, **options)
    def add_permission(self, permission):
        self.permissions.append(permission)
    def add_menu_item(self, item):
        self.menus.append(dict(item))
context = HostContext()
adapter.register(context)
adapter.initialize(context)
client = context.app.test_client()
assert client.get("/admin/ticker/status").status_code == 403
context.allowed = True
response = client.get("/admin/ticker/status")
assert response.status_code == 503 and response.get_json()["state"] == "disabled"
assert client.post("/admin/ticker/status").status_code == 405
assert "ticker:manage" in context.permissions
assert context.menus[0]["label"] == {{"pt": "Gateway de Email", "en": "Email Gateway"}}
adapter.shutdown(context)
assert not adapter.plugin.status.workers_running
print("installed wheel smoke: import isolation, no peers, manifest, parsing, idempotency, auth route and dormant worker PASS")
'''


def run_smoke(test_python, expected_version, *, cwd, temp_root):
    script = temp_root / f'smoke-{expected_version}.py'
    script.write_text(smoke_script(expected_version), encoding='utf-8')
    run([test_python, '-I', script], cwd=cwd)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-python', default=sys.executable)
    parser.add_argument('--test-python', default=str(ROOT / '.venv' / 'Scripts' / 'python.exe'))
    parser.add_argument('--output', default=str(ROOT / 'dist'))
    args = parser.parse_args()
    builder = Path(args.build_python).resolve()
    test_python = Path(args.test_python).resolve()
    output = Path(args.output).resolve()
    if not builder.is_file() or not test_python.is_file():
        raise SystemExit('FAIL: forneça Python de build e venv de teste existentes.')
    expected_test_python = (ROOT / '.venv' / 'Scripts' / 'python.exe').resolve()
    if test_python != expected_test_python:
        raise SystemExit('FAIL: Test Python tem de ser a .venv dedicada desta worktree.')
    test_info = json.loads(python_value(
        test_python,
        'import json,pathlib,sys; cfg=pathlib.Path(sys.prefix,"pyvenv.cfg").read_text(); '
        'assert sys.prefix != sys.base_prefix and sys.version_info[:2] == (3,12); '
        'assert "include-system-site-packages = false" in cfg; '
        'print(json.dumps({"python":sys.version.split()[0],"prefix":sys.prefix}))', cwd=ROOT))
    build_info = python_value(builder, 'import setuptools; print(setuptools.__version__)', cwd=ROOT)
    print(f'Build Python setuptools={build_info}; Test Python={test_info["python"]} ({test_info["prefix"]})')
    if pip(test_python, 'check', cwd=ROOT):
        print('Dependências iniciais: pip check OK')
    baseline_freeze = pip(test_python, 'list', '--format=freeze', cwd=ROOT)
    installed_check = 'import importlib.metadata as m; '
    installed_check += 'print("present" if any(d.metadata.get("Name", "").lower()=="' + DIST_NAME + '" for d in m.distributions()) else "absent")'
    if python_value(test_python, installed_check, cwd=ROOT) != 'absent':
        raise SystemExit('FAIL: a distribuição já existe na venv; não vou substituir estado anterior.')

    # Keep scratch data in the writable worktrees root, but outside this checkout.
    temp_parent = ROOT.parents[1].resolve()
    with tempfile.TemporaryDirectory(prefix='ticker-g41-package-', dir=temp_parent) as temp_value:
        temp = Path(temp_value).resolve()
        if temp.is_relative_to(ROOT):
            raise SystemExit('FAIL: diretório de ensaio não ficou fora do checkout.')
        current_dir = temp / 'wheel-current'
        next_dir = temp / 'wheel-next'
        current_source = temp / 'current-source'
        current_source.mkdir()
        shutil.copy2(ROOT / 'pyproject.toml', current_source / 'pyproject.toml')
        shutil.copytree(PLUGIN_DIR, current_source / 'ticker_gateway')
        current = build_wheel(builder, current_source, current_dir, cwd=temp)
        with zipfile.ZipFile(current) as archive:
            names = set(archive.namelist())
            if 'ticker_gateway/manifest.json' not in names:
                raise RuntimeError('Core plugin manifest missing from wheel')
            if any(name.startswith(('core/', 'maily/', 'support/')) for name in names):
                raise RuntimeError('Peer implementation unexpectedly included in wheel')
            metadata = next((name for name in names if name.endswith('.dist-info/METADATA')), None)
            if metadata is None:
                raise RuntimeError('Wheel METADATA missing')
            metadata_text = archive.read(metadata).decode('utf-8')
            if 'Requires-Dist:' in metadata_text:
                raise RuntimeError('Unexpected runtime dependency declared')

        # Build a metadata-only synthetic successor to exercise pip upgrade and rollback.
        next_source = temp / 'synthetic-next-source'
        next_source.mkdir()
        shutil.copy2(ROOT / 'pyproject.toml', next_source / 'pyproject.toml')
        shutil.copytree(PLUGIN_DIR, next_source / 'ticker_gateway')
        project_text = (next_source / 'pyproject.toml').read_text(encoding='utf-8')
        if project_text.count('version = "1.0.0"') != 1:
            raise RuntimeError('Unexpected project version layout; refusing synthetic version edit')
        (next_source / 'pyproject.toml').write_text(project_text.replace('version = "1.0.0"', 'version = "1.0.1"'), encoding='utf-8')
        plugin_manifest_path = next_source / 'ticker_gateway' / 'manifest.json'
        plugin_manifest = json.loads(plugin_manifest_path.read_text(encoding='utf-8'))
        plugin_manifest['version'] = '1.0.1'
        plugin_manifest_path.write_text(json.dumps(plugin_manifest, indent=2) + '\n', encoding='utf-8')
        successor = build_wheel(builder, next_source, next_dir, cwd=temp)

        try:
            pip(test_python, 'install', '--no-deps', current, cwd=temp)
            run_smoke(test_python, '1.0.0', cwd=temp, temp_root=temp)
            pip(test_python, 'check', cwd=temp)

            pip(test_python, 'install', '--no-deps', '--upgrade', successor, cwd=temp)
            run_smoke(test_python, '1.0.1', cwd=temp, temp_root=temp)
            pip(test_python, 'check', cwd=temp)

            pip(test_python, 'install', '--no-deps', '--force-reinstall', current, cwd=temp)
            run_smoke(test_python, '1.0.0', cwd=temp, temp_root=temp)
            pip(test_python, 'check', cwd=temp)
        finally:
            pip(test_python, 'uninstall', '-y', DIST_NAME, cwd=temp)

        pip(test_python, 'check', cwd=temp)
        final_freeze = pip(test_python, 'list', '--format=freeze', cwd=temp)
        if final_freeze != baseline_freeze:
            raise RuntimeError('Package install/remove changed unrelated venv dependencies')
        absent = python_value(test_python, 'import importlib.util; assert importlib.util.find_spec("ticker_gateway") is None; print("uninstalled")', cwd=temp)
        if absent != 'uninstalled':
            raise RuntimeError('Ticker package remained importable after uninstall')

        output.mkdir(parents=True, exist_ok=True)
        wheel_target = output / current.name
        wheel_hash = sha256(current)
        if wheel_target.exists():
            if sha256(wheel_target) != wheel_hash:
                raise FileExistsError(f'Refusing to overwrite different artifact: {wheel_target}')
        else:
            shutil.copy2(current, wheel_target)
        artifact_manifest = {
            'distribution': DIST_NAME,
            'version': '1.0.0',
            'core_plugin_manifest': json.loads((PLUGIN_DIR / 'manifest.json').read_text(encoding='utf-8')),
            'wheel': wheel_target.name,
            'sha256': wheel_hash,
            'runtime_dependencies': [],
            'build_backend': 'setuptools.build_meta',
            'validation': 'isolated venv install, out-of-checkout smoke, synthetic 1.0.1 upgrade, 1.0.0 rollback and uninstall',
        }
        manifest_target = output / 'ticker-email-gateway-1.0.0.manifest.json'
        manifest_bytes = (json.dumps(artifact_manifest, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
        if manifest_target.exists() and manifest_target.read_bytes() != manifest_bytes:
            raise FileExistsError(f'Refusing to overwrite different artifact manifest: {manifest_target}')
        manifest_target.write_bytes(manifest_bytes)
        print(f'PASS: {wheel_target} SHA-256 {wheel_hash}')
        print(f'PASS: {manifest_target}')
        print('PASS: install/import outside checkout, optional peers absent, auth, parsing, idempotency, workers off, upgrade/rollback/uninstall, dependency integrity')


if __name__ == '__main__':
    main()
