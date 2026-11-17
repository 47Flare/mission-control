param(
    [Parameter(Mandatory=$true)][string]$Wheelhouse,
    [Parameter(Mandatory=$true)][string]$CoreSource,
    [string]$Python = 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$top = git -C $root rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0 -or $top -ne $root.Replace('\','/')) { throw 'Worktree Git inválida.' }
if (-not [IO.Path]::IsPathRooted($Wheelhouse)) { $Wheelhouse = Join-Path (Get-Location).Path $Wheelhouse }
$Wheelhouse = (Resolve-Path -LiteralPath $Wheelhouse).Path
if (-not (Test-Path -LiteralPath (Join-Path $CoreSource 'core\plugin_sources.py') -PathType Leaf)) { throw 'CoreSource deve apontar para a raiz de uma source tree G41 com core/plugin_sources.py.' }
$CoreSource = (Resolve-Path -LiteralPath $CoreSource).Path
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'Python de build não encontrado.' }
$version = & $Python -c "import sys; print('.'.join(map(str,sys.version_info[:3])))"
if ($LASTEXITCODE -ne 0 -or $version -ne '3.12.14') { throw "Esperado Python 3.12.14; encontrado $version." }
$dist = Join-Path $root 'dist\g41'
New-Item -ItemType Directory -Force $dist | Out-Null
$work = Join-Path $root ('devdata\g41-package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $work | Out-Null
$coreHarness = Join-Path $work 'core-harness'
New-Item -ItemType Directory -Force $coreHarness | Out-Null
Copy-Item -LiteralPath (Join-Path $CoreSource 'core') -Destination $coreHarness -Recurse
Copy-Item -LiteralPath (Join-Path $CoreSource 'templates') -Destination $coreHarness -Recurse
$oldNoIndex = $env:PIP_NO_INDEX
$oldPipVersion = $env:PIP_DISABLE_PIP_VERSION_CHECK
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
$oldTmpdir = $env:TMPDIR
$sensitiveNames = @('STALWART_API_URL','STALWART_API_KEY','STALWART_API_KEY_ID')
$oldSensitive = @{}
foreach ($name in $sensitiveNames) {
    $oldSensitive[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
}
$env:PIP_NO_INDEX = '1'
$env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
$env:TEMP = $work
$env:TMP = $work
$env:TMPDIR = $work
try {
    $candidateOut = Join-Path $work 'candidate-wheel'
    $baselineOut = Join-Path $work 'baseline-wheel'
    New-Item -ItemType Directory -Force $candidateOut,$baselineOut | Out-Null
    & $Python -m pip wheel --no-deps --no-build-isolation --wheel-dir $candidateOut $root
    if ($LASTEXITCODE -ne 0) { throw 'Build da wheel candidata falhou.' }
    $candidateWheel = Get-ChildItem -LiteralPath $candidateOut -Filter '47flare_maily_plugin-1.3.0-*.whl' | Select-Object -First 1
    if (-not $candidateWheel) { throw 'Wheel candidata 1.3.0 não foi produzida.' }
    $publishedWheel = Join-Path $dist $candidateWheel.Name
    Copy-Item -LiteralPath $candidateWheel.FullName -Destination $publishedWheel -Force

    # Build a baseline package from the already-present G34 commit to exercise
    # a real package downgrade after installing/upgrading the new wheel.
    $baselineTree = Join-Path $work 'baseline-source'
    New-Item -ItemType Directory -Force $baselineTree | Out-Null
    $archive = Join-Path $work 'baseline.zip'
    git -C $root archive --format=zip --output=$archive fedf3415f23fb85ff8be4576063eada75b8c6967
    if ($LASTEXITCODE -ne 0) { throw 'Não foi possível extrair a referência G34 para o ensaio de rollback.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $baselineTree
    Copy-Item -LiteralPath (Join-Path $root 'pyproject.toml') -Destination $baselineTree
    New-Item -ItemType Directory -Force (Join-Path $baselineTree 'maily') | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'maily\README.md') -Destination (Join-Path $baselineTree 'maily\README.md')
    $baselineProject = Join-Path $baselineTree 'pyproject.toml'
    $projectText = [IO.File]::ReadAllText($baselineProject)
    $versionPattern = '(?m)^version = "\d+\.\d+\.\d+"$'
    if (-not [regex]::IsMatch($projectText,$versionPattern)) { throw 'Não foi possível localizar a versão do pacote de referência.' }
    $projectText = [regex]::Replace($projectText,$versionPattern,'version = "1.1.0"',1)
    [IO.File]::WriteAllText($baselineProject,$projectText,[Text.UTF8Encoding]::new($false))
    & $Python -m pip wheel --no-deps --no-build-isolation --wheel-dir $baselineOut $baselineTree
    if ($LASTEXITCODE -ne 0) { throw 'Build da wheel de referência para rollback falhou.' }
    $baselineWheel = Get-ChildItem -LiteralPath $baselineOut -Filter '47flare_maily_plugin-1.1.0-*.whl' | Select-Object -First 1
    if (-not $baselineWheel) { throw 'Wheel de referência 1.1.0 não foi produzida.' }

    $venv = Join-Path $work 'venv'
    & $Python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Criação da venv temporária falhou.' }
    $venvPython = Join-Path $venv 'Scripts\python.exe'
    & $venvPython -I -m pip --isolated install --no-input --no-index --find-links $Wheelhouse 'Flask>=2.2,<4' 'requests>=2.28,<3'
    if ($LASTEXITCODE -ne 0) { throw 'Dependências de runtime não puderam ser instaladas da wheelhouse.' }
    & $venvPython -I -m pip --isolated install --no-input --no-index --no-compile --no-deps $baselineWheel.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Instalação de referência 1.1.0 falhou.' }
    & $venvPython -I -c "import importlib.metadata as m; assert m.version('47flare-maily-plugin') == '1.1.0'; print('baseline install: 1.1.0')"
    if ($LASTEXITCODE -ne 0) { throw 'Verificação da versão base falhou.' }

    & $venvPython -I -m pip --isolated install --no-input --no-index --no-compile --no-deps --upgrade $publishedWheel
    if ($LASTEXITCODE -ne 0) { throw 'Atualização para a wheel 1.3.0 falhou.' }
    & $venvPython -I -m pip --isolated check
    if ($LASTEXITCODE -ne 0) { throw 'pip check falhou após atualização.' }
    $probe = Join-Path $work 'verify_installed.py'
    @'
import importlib.metadata as metadata
import importlib.util
import json
import pathlib
import sys
import requests
from jinja2 import ChoiceLoader, FileSystemLoader
sys.dont_write_bytecode = True

attempts = []
def deny_network(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.bind", "socket.listen"}:
        attempts.append(event)
        raise AssertionError("network access blocked in installed-wheel probe")
sys.addaudithook(deny_network)

assert metadata.version("47flare-maily-plugin") == "1.3.0"
dist = metadata.distribution("47flare-maily-plugin")
entries = [e for e in dist.entry_points if e.group == "47flare.core.plugins"]
entry = [e for e in entries if e.name == "maily"]
assert len(entries) == 1 and len(entry) == 1 and entry[0].value == "maily.plugin:create_plugin"
assert importlib.util.find_spec("email_manager") is None
assert importlib.util.find_spec("settings") is None
assert importlib.util.find_spec("ticker") is None

assert "maily" not in sys.modules
dist = metadata.distribution("47flare-maily-plugin")
manifest_path = pathlib.Path(dist.locate_file("maily/plugin-manifest.json")).resolve()
assert manifest_path.is_relative_to(pathlib.Path(sys.prefix).resolve())
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
assert manifest["version"] == "1.3.0"
assert (manifest["api_min"], manifest["api_max"]) == ("1.1.0", "1.1.0")
root = manifest_path.parent
packaged = json.loads((manifest_path.parent / "distribution-manifest.json").read_text(encoding="utf-8"))
assert packaged["core_api"] == {"minimum":"1.1.0","maximum":"1.1.0"}
assert packaged["distribution"] == "47flare-maily-plugin"
assert packaged["entry_point_group"] == "47flare.core.plugins"
for name in ("client_base.html", "email.html", "email_domain.html", "email_error.html",
             "email_lab.html", "client_email.html", "settings.html", "settings_mail.html"):
    assert (root / "templates" / "maily" / name).is_file(), name
class Port:
    def __getattr__(self, name):
        return lambda *args, **kwargs: None
class Audit:
    def emit(self, *args, **kwargs): pass
ports = Port()
from types import SimpleNamespace
services = SimpleNamespace(identity=ports, authorization=ports, clients=ports,
                           hosting=ports, repository=ports)
core_source = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(core_source))
from core.plugin_sources import core_plugin_sources
sources = core_plugin_sources()
maily_sources = [source for source in sources if source.manifest.name == "maily"]
assert len(maily_sources) == 1
assert maily_sources[0].manifest.entrypoint == "maily.plugin:create_plugin"
from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
class HostIdentity:
    def current_identity(self): return Identity("synthetic", None, "superadmin")
class HostAuthorization:
    def authorize(self, _request): return AuthorizationDecision(True)
core_services = CoreServices(
    identity=HostIdentity(), authorization=HostAuthorization(), audit=Audit(),
    plugin_ports={"maily": services},
)
app = create_core_app(
    secret_key=b"g41-synthetic-core-test-secret-32-bytes",
    services=core_services, sources=sources, enabled_plugins={"maily"},
    trusted_plugins={"maily"},
)
manager = app.extensions["47flare.plugin_manager"]
app.jinja_loader = ChoiceLoader([
    FileSystemLoader(pathlib.Path(__file__).resolve().parent / "templates"),
    app.jinja_loader,
])
assert manager.states["maily"] == "enabled"
import maily
assert pathlib.Path(maily.__spec__.origin).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())
assert maily.manifest_data() == manifest
assert {"email:view", "email:manage", "settings:infrastructure-view",
        "settings:infrastructure-manage"}.issubset(manager.permissions)
assert "maily_email_read.admin_list" in app.view_functions
assert "maily_email_manage.create_account_request" in app.view_functions
for template in ("client_base.html", "maily/email.html", "maily/email_domain.html",
                 "maily/email_error.html", "maily/email_lab.html", "maily/client_email.html",
                 "maily/settings.html", "maily/settings_mail.html"):
    app.jinja_env.get_template(template)
write = __import__("maily.adapters.stalwart_write", fromlist=["*"])
settings = __import__("maily.handlers.settings", fromlist=["*"])
assert write.OPERATIONAL_WRITES_ENABLED is False
assert write.TEST_WRITE_AUTHORIZED is False
assert write.TEST_WRITE_SCOPE == {}
assert write.C4_ATOMIC_ID_PRECONDITION_VERIFIED is False
assert settings.MAIL_CONNECTION_TEST_ENABLED is False
assert not any(name == "ticker" or name.startswith("ticker.") or name == "support" or name.startswith("support.") for name in sys.modules)
assert "email_manager" not in sys.modules and "settings" not in sys.modules
assert attempts == [], attempts
print("installed package, entry point, templates, Core permission partition, no-root-import, no-Ticker, no-network, and five locked guards: OK")
'@ | Set-Content -LiteralPath $probe -Encoding utf8
    Push-Location $work
    try { & $venvPython -I -B $probe $coreHarness } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw 'Probe de importação e ativação da wheel falhou.' }

    & $venvPython -I -m pip --isolated install --no-input --no-index --no-compile --no-deps --force-reinstall $baselineWheel.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Rollback para a wheel de referência falhou.' }
    & $venvPython -I -c "import importlib.metadata as m; assert m.version('47flare-maily-plugin') == '1.1.0'; print('rollback install: 1.1.0')"
    if ($LASTEXITCODE -ne 0) { throw 'Verificação do rollback falhou.' }
    & $venvPython -I -m pip --isolated install --no-input --no-index --no-compile --no-deps --upgrade $publishedWheel
    if ($LASTEXITCODE -ne 0) { throw 'Restauro da candidata 1.3.0 após ensaio de rollback falhou.' }
    & $venvPython -I -c "import importlib.metadata as m; assert m.version('47flare-maily-plugin') == '1.3.0'; print('candidate restored: 1.3.0')"
    if ($LASTEXITCODE -ne 0) { throw 'Verificação da candidata final falhou.' }
    Write-Host "Wheel: $publishedWheel"
    Get-FileHash -Algorithm SHA256 -LiteralPath $publishedWheel | Format-Table -AutoSize
    Write-Host "Venv isolada e temporária: $venv"
} finally {
    $env:PIP_NO_INDEX = $oldNoIndex
    $env:PIP_DISABLE_PIP_VERSION_CHECK = $oldPipVersion
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
    $env:TMPDIR = $oldTmpdir
    foreach ($name in $sensitiveNames) {
        [Environment]::SetEnvironmentVariable($name, $oldSensitive[$name], 'Process')
    }
}
