param([string]$Python = 'python', [string]$Wheelhouse)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$top = git -C $root rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0 -or $top -ne $root.Replace('\', '/')) {
    throw 'Worktree Git 47Flare inválida.'
}
foreach ($file in 'auth.py', 'requirements-dev.txt', 'dev/test.ps1') {
    if (-not (Test-Path -LiteralPath (Join-Path $root $file) -PathType Leaf)) {
        throw "Ficheiro 47Flare em falta: $file"
    }
}
git -C $root check-ignore --quiet -- .venv/Scripts/python.exe
if ($LASTEXITCODE -ne 0) { throw '.venv tem de estar excluída do Git.' }

if ($PSBoundParameters.ContainsKey('Wheelhouse')) {
    if (-not $Wheelhouse) { throw 'Indique o caminho da wheelhouse offline.' }
    if (-not [IO.Path]::IsPathRooted($Wheelhouse)) {
        $Wheelhouse = Join-Path (Get-Location).Path $Wheelhouse
    }
    $Wheelhouse = [IO.Path]::GetFullPath($Wheelhouse)
    $drive = [IO.Path]::GetPathRoot($Wheelhouse)
    if ($drive.StartsWith('\\') -or [IO.DriveInfo]::new($drive).DriveType -eq 'Network') {
        throw 'A wheelhouse offline deve estar num volume local.'
    }
    $Wheelhouse = (Resolve-Path -LiteralPath $Wheelhouse).Path
    $worktrees = @(git -C $root worktree list --porcelain)
    if ($LASTEXITCODE -ne 0) { throw 'Não foi possível verificar os caminhos das worktrees.' }
    foreach ($entry in $worktrees | Where-Object { $_ -like 'worktree *' }) {
        $location = [IO.Path]::GetFullPath($entry.Substring(9)).TrimEnd('\')
        if ($Wheelhouse -eq $location -or $Wheelhouse.StartsWith($location + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'A wheelhouse deve ficar fora das worktrees.'
        }
    }
}

$venv = Join-Path $root '.venv'
$local = Join-Path $venv 'Scripts/python.exe'
if (-not (Test-Path -LiteralPath $venv)) {
    New-Item -ItemType Directory -Path $venv | Out-Null
}
$item = Get-Item -LiteralPath $venv -Force
if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw '.venv deve ser um diretório local da worktree.'
}
$checkPython = 'import sys; print(sys.version.split()[0]); sys.exit(sys.version_info[:2] != (3, 12))'
$previous = @{}
foreach ($name in 'TEMP', 'TMP', 'PIP_CONFIG_FILE') {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
try {
    $env:TEMP = $venv
    $env:TMP = $venv
    $env:PIP_CONFIG_FILE = 'NUL'
    if (-not (Test-Path -LiteralPath $local -PathType Leaf)) {
        & $Python -I -c $checkPython
        if ($LASTEXITCODE -ne 0) { throw 'É necessário Python 3.12. Use -Python com o caminho do executável.' }
        & $Python -I -m venv $venv
        if ($LASTEXITCODE -ne 0) { throw 'Falha ao criar .venv.' }
    }
    & $local -I -c $checkPython
    if ($LASTEXITCODE -ne 0) { throw '.venv deve usar Python 3.12.' }
    & $local -I -c 'import pathlib, sys; sys.exit(pathlib.Path(sys.prefix).resolve() != pathlib.Path(sys.argv[1]).resolve() or sys.prefix == sys.base_prefix)' $venv
    if ($LASTEXITCODE -ne 0) { throw 'O Python não pertence à .venv local.' }
    if ((Get-Content -LiteralPath (Join-Path $venv 'pyvenv.cfg')) -cnotcontains 'include-system-site-packages = false') {
        throw 'A .venv deve excluir os pacotes globais.'
    }
    $requirements = Join-Path $root 'requirements-dev.txt'
    if ($Wheelhouse) {
        & $local -I -B (Join-Path $PSScriptRoot 'install_offline.py') $Wheelhouse
        if ($LASTEXITCODE -ne 0) { throw 'Instalação offline recusada. Verifique os wheels e o lock.' }
    } else {
        & $local -I -m pip --isolated --disable-pip-version-check --keyring-provider disabled install --no-input --no-cache-dir --only-binary=:all: --index-url https://pypi.org/simple -r $requirements
        if ($LASTEXITCODE -ne 0) { throw 'Falha na instalação a partir do PyPI público.' }
    }
    & $local -I -m pip --isolated --disable-pip-version-check check
    if ($LASTEXITCODE -ne 0) { throw 'Dependências incompatíveis na .venv.' }
    & $local -I -m pip --isolated --disable-pip-version-check list --format=freeze
    if ($LASTEXITCODE -ne 0) { throw 'Falha ao verificar versões instaladas.' }
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
