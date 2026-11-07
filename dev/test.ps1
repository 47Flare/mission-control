$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$venv = Join-Path $root '.venv'
$python = Join-Path $venv 'Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Execute dev/setup.ps1 primeiro.' }
if ((Get-Item -LiteralPath $venv -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw '.venv deve ser um diretório local da worktree.'
}
$branch = git -C $root rev-parse --abbrev-ref HEAD
if ($LASTEXITCODE -ne 0) { throw 'Não foi possível determinar a branch.' }
$sha = git -C $root rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Não foi possível determinar o HEAD.' }
Write-Host "Branch $branch | HEAD $sha"
& $python -I -B (Join-Path $PSScriptRoot 'run_tests.py')
exit $LASTEXITCODE
