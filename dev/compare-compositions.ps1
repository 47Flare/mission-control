param([string]$OutputDirectory = 'devdata\g45-composition-parity')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Execute dev/setup.ps1 primeiro.' }
if (-not [IO.Path]::IsPathRooted($OutputDirectory)) {
    $OutputDirectory = Join-Path $root $OutputDirectory
}
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$workspaceData = [IO.Path]::GetFullPath((Join-Path $root 'devdata'))
if (-not $OutputDirectory.StartsWith($workspaceData, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Snapshots só podem ser guardados sob devdata.'
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$tempDirectory = Join-Path $OutputDirectory 'tmp'
New-Item -ItemType Directory -Force -Path $tempDirectory | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
$env:FLAREBO_LAB = '1'
$env:TEMP = $tempDirectory
$env:TMP = $tempDirectory
foreach ($mode in 'legacy', 'modular') {
    $env:FLAREBO_BOOTSTRAP = $mode
    $output = & $python -I (Join-Path $root 'dev\composition_snapshot.py')
    if ($LASTEXITCODE -ne 0) { throw "Snapshot $mode falhou com código $LASTEXITCODE." }
    [IO.File]::WriteAllLines((Join-Path $OutputDirectory "$mode.json"), $output, $utf8)
}
& $python -I (Join-Path $root 'dev\compare_compositions.py') `
    (Join-Path $OutputDirectory 'legacy.json') `
    (Join-Path $OutputDirectory 'modular.json') `
    --output (Join-Path $OutputDirectory 'comparison.json') --quiet
if ($LASTEXITCODE -ne 0) { throw "Comparação falhou com código $LASTEXITCODE." }
Write-Host "Snapshots e diferenças concretas: $OutputDirectory"
