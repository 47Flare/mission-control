param(
    [Parameter(Mandatory = $true)][string]$PythonPath,
    [Parameter(Mandatory = $true)][string]$WheelOutputDirectory
)

$ErrorActionPreference = 'Stop'
$python = (Resolve-Path -LiteralPath $PythonPath).Path
$output = New-Item -ItemType Directory -Force -Path $WheelOutputDirectory
$outputPath = (Resolve-Path -LiteralPath $output.FullName).Path
$package = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$oldTemp, $oldTmp, $oldTmpDir, $oldEpoch = $env:TEMP, $env:TMP, $env:TMPDIR, $env:SOURCE_DATE_EPOCH
try {
    $env:TEMP = $outputPath
    $env:TMP = $outputPath
    $env:TMPDIR = $outputPath
    $env:SOURCE_DATE_EPOCH = '1704067200'
    & $python -c "import importlib.metadata as m; assert m.version('setuptools') == '84.2.1'; assert m.version('wheel') == '0.48.0'"
    if ($LASTEXITCODE -ne 0) { throw 'Use the exact offline build versions in sdk/requirements-build.txt.' }
    Push-Location $package
    try {
        & $python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir $outputPath .
        if ($LASTEXITCODE -ne 0) { throw "Offline build failed with exit code $LASTEXITCODE." }
    } finally { Pop-Location }
} finally {
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
    $env:TMPDIR = $oldTmpDir
    $env:SOURCE_DATE_EPOCH = $oldEpoch
}
$wheels = @(Get-ChildItem -LiteralPath $outputPath -Filter '47flare_sftp_manager-*.whl')
if ($wheels.Count -ne 1) { throw "Expected one SFTP Manager wheel, found $($wheels.Count)." }
Get-FileHash -Algorithm SHA256 -LiteralPath $wheels[0].FullName
