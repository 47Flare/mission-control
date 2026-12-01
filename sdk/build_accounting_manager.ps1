param(
    [Parameter(Mandatory = $true)]
    [string]$PythonPath,
    [Parameter(Mandatory = $true)]
    [string]$WheelOutputDirectory
)

$ErrorActionPreference = 'Stop'
$python = (Resolve-Path -LiteralPath $PythonPath).Path
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$package = (Resolve-Path -LiteralPath (Join-Path $repoRoot 'plugins\accounting_manager')).Path
$output = New-Item -ItemType Directory -Force -Path $WheelOutputDirectory
$outputPath = (Resolve-Path -LiteralPath $output.FullName).Path

if ($outputPath.StartsWith($repoRoot.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Wheel output must be outside the checkout: $outputPath"
}
if (Get-ChildItem -LiteralPath $outputPath -Filter '47flare_accounting_manager-*.whl') {
    throw "Output already contains an Accounting Manager wheel: $outputPath"
}

$oldTemp = $env:TEMP
$oldTmp = $env:TMP
$oldTmpDir = $env:TMPDIR
$oldSourceDateEpoch = $env:SOURCE_DATE_EPOCH
$buildTemp = Join-Path $outputPath ('.build-tmp-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $buildTemp | Out-Null
try {
    $env:TEMP = $buildTemp
    $env:TMP = $buildTemp
    $env:TMPDIR = $buildTemp
    $env:SOURCE_DATE_EPOCH = '1704067200'
    & $python -c "import importlib.metadata as m; assert m.version('setuptools') == '84.2.1'; assert m.version('wheel') == '0.48.0'"
    if ($LASTEXITCODE -ne 0) {
        throw 'Build environment must contain exact versions from sdk/requirements-build.txt.'
    }
    Push-Location $package
    try {
        & $python -m pip wheel --no-index --no-deps --no-build-isolation `
            --no-cache-dir --wheel-dir $outputPath .
        if ($LASTEXITCODE -ne 0) {
            throw "Offline wheel build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
finally {
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
    $env:TMPDIR = $oldTmpDir
    $env:SOURCE_DATE_EPOCH = $oldSourceDateEpoch
    $resolvedTemp = (Resolve-Path -LiteralPath $buildTemp).Path
    if (-not $resolvedTemp.StartsWith($outputPath.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Temporary build path escaped output directory: $resolvedTemp"
    }
    Remove-Item -LiteralPath $resolvedTemp -Recurse -Force
}

$wheels = @(Get-ChildItem -LiteralPath $outputPath -Filter '47flare_accounting_manager-*.whl')
if ($wheels.Count -ne 1) {
    throw "Expected exactly one Accounting Manager wheel in $outputPath; found $($wheels.Count)."
}
Get-FileHash -Algorithm SHA256 -LiteralPath $wheels[0].FullName
