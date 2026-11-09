param(
    [Parameter(Mandatory = $true)]
    [string]$PythonPath,
    [Parameter(Mandatory = $true)]
    [string]$WheelOutputDirectory,
    [string]$Version = '1.0.0'
)

$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$') {
    throw 'Version must be a numeric MAJOR.MINOR.PATCH value.'
}
$python = (Resolve-Path -LiteralPath $PythonPath).Path
$output = New-Item -ItemType Directory -Force -Path $WheelOutputDirectory
$outputPath = (Resolve-Path -LiteralPath $output.FullName).Path
$sourcePackage = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'independent_demo')).Path
$package = Join-Path $outputPath ('source-' + $Version)
if (Test-Path -LiteralPath $package) {
    throw "Refusing to reuse existing staging source: $package"
}
New-Item -ItemType Directory -Path $package | Out-Null
Get-ChildItem -LiteralPath $sourcePackage | Copy-Item -Destination $package -Recurse
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
$oldTmpDir = $env:TMPDIR
$oldSourceDateEpoch = $env:SOURCE_DATE_EPOCH
try {
    $env:TEMP = $outputPath
    $env:TMP = $outputPath
    $env:TMPDIR = $outputPath
    $env:SOURCE_DATE_EPOCH = '1704067200'
    & $python -I (Join-Path $PSScriptRoot 'set_independent_demo_version.py') $package $Version
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not prepare the requested version in external staging.'
    }
    & $python -c "import importlib.metadata as m; assert m.version('setuptools') == '84.2.1'; assert m.version('wheel') == '0.48.0'"
    if ($LASTEXITCODE -ne 0) {
        throw 'Build environment must contain exact versions in sdk/requirements-build.txt.'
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
}

$wheels = @(Get-ChildItem -LiteralPath $outputPath -Filter "47flare_independent_demo-$Version-*.whl")
if ($wheels.Count -ne 1) {
    throw "Expected exactly one independent demo $Version wheel in $outputPath; found $($wheels.Count)."
}
Get-FileHash -Algorithm SHA256 -LiteralPath $wheels[0].FullName
