$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\dev\core-release-preflight.ps1')

$plugins = @(
    'accounting-manager', 'backup-manager', 'core2-reference', 'domain-watcher',
    'maily', 'servers-manager', 'sftp-manager', 'sql-manager', 'ticker'
)
$valid = @($plugins | ForEach-Object {
    [pscustomobject]@{ plugin = $_; desired = $true; applied = $true }
})
if (-not (Test-CoreReleaseComposition -Composition $valid)) {
    throw 'exact_nine_active_plugins_must_pass'
}

if (Test-CoreReleaseComposition -Composition $valid[1..8]) {
    throw 'missing_plugin_must_fail'
}

$extra = @($valid) + [pscustomobject]@{
    plugin = 'unexpected-plugin'; desired = $true; applied = $true
}
if (Test-CoreReleaseComposition -Composition $extra) {
    throw 'extra_plugin_must_fail'
}

$unapplied = @($valid)
$unapplied[4] = [pscustomobject]@{
    plugin = 'maily'; desired = $true; applied = $false
}
if (Test-CoreReleaseComposition -Composition $unapplied) {
    throw 'unapplied_plugin_must_fail'
}

$duplicate = @($valid)
$duplicate[8] = [pscustomobject]@{
    plugin = 'sql-manager'; desired = $true; applied = $true
}
if (Test-CoreReleaseComposition -Composition $duplicate) {
    throw 'duplicate_plugin_must_fail'
}

Write-Output 'core_release_preflight_composition: 5 cases passed'
