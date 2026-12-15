Set-StrictMode -Version Latest

$script:CORE_RELEASE_EXPECTED_PLUGINS = @(
    'accounting-manager',
    'backup-manager',
    'core2-reference',
    'domain-watcher',
    'maily',
    'servers-manager',
    'sftp-manager',
    'sql-manager',
    'ticker'
)

function Test-CoreReleaseComposition {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Composition)

    if ($Composition.Count -ne $script:CORE_RELEASE_EXPECTED_PLUGINS.Count) {
        return $false
    }

    $actual = @()
    foreach ($entry in $Composition) {
        if ($null -eq $entry -or
            $entry.plugin -isnot [string] -or
            $entry.desired -isnot [bool] -or
            $entry.applied -isnot [bool] -or
            -not $entry.desired -or -not $entry.applied) {
            return $false
        }
        $actual += $entry.plugin
    }

    if (@($actual | Select-Object -Unique).Count -ne $actual.Count) {
        return $false
    }

    $expectedSet = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$script:CORE_RELEASE_EXPECTED_PLUGINS,
        [System.StringComparer]::Ordinal)
    $actualSet = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$actual,
        [System.StringComparer]::Ordinal)
    return $expectedSet.SetEquals($actualSet)
}
