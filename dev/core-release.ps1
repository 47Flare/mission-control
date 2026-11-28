param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('status', 'publish', 'rollback')]
    [string]$Action,
    [string]$Repository = (Get-Location).Path,
    [string]$Commit,
    [string]$Branch,
    [string]$Release,
    [string]$ExpectedCurrent,
    [string[]]$Files,
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'core_release_promote.py'
$pluginDev = Join-Path $PSScriptRoot 'plugin-dev.ps1'

if ($Action -eq 'status') {
    & $pluginDev status
    if ($LASTEXITCODE -ne 0) { throw 'core_release_status_failed' }
    exit 0
}

if ($Action -eq 'rollback') {
    if ($ExpectedCurrent -notmatch '^[a-z0-9][a-z0-9-]{2,62}$' -or
        $Release -notmatch '^[a-z0-9][a-z0-9-]{2,62}$') {
        throw 'core_release_rollback_arguments_invalid'
    }
    $rollbackArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-core-release-promote.py rollback --expected-current $ExpectedCurrent --target-release $Release"
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $rollbackArgs
    if ($LASTEXITCODE -ne 0) { throw 'core_release_rollback_failed' }
    & $pluginDev status
    if ($LASTEXITCODE -ne 0) { throw 'core_release_rollback_health_failed' }
    exit 0
}

if ($Commit -notmatch '^[0-9a-f]{40}$' -or
    $Branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
    $Release -notmatch '^[a-z0-9][a-z0-9-]{2,62}$' -or
    $ExpectedCurrent -notmatch '^[a-z0-9][a-z0-9-]{2,62}$' -or
    -not $Files -or $Files.Count -gt 50) {
    throw 'core_release_arguments_invalid'
}

$repo = (Resolve-Path -LiteralPath $Repository).Path
$dirty = & git -C $repo status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'core_release_source_worktree_dirty' }
$resolvedCommit = (& git -C $repo rev-parse --verify ($Commit + '^{commit}')).Trim()
if ($LASTEXITCODE -ne 0 -or $resolvedCommit -ne $Commit) { throw 'core_release_source_commit_missing' }
$remoteRef = 'refs/remotes/origin/' + $Branch
& git -C $repo cat-file -e ($remoteRef + '^{commit}') 2>$null
if ($LASTEXITCODE -ne 0) { throw 'core_release_source_remote_ref_missing_refresh_git_first' }
& git -C $repo merge-base --is-ancestor $Commit $remoteRef
if ($LASTEXITCODE -ne 0) { throw 'core_release_source_commit_not_published' }

$statusBefore = @(& $pluginDev status)
if ($LASTEXITCODE -ne 0) { throw 'core_release_preflight_status_failed' }
$activeLine = $statusBefore | Where-Object { $_ -match '/opt/47flare-core-standalone/releases/' } | Select-Object -First 1
if (-not $activeLine -or ($activeLine -split '/')[-1] -ne $ExpectedCurrent) {
    throw 'core_release_active_release_mismatch'
}
$beforeJsonLine = $statusBefore | Where-Object { $_ -match '^\[' } | Select-Object -Last 1
if (-not $beforeJsonLine) { throw 'core_release_composition_unavailable' }
$compositionBefore = ConvertFrom-Json -InputObject $beforeJsonLine
if ($compositionBefore.Count -ne 8 -or
    @($compositionBefore | Where-Object { -not $_.desired -or -not $_.applied }).Count -ne 0) {
    throw 'core_release_composition_not_ready'
}

$tempRoot = Join-Path $env:TEMP ('core-release-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
$archive = Join-Path $tempRoot 'overlay.tar.gz'
$packageArgs = @('package', '--repository', $repo, '--commit', $Commit,
                 '--branch', $Branch, '--release', $Release, '--output', $archive)
foreach ($file in $Files) { $packageArgs += @('--file', $file) }
& $Python $scriptPath @packageArgs
if ($LASTEXITCODE -ne 0) { throw 'core_release_package_failed' }
$archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
$helperHash = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash.ToLowerInvariant()

$remote = '47flare-node1'
$tag = [guid]::NewGuid().ToString('N')
$nodeScript = "/home/codex-audit/core-release-$tag.py"
$nodeArchive = "/home/codex-audit/core-release-$tag.tar.gz"
$ctScript = "/opt/47flare-core-standalone/staging/core-release-$tag.py"
$ctArchive = "/opt/47flare-core-standalone/staging/core-release-$tag.tar.gz"

function Copy-VerifiedToCt([string]$LocalPath, [string]$NodePath, [string]$CtPath, [string]$ExpectedHash) {
    & scp -o BatchMode=yes -o StrictHostKeyChecking=yes $LocalPath ($remote + ':' + $NodePath)
    if ($LASTEXITCODE -ne 0) { throw 'core_release_transfer_to_node_failed' }
    $nodeHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote "sha256sum $NodePath") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $nodeHash -ne $ExpectedHash) { throw 'core_release_node_hash_mismatch' }
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote "cat $NodePath | sudo -n /usr/local/sbin/codex-ct exec 47000 -- tee $CtPath >/dev/null"
    if ($LASTEXITCODE -ne 0) { throw 'core_release_transfer_to_ct_failed' }
    $ctHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $CtPath") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $ctHash -ne $ExpectedHash) { throw 'core_release_ct_hash_mismatch' }
}

Copy-VerifiedToCt $scriptPath $nodeScript $ctScript $helperHash
$installArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python $ctScript install-helper --source $ctScript --sha256 $helperHash"
& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote $installArgs
if ($LASTEXITCODE -ne 0) { throw 'core_release_helper_install_failed' }
$installedHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum /usr/local/sbin/47flare-core-release-promote.py') -split '\s+' | Select-Object -First 1
if ($LASTEXITCODE -ne 0 -or $installedHash -ne $helperHash) { throw 'core_release_host_helper_hash_mismatch' }

Copy-VerifiedToCt $archive $nodeArchive $ctArchive $archiveHash
$promotionArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-core-release-promote.py promote --archive $ctArchive --sha256 $archiveHash --expected-current $ExpectedCurrent"
& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote $promotionArgs
if ($LASTEXITCODE -ne 0) { throw 'core_release_promotion_failed_or_rolled_back' }

$statusAfter = @(& $pluginDev status)
if ($LASTEXITCODE -ne 0) { throw 'core_release_post_status_failed' }
$afterJsonLine = $statusAfter | Where-Object { $_ -match '^\[' } | Select-Object -Last 1
if (-not $afterJsonLine) { throw 'core_release_post_composition_unavailable' }
$compositionAfter = ConvertFrom-Json -InputObject $afterJsonLine
$beforeNormalized = @($compositionBefore | ForEach-Object { "$($_.plugin)|$($_.version)|$($_.desired)|$($_.applied)" } | Sort-Object)
$afterNormalized = @($compositionAfter | ForEach-Object { "$($_.plugin)|$($_.version)|$($_.desired)|$($_.applied)" } | Sort-Object)
if ($compositionAfter.Count -ne 8 -or ($beforeNormalized -join ';') -ne ($afterNormalized -join ';')) {
    throw 'core_release_plugin_composition_changed'
}
$gatewayHealth = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 5 --max-time 15 https://core.47flare.com/application-gateway/demo/health
if ($LASTEXITCODE -ne 0 -or $gatewayHealth -ne '200') { throw 'core_release_gateway_health_failed' }

Write-Output ("CORE_RELEASE_PUBLISHED $Release source=$Commit helper_sha256=$helperHash overlay_sha256=$archiveHash")
