param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('status', 'preflight', 'publish', 'rollback', 'update-helper', 'rollback-helper', 'publish-firewall')]
    [string]$Action,
    [string]$Repository = (Get-Location).Path,
    [string]$Commit,
    [string]$Branch,
    [string]$Release,
    [string]$ExpectedCurrent,
    [string]$BackupId,
    [string]$HelperSha256,
    [string[]]$Files,
    [string]$ArtifactManifest,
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

if ($Action -eq 'preflight') {
    if ($Commit -notmatch '^[0-9a-f]{40}$' -or
        $Branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
        $Branch -in @('main', 'develop') -or
        $Release -notmatch '^[a-z0-9][a-z0-9-]{2,62}$' -or
        $ExpectedCurrent -notmatch '^[a-z0-9][a-z0-9-]{2,62}$' -or
        -not $Files -or $Files.Count -gt 50 -or
        -not $ArtifactManifest -or -not (Test-Path -LiteralPath $ArtifactManifest -PathType Leaf)) {
        throw 'core_release_preflight_arguments_invalid'
    }
    $repo = (Resolve-Path -LiteralPath $Repository).Path
    $branchName = (& git -C $repo branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $branchName -ne $Branch) { throw 'core_release_source_branch_mismatch' }
    $dirty = & git -C $repo status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'core_release_source_worktree_dirty' }
    $resolvedCommit = (& git -C $repo rev-parse --verify ($Commit + '^{commit}')).Trim()
    if ($LASTEXITCODE -ne 0 -or $resolvedCommit -ne $Commit) { throw 'core_release_source_commit_missing' }
    $remoteRef = 'refs/remotes/origin/' + $Branch
    & git -C $repo cat-file -e ($remoteRef + '^{commit}') 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'core_release_source_remote_ref_missing_refresh_git_first' }
    & git -C $repo merge-base --is-ancestor $Commit $remoteRef
    if ($LASTEXITCODE -ne 0) { throw 'core_release_source_commit_not_published' }

    $manifestPath = (Resolve-Path -LiteralPath $ArtifactManifest).Path
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('core-preflight-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    try {
        $archive = Join-Path $tempRoot 'overlay.tar.gz'
        $packageArgs = @('preflight-local', '--repository', $repo, '--commit', $Commit,
            '--branch', $Branch, '--release', $Release, '--artifact-manifest', $manifestPath,
            '--output', $archive)
        foreach ($file in $Files) { $packageArgs += @('--file', $file) }
        $localJson = & $Python $scriptPath @packageArgs
        if ($LASTEXITCODE -ne 0) { throw 'core_release_local_preflight_failed' }
        $localResult = ConvertFrom-Json -InputObject ($localJson -join "`n")
        if ($localResult.status -ne 'local_preflight_ok' -or
            $localResult.transfer_performed -or $localResult.remote_staging_performed) {
            throw 'core_release_local_preflight_invalid_result'
        }

        # The installed host helper performs only read-only checks. No SCP,
        # upload, staging directory, backup, or deployment lock file creation.
        $remote = '47flare-node1'
        $remoteArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-core-release-promote.py preflight --expected-current $ExpectedCurrent --release $Release"
        $hostJson = & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote $remoteArgs
        if ($LASTEXITCODE -ne 0) { throw 'core_release_host_preflight_unavailable_or_failed' }
        $hostResult = ConvertFrom-Json -InputObject ($hostJson -join "`n")
        if ($hostResult.status -ne 'host_preflight_ok' -or
            $hostResult.current_release -ne $ExpectedCurrent -or
            -not $hostResult.deploy_lock_available -or
            -not $hostResult.operations_lock_available -or
            -not $hostResult.rollback_target_available -or
            -not $hostResult.backup_capacity_available -or
            $hostResult.writes_performed -or $hostResult.backup_created -or
            $hostResult.staging_created -or $hostResult.transfer_performed) {
            throw 'core_release_host_preflight_invalid_result'
        }
        Write-Output (ConvertTo-Json -InputObject @{
            status = 'preflight_ok'; local = $localResult; host = $hostResult
            package_created_locally = $true; transfer_performed = $false
            remote_staging_performed = $false; backup_created = $false
        } -Compress -Depth 8)
    } finally {
        $tempFull = [IO.Path]::GetFullPath($tempRoot).TrimEnd('\') + '\'
        $tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
        if ($tempFull.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    exit 0
}

if ($Action -in @('update-helper', 'rollback-helper')) {
    if (-not (Test-Path -LiteralPath $Repository -PathType Container)) {
        throw 'core_release_repository_missing'
    }
    $repo = (Resolve-Path -LiteralPath $Repository).Path
    $scriptRepo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    if (-not [string]::Equals($repo.TrimEnd('\'), $scriptRepo.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'core_release_repository_mismatch'
    }
    $branchName = (& git -C $repo branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $Branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
        $branchName -ne $Branch -or $Branch -in @('main', 'develop')) {
        throw 'core_release_helper_branch_invalid'
    }
    $dirty = & git -C $repo status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'core_release_source_worktree_dirty' }
    $head = (& git -C $repo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$' -or ($Commit -and $Commit -ne $head)) {
        throw 'core_release_helper_commit_invalid'
    }
    $remoteHead = (& git -C $repo ls-remote origin ('refs/heads/' + $Branch)) -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $remoteHead -ne $head) { throw 'core_release_helper_commit_not_published' }
    $helperPath = Join-Path $PSScriptRoot 'core_release_promote.py'
    $helperHash = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $committedBlob = (& git -C $repo rev-parse ($head + ':dev/core_release_promote.py')).Trim()
    $worktreeBlob = (& git -C $repo hash-object $helperPath).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $committedBlob -or $committedBlob -ne $worktreeBlob) {
        throw 'core_release_helper_not_in_commit'
    }
    $remoteCurrent = '/usr/local/sbin/47flare-core-release-promote.py'
    $currentHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $remoteCurrent") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $currentHash -notmatch '^[0-9a-f]{64}$') { throw 'core_release_helper_status_failed' }
    if ($Action -eq 'update-helper') {
        if ($BackupId -or $HelperSha256) { throw 'core_release_helper_unexpected_rollback_arguments' }
        $nodeScript = '/home/codex-audit/core-promoter-' + [guid]::NewGuid().ToString('N') + '.py'
        $ctScript = '/opt/47flare-core-standalone/staging/' + [IO.Path]::GetFileName($nodeScript)
        $operationBackupId = 'core-promoter-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + $currentHash.Substring(0, 12) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $reportedPreviousHash = $currentHash
        $backupDir = '/opt/47flare-core-standalone/private-backups/core-release-helper-updates/' + $operationBackupId
        $manifest = @{
            format = 1; operation = 'core_promoter_helper_update'; backup_id = $operationBackupId
            source_branch = $Branch; source_commit = $head
            previous_sha256 = $currentHash; candidate_sha256 = $helperHash
            created_utc = [DateTime]::UtcNow.ToString('o')
        } | ConvertTo-Json -Compress
        $manifestB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($manifest + "`n"))
    } else {
        if ($BackupId -notmatch '^core-promoter-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}-[0-9a-f]{8}$' -or
            $HelperSha256 -notmatch '^[0-9a-f]{64}$' -or $currentHash -ne $helperHash) {
            throw 'core_release_helper_rollback_state_mismatch'
        }
        $operationBackupId = $BackupId
        $reportedPreviousHash = $HelperSha256
        $backupDir = '/opt/47flare-core-standalone/private-backups/core-release-helper-updates/' + $BackupId
        $nodeScript = $null
        $ctScript = $backupDir + '/previous.py'
    }
    if ($Action -eq 'update-helper') {
        & scp -o BatchMode=yes -o StrictHostKeyChecking=yes $helperPath ('47flare-node1:' + $nodeScript)
        if ($LASTEXITCODE -ne 0) { throw 'core_release_helper_transfer_failed' }
        $nodeHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sha256sum $nodeScript") -split '\s+' | Select-Object -First 1
        if ($LASTEXITCODE -ne 0 -or $nodeHash -ne $helperHash) { throw 'core_release_helper_node_hash_mismatch' }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "cat $nodeScript | sudo -n /usr/local/sbin/codex-ct exec 47000 -- tee $ctScript >/dev/null"
        if ($LASTEXITCODE -ne 0) { throw 'core_release_helper_ct_transfer_failed' }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- chmod 700 -- $ctScript"
        if ($LASTEXITCODE -ne 0) { throw 'core_release_helper_permissions_failed' }
        $ctHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $ctScript") -split '\s+' | Select-Object -First 1
        if ($LASTEXITCODE -ne 0 -or $ctHash -ne $helperHash) { throw 'core_release_helper_ct_hash_mismatch' }
    }
    if ($Action -eq 'update-helper') {
        $ctLines = @(
            'set -eu',
            'echo CORE_HELPER_STAGE_precheck',
            "read -r current_sha _ < <(sha256sum $remoteCurrent)",
            "if test `$current_sha = $currentHash; then echo CORE_HELPER_STAGE_precheck_ok; else echo CORE_HELPER_STAGE_precheck_mismatch; exit 97; fi",
            'if test -L /opt/47flare-core-standalone/private-backups/core-release-helper-updates; then echo CORE_HELPER_STAGE_backup_parent_symlink; exit 96; fi',
            'if install -d -o root -g root -m 700 -- /opt/47flare-core-standalone/private-backups/core-release-helper-updates; then echo CORE_HELPER_STAGE_backup_parent_ok; else echo CORE_HELPER_STAGE_backup_parent_failed; exit 95; fi',
            "if mkdir -m 700 $backupDir; then echo CORE_HELPER_STAGE_backup_directory_ok; else echo CORE_HELPER_STAGE_backup_directory_failed; exit 94; fi",
            "install -o root -g root -m 600 -- $remoteCurrent $backupDir/previous.py",
            "read -r backup_sha _ < <(sha256sum $backupDir/previous.py)",
            "if test `$backup_sha = $currentHash; then echo CORE_HELPER_STAGE_backup_ok; else echo CORE_HELPER_STAGE_backup_mismatch; exit 93; fi",
            "printf %s $manifestB64 | base64 -d > $backupDir/manifest.json",
            "chmod 600 $backupDir/manifest.json",
            "test -s $backupDir/manifest.json",
            'echo CORE_HELPER_STAGE_manifest_ok',
            "if /opt/47flare-core-standalone/venv/bin/python $remoteCurrent install-helper --source $ctScript --sha256 $helperHash; then :; else rc=`$?; /opt/47flare-core-standalone/venv/bin/python $remoteCurrent install-helper --source $backupDir/previous.py --sha256 $currentHash || exit 98; exit `$rc; fi",
            "read -r installed_sha _ < <(sha256sum $remoteCurrent)",
            "if test `$installed_sha != $helperHash; then /opt/47flare-core-standalone/venv/bin/python $remoteCurrent install-helper --source $backupDir/previous.py --sha256 $currentHash; exit 99; fi",
            'echo CORE_HELPER_STAGE_installed'
        )
        $ctAction = $ctLines -join '; '
    } else {
        $ctAction = "set -eu; read -r installed_sha _ < <(sha256sum $remoteCurrent); test \`$installed_sha = $helperHash; test -f $backupDir/previous.py; test ! -L $backupDir/previous.py; read -r backup_sha _ < <(sha256sum $backupDir/previous.py); test \`$backup_sha = $HelperSha256; /opt/47flare-core-standalone/venv/bin/python $remoteCurrent install-helper --source $ctScript --sha256 $HelperSha256; read -r restored_sha _ < <(sha256sum $remoteCurrent); test \`$restored_sha = $HelperSha256"
        $helperHash = $HelperSha256
    }
    $installArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- flock -n /run/lock/47flare-plugin-deploy.lock bash -lc '$ctAction'"
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $installArgs
    if ($LASTEXITCODE -ne 0) { throw 'core_release_helper_update_failed' }
    $installedHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $remoteCurrent") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $installedHash -ne $helperHash) { throw 'core_release_helper_postupdate_hash_mismatch' }
    Write-Output ("CORE_PROMOTER_HELPER_" + $Action.ToUpperInvariant() + " branch=$Branch commit=$head sha256=$installedHash backup_id=$operationBackupId backup_sha256=$reportedPreviousHash")
    exit 0
}

if ($Action -eq 'publish-firewall') {
    if (-not (Test-Path -LiteralPath $Repository -PathType Container) -or
        $Branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
        $Branch -in @('main', 'develop') -or $Commit -notmatch '^[0-9a-f]{40}$') {
        throw 'core_firewall_publish_arguments_invalid'
    }
    $repo = (Resolve-Path -LiteralPath $Repository).Path
    $scriptRepo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    if (-not [string]::Equals($repo.TrimEnd('\'), $scriptRepo.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'core_firewall_publish_repository_mismatch'
    }
    $branchName = (& git -C $repo branch --show-current).Trim()
    $head = (& git -C $repo rev-parse HEAD).Trim()
    $dirty = & git -C $repo status --porcelain
    if ($LASTEXITCODE -ne 0 -or $branchName -ne $Branch -or $head -ne $Commit -or $dirty) {
        throw 'core_firewall_publish_source_invalid'
    }
    $remoteHead = (& git -C $repo ls-remote origin ('refs/heads/' + $Branch)) -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $remoteHead -ne $Commit) { throw 'core_firewall_publish_commit_not_remote_head' }

    $approvedFiles = [ordered]@{
        'deploy/standalone/g63-core-standalone-firewall.nft' = 'b27cb36581c20415fee7e5d63c0ca0d118519ff83b663506027cd66a72274c68'
        'deploy/standalone/g63-core-standalone-firewall-reapply.nft' = 'db968f948ee6e81e859efca5c969522651d69e43ea43e2107bbcdfe0c602f1ff'
        'deploy/standalone/47flare-core-standalone-firewall-apply' = '2c088b1e3c2a2b71fb3205c12ca61fa631cec44ba85c2094dee80b09107d9ced'
        'deploy/standalone/47flare-core-standalone-firewall.service' = '877dcdf6ed4fb08195f90b030a9330f3141f4751788e903f12e4415eb44f50ee'
        'deploy/mcp/47flare-mission-control-mcp.service' = '6326113ccd6e26674a6d984192b0c5db7b7cb3260f40e7b4d09513dbee84ec7d'
    }
    foreach ($relativePath in $approvedFiles.Keys) {
        $name = Split-Path -Leaf $relativePath
        $source = Join-Path $repo $relativePath
        $actual = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
        $blob = (& git -C $repo rev-parse ($Commit + ':' + $relativePath)).Trim()
        $worktreeBlob = (& git -C $repo hash-object $source).Trim()
        if ($LASTEXITCODE -ne 0 -or $actual -ne $approvedFiles[$relativePath] -or $blob -ne $worktreeBlob) {
            throw 'core_firewall_candidate_hash_mismatch'
        }
    }

    $helperPath = Join-Path $PSScriptRoot 'core_release_promote.py'
    $helperHash = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $installedHelperHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum /usr/local/sbin/47flare-core-release-promote.py") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $installedHelperHash -ne $helperHash) {
        throw 'core_firewall_promoter_helper_not_updated'
    }

    $nodeStage = '/home/codex-audit/mcp-firewall-' + [guid]::NewGuid().ToString('N')
    try {
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "install -d -o codex-audit -g codex-audit -m 700 $nodeStage"
        if ($LASTEXITCODE -ne 0) { throw 'core_firewall_node_staging_failed' }
        foreach ($relativePath in $approvedFiles.Keys) {
            $name = Split-Path -Leaf $relativePath
            $source = Join-Path $repo $relativePath
            $nodeFile = $nodeStage + '/' + $name
            $ctFile = $ctStage + '/' + $name
            & scp -o BatchMode=yes -o StrictHostKeyChecking=yes $source ('47flare-node1:' + $nodeFile)
            if ($LASTEXITCODE -ne 0) { throw 'core_firewall_transfer_failed' }
            $nodeHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sha256sum $nodeFile") -split '\s+' | Select-Object -First 1
            if ($LASTEXITCODE -ne 0 -or $nodeHash -ne $approvedFiles[$relativePath]) { throw 'core_firewall_node_hash_mismatch' }
            $copy = "cat -- $nodeFile | sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-core-release-promote.py stage-firewall-file --name $name"
            $stageJson = & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $copy
            if ($LASTEXITCODE -ne 0) { throw 'core_firewall_ct_transfer_failed' }
            $stageResult = ConvertFrom-Json -InputObject ($stageJson -join "`n")
            if ($stageResult.status -ne 'firewall_file_staged' -or
                $stageResult.name -ne $name -or $stageResult.sha256 -ne $approvedFiles[$relativePath]) {
                throw 'core_firewall_ct_hash_mismatch'
            }
        }
        $installArgs = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-core-release-promote.py install-firewall-profile --profile mcp-loopback-18771-v1"
        $resultJson = & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $installArgs
        if ($LASTEXITCODE -ne 0) { throw 'core_firewall_install_failed' }
        $result = ConvertFrom-Json -InputObject ($resultJson -join "`n")
        if ($result.status -ne 'firewall_profile_installed' -or $result.files_verified -ne 5 -or
            -not $result.firewall_reloaded -or $result.services_restarted) {
            throw 'core_firewall_install_result_invalid'
        }
        Write-Output (ConvertTo-Json -InputObject @{
            status = 'firewall_published'; profile = $result.profile; source_commit = $Commit
            backup_id = $result.backup_id; files_verified = $result.files_verified
            firewall_reloaded = $result.firewall_reloaded; services_restarted = $result.services_restarted
        } -Compress)
    } finally {
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "rm -rf -- $nodeStage" 2>$null
    }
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
if (@($compositionBefore).Count -eq 0 -or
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
if (@($compositionAfter).Count -eq 0 -or ($beforeNormalized -join ';') -ne ($afterNormalized -join ';')) {
    throw 'core_release_plugin_composition_changed'
}
$gatewayHealth = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 5 --max-time 15 https://core.47flare.com/application-gateway/demo/health
if ($LASTEXITCODE -ne 0 -or $gatewayHealth -ne '200') { throw 'core_release_gateway_health_failed' }

Write-Output ("CORE_RELEASE_PUBLISHED $Release source=$Commit helper_sha256=$helperHash overlay_sha256=$archiveHash")
