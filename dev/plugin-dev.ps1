param(
    [Parameter(Mandatory = $true)]
[ValidateSet('status', 'verify', 'publish', 'preflight', 'deploy', 'install-helper', 'rollback-helper', 'policy-plan', 'policy-apply', 'policy-rollback')]
    [string]$Action,
    [string]$Wheel,
    [string]$Sha256,
    [string]$Plugin,
    [string]$Version,
    [string]$Predecessor,
    [string]$SourceRepository,
    [string]$SourceBranch,
    [string]$SourceCommit,
    [string]$ProjectSubdirectory = '.',
    [string]$BackupId,
    [string]$ExpectedCurrent,
    [string]$ExpectedConfigSha256,
    [string]$ExpectedCandidateSha256,
    [string]$ExpectedBackupSha256,
    [string]$Python = 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe',
    [string]$Repository = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

if ($Action -notin @('preflight', 'deploy') -and $ProjectSubdirectory -ne '.') {
    throw 'plugin_dev_project_subdirectory_not_supported_for_action'
}

if ($Action -eq 'status') {
    $remote = 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- bash -lc "readlink -f /opt/47flare-core-standalone/current; systemctl is-active 47flare-core-standalone.service; systemctl is-active 47flare-core-plugin-worker.service; systemctl is-active 47flare-application-gateway-host.service; systemctl is-active 47flare-application-gateway-proxy.service"'
    $remoteStatus = & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $remote
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_ssh_status_failed' }
    $statusLines = @($remoteStatus | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ })
    if ($statusLines.Count -lt 5 -or
        @($statusLines | Select-Object -Last 4 | Where-Object { $_ -ne 'active' }).Count -gt 0) {
        throw 'plugin_dev_runtime_service_unhealthy'
    }
    $statusLines | ForEach-Object { Write-Output $_ }
    $health = ''
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $health = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 5 --max-time 15 https://mc.47flare.com/core/health
        if ($LASTEXITCODE -eq 0 -and $health -eq '200') { break }
        Start-Sleep -Seconds 1
    }
    if ($LASTEXITCODE -ne 0 -or $health -ne '200') { throw 'plugin_dev_public_health_failed' }
    Write-Output ('PUBLIC_HEALTH ' + $health)
    $gatewayHealth = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 5 --max-time 15 https://core.47flare.com/application-gateway/demo/health
    if ($LASTEXITCODE -ne 0 -or $gatewayHealth -ne '200') { throw 'plugin_dev_gateway_health_failed' }
    Write-Output ('GATEWAY_HEALTH ' + $gatewayHealth)
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python /usr/local/sbin/47flare-plugin-status.py'
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_composition_status_failed' }
    exit 0
}

if ($Action -eq 'verify') {
    if (-not $Wheel -or -not $Sha256 -or $Sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'plugin_dev_wheel_or_sha256_invalid'
    }
    $item = Get-Item -LiteralPath $Wheel -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Extension -ne '.whl') { throw 'plugin_dev_wheel_invalid' }
    $actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    if ($actual -ine $Sha256) { throw 'plugin_dev_wheel_hash_mismatch' }
    Write-Output ('SHA256_OK ' + $actual.ToLowerInvariant())
    exit 0
}

if ($Action -in @('policy-plan', 'policy-apply', 'policy-rollback')) {
    if ($ExpectedCurrent -notmatch '^[a-z0-9][a-z0-9-]{2,62}$') {
        throw 'plugin_dev_policy_release_invalid'
    }
    if ($Action -eq 'policy-apply' -and
        ($ExpectedConfigSha256 -notmatch '^[0-9a-f]{64}$' -or
         $ExpectedCandidateSha256 -notmatch '^[0-9a-f]{64}$')) {
        throw 'plugin_dev_policy_hash_invalid'
    }
    if ($Action -eq 'policy-rollback' -and
        ($BackupId -notmatch '^assistant-action-policies-\d{8}T\d{6}Z-[0-9a-f]{12}$' -or
         $ExpectedConfigSha256 -notmatch '^[0-9a-f]{64}$' -or
         $ExpectedBackupSha256 -notmatch '^[0-9a-f]{64}$')) {
        throw 'plugin_dev_policy_rollback_arguments_invalid'
    }
    $promoterPath = Join-Path $PSScriptRoot 'core_release_promote.py'
    $promoterRepo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    $promoterBranch = (& git -C $promoterRepo branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or
        $promoterBranch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
        $promoterBranch -in @('main', 'develop')) {
        throw 'plugin_dev_promoter_branch_invalid'
    }
    $promoterDirty = & git -C $promoterRepo status --porcelain
    if ($LASTEXITCODE -ne 0 -or $promoterDirty) { throw 'plugin_dev_promoter_source_dirty' }
    $promoterCommit = (& git -C $promoterRepo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $promoterCommit -notmatch '^[0-9a-f]{40}$') {
        throw 'plugin_dev_promoter_commit_invalid'
    }
    $promoterRemote = (& git -C $promoterRepo ls-remote origin ("refs/heads/" + $promoterBranch)) -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $promoterRemote -ne $promoterCommit) {
        throw 'plugin_dev_promoter_commit_not_published'
    }
    $promoterBlob = (& git -C $promoterRepo rev-parse ($promoterCommit + ':dev/core_release_promote.py')).Trim()
    $promoterWorktreeBlob = (& git -C $promoterRepo hash-object $promoterPath).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $promoterBlob -or $promoterBlob -ne $promoterWorktreeBlob) {
        throw 'plugin_dev_promoter_source_not_in_commit'
    }
    $expectedPromoterSha = (Get-FileHash -LiteralPath $promoterPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $hostPromoter = '/usr/local/sbin/47flare-core-release-promote.py'
    $installedPromoterSha = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $hostPromoter") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $installedPromoterSha -ne $expectedPromoterSha) {
        throw 'plugin_dev_promoter_hash_mismatch'
    }
    $remoteBase = 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python ' + $hostPromoter
    if ($Action -eq 'policy-plan') {
        $remote = $remoteBase + ' policy-plan --expected-current ' + $ExpectedCurrent
    } elseif ($Action -eq 'policy-apply') {
        $remote = $remoteBase + ' policy-apply --expected-current ' + $ExpectedCurrent +
            ' --expected-config-sha256 ' + $ExpectedConfigSha256 +
            ' --expected-candidate-sha256 ' + $ExpectedCandidateSha256
    } else {
        $remote = $remoteBase + ' policy-rollback --expected-current ' + $ExpectedCurrent +
            ' --backup-id ' + $BackupId + ' --expected-config-sha256 ' + $ExpectedConfigSha256 +
            ' --expected-backup-sha256 ' + $ExpectedBackupSha256
    }
    $policyJson = & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $remote
    if ($LASTEXITCODE -ne 0) { throw ('plugin_dev_' + $Action.Replace('-', '_') + '_failed') }
    try { $policyResult = ConvertFrom-Json -InputObject ($policyJson -join "`n") }
    catch { throw 'plugin_dev_policy_result_invalid' }
    if ($Action -eq 'policy-plan') {
        if ($policyResult.status -ne 'policy_plan_ready' -or
            $policyResult.current_release -ne $ExpectedCurrent -or
            $policyResult.writes_performed -or $policyResult.services_changed -or
            $policyResult.current_config_sha256 -notmatch '^[0-9a-f]{64}$' -or
            $policyResult.candidate_config_sha256 -notmatch '^[0-9a-f]{64}$' -or
            (@($policyResult.actions | Sort-Object) -join '|') -ne
                'domain-watcher.domain.associate_account|servers-manager.hosting.associate_account|servers-manager.site.associate_account|sql-manager.database.associate' -or
            $policyResult.plugin_versions.'servers-manager' -ne '1.5.16' -or
            $policyResult.plugin_versions.'sql-manager' -ne '0.7.27' -or
            $policyResult.plugin_versions.'domain-watcher' -ne '0.2.8') {
            throw 'plugin_dev_policy_plan_result_invalid'
        }
    } elseif ($Action -eq 'policy-apply') {
        if ($policyResult.status -notin @('applied', 'already_applied') -or
            $policyResult.config_sha256 -ne $ExpectedCandidateSha256 -or
            -not $policyResult.core_health -or -not $policyResult.gateway_health -or
            -not $policyResult.composition_unchanged -or
            -not $policyResult.durable_audit_recorded) {
            throw 'plugin_dev_policy_apply_result_invalid'
        }
    } else {
        if ($policyResult.status -notin @('rolled_back', 'already_rolled_back') -or
            $policyResult.config_sha256 -ne $ExpectedBackupSha256 -or
            -not $policyResult.core_health -or -not $policyResult.gateway_health -or
            -not $policyResult.composition_unchanged -or
            -not $policyResult.durable_audit_recorded) {
            throw 'plugin_dev_policy_rollback_result_invalid'
        }
    }
    if ($Action -ne 'policy-plan') {
        $statusScript = Join-Path $PSScriptRoot 'plugin-dev.ps1'
        $statusLines = @(& $statusScript status)
        if ($LASTEXITCODE -ne 0) {
            if ($Action -eq 'policy-apply' -and $policyResult.backup_id -and
                $policyResult.backup_sha256 -match '^[0-9a-f]{64}$') {
                $rollbackRemote = $remoteBase + ' policy-rollback --expected-current ' +
                    $ExpectedCurrent + ' --backup-id ' + $policyResult.backup_id +
                    ' --expected-config-sha256 ' + $ExpectedCandidateSha256 +
                    ' --expected-backup-sha256 ' + $policyResult.backup_sha256
                & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $rollbackRemote | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_policy_postcheck_and_rollback_failed' }
            }
            throw 'plugin_dev_policy_postcheck_failed'
        }
        $activeLine = $statusLines | Where-Object { $_ -match '/opt/47flare-core-standalone/releases/' } | Select-Object -First 1
        if (-not $activeLine -or ($activeLine -split '/')[-1] -ne $ExpectedCurrent) {
            throw 'plugin_dev_policy_release_changed'
        }
    }
    Write-Output (ConvertTo-Json -InputObject $policyResult -Compress -Depth 6)
    exit 0
}

if ($Action -in @('install-helper', 'rollback-helper')) {
    if (-not (Test-Path -LiteralPath $Repository -PathType Container)) {
        throw 'plugin_dev_repository_missing'
    }
    $repo = (Resolve-Path -LiteralPath $Repository).Path
    $scriptRepo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    if (-not [string]::Equals($repo.TrimEnd('\'), $scriptRepo.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'plugin_dev_repository_mismatch'
    }
    $branch = (& git -C $repo branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$' -or
        $branch -in @('main', 'develop')) { throw 'plugin_dev_branch_invalid' }
    $dirty = & git -C $repo status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'plugin_dev_worktree_dirty' }
    $commit = (& git -C $repo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') {
        throw 'plugin_dev_source_commit_invalid'
    }
    $remoteCommit = (& git -C $repo ls-remote origin ("refs/heads/" + $branch)) -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $remoteCommit -ne $commit) {
        throw 'plugin_dev_source_commit_not_published'
    }
    $remoteScript = '/usr/local/sbin/47flare-plugin-deploy.py'
    $remoteHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $remoteScript") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_host_executor_status_failed' }
    $expectedOld = '4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc'
    $candidateScript = Join-Path $PSScriptRoot 'standalone_plugin_deploy.py'
    $updaterScript = Join-Path $PSScriptRoot 'plugin_executor_update.py'
    $candidateSha = (Get-FileHash -LiteralPath $candidateScript -Algorithm SHA256).Hash.ToLowerInvariant()
    $expectedCandidate = '0b3bc6abf9aa4b2e48959600b6be6b2ba3ef0d0abc4065af3f1e35abc586b44b'
    if ($Action -eq 'install-helper') {
        if ($remoteHash -ne $expectedOld) { throw 'plugin_dev_host_executor_predecessor_mismatch' }
        if ($candidateSha -ne $expectedCandidate) { throw 'plugin_dev_executor_candidate_hash_mismatch' }
        & git -C $repo diff --quiet HEAD -- dev/standalone_plugin_deploy.py dev/plugin_executor_update.py
        if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_executor_source_not_at_commit' }
        foreach ($relative in @('dev/standalone_plugin_deploy.py', 'dev/plugin_executor_update.py')) {
            $committedBlob = (& git -C $repo rev-parse ($commit + ':' + $relative)).Trim()
            $worktreeBlob = (& git -C $repo hash-object (Join-Path $repo ($relative -replace '/', '\'))).Trim()
            if ($LASTEXITCODE -ne 0 -or -not $committedBlob -or $committedBlob -ne $worktreeBlob) {
                throw 'plugin_dev_executor_source_not_in_commit'
            }
        }
    } else {
        if (-not $BackupId -or $remoteHash -ne $expectedCandidate) {
            throw 'plugin_dev_executor_rollback_state_mismatch'
        }
        & git -C $repo diff --quiet HEAD -- dev/plugin_executor_update.py
        if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_executor_updater_not_at_commit' }
        $committedBlob = (& git -C $repo rev-parse ($commit + ':dev/plugin_executor_update.py')).Trim()
        $worktreeBlob = (& git -C $repo hash-object $updaterScript).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $committedBlob -or $committedBlob -ne $worktreeBlob) {
            throw 'plugin_dev_executor_updater_not_in_commit'
        }
    }
    $updaterSha = (Get-FileHash -LiteralPath $updaterScript -Algorithm SHA256).Hash.ToLowerInvariant()
    $suffix = [guid]::NewGuid().ToString('N')
    $updaterName = 'plugin-executor-update-' + $suffix + '.py'
    $nodeUpdater = '/home/codex-audit/' + $updaterName
    $ctUpdater = '/opt/47flare-core-standalone/staging/' + $updaterName
    function Copy-VerifiedToCt([string]$LocalPath, [string]$NodePath, [string]$CtPath, [string]$ExpectedHash) {
        & scp -o BatchMode=yes -o StrictHostKeyChecking=yes $LocalPath ('47flare-node1:' + $NodePath)
        if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_helper_transfer_to_node_failed' }
        $nodeHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 ("sha256sum $NodePath")) -split '\s+' | Select-Object -First 1
        if ($LASTEXITCODE -ne 0 -or $nodeHash -ne $ExpectedHash) { throw 'plugin_dev_helper_node_hash_mismatch' }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 ("cat $NodePath | sudo -n /usr/local/sbin/codex-ct exec 47000 -- tee $CtPath >/dev/null")
        if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_helper_transfer_to_ct_failed' }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 ("sudo -n /usr/local/sbin/codex-ct exec 47000 -- chmod 700 -- $CtPath")
        if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_helper_permissions_failed' }
        $ctHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 ("sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $CtPath")) -split '\s+' | Select-Object -First 1
        if ($LASTEXITCODE -ne 0 -or $ctHash -ne $ExpectedHash) { throw 'plugin_dev_helper_ct_hash_mismatch' }
    }
    Copy-VerifiedToCt $updaterScript $nodeUpdater $ctUpdater $updaterSha
    if ($Action -eq 'install-helper') {
        $candidateName = 'plugin-executor-candidate-' + $suffix + '.py'
        $nodeCandidate = '/home/codex-audit/' + $candidateName
        $ctCandidate = '/opt/47flare-core-standalone/staging/' + $candidateName
        Copy-VerifiedToCt $candidateScript $nodeCandidate $ctCandidate $candidateSha
        $remoteCall = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python $ctUpdater install --candidate $ctCandidate --expected-current $expectedOld --candidate-sha256 $candidateSha --source-branch $branch --source-commit $commit --updater-sha256 $updaterSha"
    } else {
        if ($BackupId -notmatch '^plugin-deploy-executor-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$') {
            throw 'plugin_dev_executor_backup_id_invalid'
        }
        $remoteCall = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python $ctUpdater rollback --backup-id $BackupId --expected-current $expectedCandidate --source-branch $branch --source-commit $commit --updater-sha256 $updaterSha"
    }
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $remoteCall
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_executor_update_failed' }
    $installedHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $remoteScript") -split '\s+' | Select-Object -First 1
    $expectedInstalled = if ($Action -eq 'install-helper') { $candidateSha } else { $expectedOld }
    if ($LASTEXITCODE -ne 0 -or $installedHash -ne $expectedInstalled) {
        throw 'plugin_dev_executor_postupdate_hash_mismatch'
    }
    Write-Output ("PLUGIN_EXECUTOR_" + $Action.ToUpperInvariant() + " version=" + $commit.Substring(0, 12) + " sha256=" + $installedHash)
    exit 0
}

if ($Action -in @('preflight', 'deploy')) {
    if ($Plugin -notmatch '^[a-z][a-z0-9-]{0,62}$' -or
        $Version -notmatch '^\d+\.\d+\.\d+$' -or
        $Predecessor -notmatch '^\d+\.\d+\.\d+$' -or
        $Sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
        $SourceBranch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or
        $SourceCommit -notmatch '^[0-9a-fA-F]{40}$' -or
        -not (Test-Path -LiteralPath $SourceRepository -PathType Container) -or
        -not (Test-Path -LiteralPath $Python -PathType Leaf)) {
        throw 'plugin_dev_deploy_parameters_invalid'
    }
    $item = Get-Item -LiteralPath $Wheel -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
        $item.Name -notmatch '^[A-Za-z0-9._-]+\.whl$') { throw 'plugin_dev_wheel_invalid' }
    $actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.ToLowerInvariant()) { throw 'plugin_dev_wheel_hash_mismatch' }
    $remoteCommit = (& git -C $SourceRepository ls-remote origin ("refs/heads/" + $SourceBranch)) -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $remoteCommit -notmatch '^[0-9a-f]{40}$') {
        throw 'plugin_dev_source_commit_not_published'
    }
    & git -C $SourceRepository fetch --no-tags origin $SourceBranch | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_fetch_failed' }
    $fetched = (& git -C $SourceRepository rev-parse FETCH_HEAD).Trim()
    & git -C $SourceRepository merge-base --is-ancestor $SourceCommit $fetched
    if ($LASTEXITCODE -ne 0 -or $fetched -ne $remoteCommit) {
        throw 'plugin_dev_source_commit_not_published'
    }
    . (Join-Path $PSScriptRoot 'plugin_project_path.ps1')
    Assert-PluginProjectTreeNoSymlinks -SourceRepository $SourceRepository `
        -SourceCommit $SourceCommit -ProjectSubdirectory $ProjectSubdirectory
    $proofRoot = Join-Path $env:TEMP ('plugin-proof-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $proofRoot | Out-Null
    $archive = Join-Path $proofRoot 'source.zip'
    & git -C $SourceRepository archive --format=zip --output=$archive $SourceCommit
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_archive_failed' }
    $sourceDir = Join-Path $proofRoot 'source'
    Expand-Archive -LiteralPath $archive -DestinationPath $sourceDir
    $projectRoot = Resolve-PluginProjectRoot -CheckoutRoot $sourceDir `
        -ProjectSubdirectory $ProjectSubdirectory
    $builtDir = Join-Path $proofRoot 'wheel'
    New-Item -ItemType Directory -Path $builtDir | Out-Null
    & $Python -m pip wheel --no-deps --no-build-isolation --wheel-dir $builtDir $projectRoot | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_build_failed' }
    $built = @(Get-ChildItem -LiteralPath $builtDir -Filter '*.whl')
    if ($built.Count -ne 1) { throw 'plugin_dev_source_build_ambiguous' }
    & $Python (Join-Path $PSScriptRoot 'compare_wheel_payload.py') $built[0].FullName $item.FullName
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_payload_mismatch' }
    $hostScript = Join-Path $PSScriptRoot 'standalone_plugin_deploy.py'
    $localScriptHash = (Get-FileHash -LiteralPath $hostScript -Algorithm SHA256).Hash.ToLowerInvariant()
    $remoteScript = '/usr/local/sbin/47flare-plugin-deploy.py'
    $remoteHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $remoteScript") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $remoteHash -ne $localScriptHash) {
        throw 'plugin_dev_host_executor_mismatch'
    }
    # pip requires the wheel filename to begin with its distribution name.
    $stageName = $item.Name
    $nodePath = '/home/codex-audit/' + $stageName
    $ctPath = '/opt/47flare-core-standalone/staging/' + $stageName
    & scp -o BatchMode=yes -o StrictHostKeyChecking=yes $item.FullName ("47flare-node1:" + $nodePath)
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_transfer_failed' }
    $nodeHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sha256sum $nodePath") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $nodeHash -ne $actual) { throw 'plugin_dev_node_hash_mismatch' }
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "cat $nodePath | sudo -n /usr/local/sbin/codex-ct exec 47000 -- tee $ctPath >/dev/null"
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_ct_transfer_failed' }
    $ctHash = (& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 "sudo -n /usr/local/sbin/codex-ct exec 47000 -- sha256sum $ctPath") -split '\s+' | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or $ctHash -ne $actual) { throw 'plugin_dev_ct_hash_mismatch' }
    $checkOnly = if ($Action -eq 'preflight') { ' --check-only' } else { '' }
    $argsRemote = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python $remoteScript --plugin $Plugin --version $Version --predecessor $Predecessor --sha256 $actual --wheel $ctPath$checkOnly"
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $argsRemote
    if ($LASTEXITCODE -ne 0) {
        if ($Action -eq 'preflight') { throw 'plugin_dev_preflight_failed' }
        throw 'plugin_dev_deploy_failed_or_rolled_back'
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $Repository -PathType Container)) {
    throw 'plugin_dev_repository_missing'
}
$branch = (& git -C $Repository branch --show-current).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or
    $branch -in @('main', 'develop')) { throw 'plugin_dev_branch_invalid' }
$dirty = & git -C $Repository status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'plugin_dev_worktree_dirty' }
$localHead = (& git -C $Repository rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $localHead -notmatch '^[0-9a-f]{40}$') {
    throw 'plugin_dev_local_head_invalid'
}
& git -C $Repository push origin ("HEAD:refs/heads/" + $branch)
if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_git_push_failed' }
$remoteHead = (& git -C $Repository ls-remote origin ("refs/heads/" + $branch)) -split '\s+' | Select-Object -First 1
if ($LASTEXITCODE -ne 0 -or $remoteHead -ne $localHead) {
    throw 'plugin_dev_remote_head_mismatch'
}
Write-Output ("PUBLISHED " + $branch + " " + $remoteHead)
