param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('status', 'verify', 'publish', 'deploy')]
    [string]$Action,
    [string]$Wheel,
    [string]$Sha256,
    [string]$Plugin,
    [string]$Version,
    [string]$Predecessor,
    [string]$SourceRepository,
    [string]$SourceBranch,
    [string]$SourceCommit,
    [string]$ProjectPath = '.',
    [string]$Python = 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe',
    [string]$Repository = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

if ($Action -eq 'status') {
    $remote = 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- bash -lc "readlink -f /opt/47flare-core-standalone/current; systemctl is-active 47flare-core-standalone.service; systemctl is-active 47flare-core-plugin-worker.service"'
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $remote
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_ssh_status_failed' }
    $health = ''
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $health = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 5 --max-time 15 https://mc.47flare.com/core/health
        if ($LASTEXITCODE -eq 0 -and $health -eq '200') { break }
        Start-Sleep -Seconds 1
    }
    if ($LASTEXITCODE -ne 0 -or $health -ne '200') { throw 'plugin_dev_public_health_failed' }
    Write-Output ('PUBLIC_HEALTH ' + $health)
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

if ($Action -eq 'deploy') {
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
    $projectResolver = Join-Path $PSScriptRoot 'plugin_project.py'
    $sourceProject = & $Python $projectResolver --checkout $SourceRepository --plugin $Plugin --project-path $ProjectPath --commit $SourceCommit
    if ($LASTEXITCODE -ne 0 -or -not $sourceProject) { throw 'plugin_dev_project_path_invalid' }
    & $Python $projectResolver --checkout $SourceRepository --plugin $Plugin --project-path $ProjectPath --metadata
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_project_metadata_invalid' }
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
    $proofRoot = Join-Path $env:TEMP ('plugin-proof-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $proofRoot | Out-Null
    $archive = Join-Path $proofRoot 'source.zip'
    & git -C $SourceRepository archive --format=zip --output=$archive $SourceCommit
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_archive_failed' }
    $sourceDir = Join-Path $proofRoot 'source'
    Expand-Archive -LiteralPath $archive -DestinationPath $sourceDir
    $buildProject = & $Python $projectResolver --checkout $sourceDir --plugin $Plugin --project-path $ProjectPath
    if ($LASTEXITCODE -ne 0 -or -not $buildProject) { throw 'plugin_dev_archived_project_path_invalid' }
    $builtDir = Join-Path $proofRoot 'wheel'
    New-Item -ItemType Directory -Path $builtDir | Out-Null
    & $Python -m pip wheel --no-deps --no-build-isolation --wheel-dir $builtDir $buildProject | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_build_failed' }
    $built = @(Get-ChildItem -LiteralPath $builtDir -Filter '*.whl')
    if ($built.Count -ne 1) { throw 'plugin_dev_source_build_ambiguous' }
    & $Python $projectResolver --checkout $sourceDir --plugin $Plugin --project-path $ProjectPath --wheel $built[0].FullName --version $Version
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_built_wheel_identity_invalid' }
    & $Python $projectResolver --checkout $sourceDir --plugin $Plugin --project-path $ProjectPath --wheel $item.FullName --version $Version
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_candidate_wheel_identity_invalid' }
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
    $argsRemote = "sudo -n /usr/local/sbin/codex-ct exec 47000 -- /opt/47flare-core-standalone/venv/bin/python $remoteScript --plugin $Plugin --version $Version --predecessor $Predecessor --sha256 $actual --wheel $ctPath"
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $argsRemote
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_deploy_failed_or_rolled_back' }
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
