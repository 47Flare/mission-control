param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('status', 'verify', 'publish')]
    [string]$Action,
    [string]$Wheel,
    [string]$Sha256,
    [string]$Repository = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

if ($Action -eq 'status') {
    $remote = 'sudo -n /usr/local/sbin/codex-ct exec 47000 -- bash -lc "readlink -f /opt/47flare-core-standalone/current; systemctl is-active 47flare-core-standalone.service; systemctl is-active 47flare-core-plugin-worker.service; curl --connect-timeout 5 --max-time 10 --silent --show-error --output /dev/null --write-out %{http_code} https://mc.47flare.com/core/health"'
    & ssh -o BatchMode=yes -o StrictHostKeyChecking=yes 47flare-node1 $remote
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_ssh_status_failed' }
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
