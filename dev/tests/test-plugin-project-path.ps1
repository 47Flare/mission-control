$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\plugin_project_path.ps1')

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$testRoot = Join-Path $repoRoot ('devdata\plugin-project-path-tests-' + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $testRoot 'checkout'
$sourceRepo = Join-Path $testRoot 'source-repo'
$passed = 0

function Assert-Equal([string]$Name, [string]$Expected, [string]$Actual) {
    if (-not [string]::Equals($Expected, $Actual, [StringComparison]::OrdinalIgnoreCase)) {
        throw "test_failed:$Name"
    }
    $script:passed++
}

function Assert-Rejected([string]$Name, [scriptblock]$Action) {
    $rejected = $false
    try {
        & $Action | Out-Null
    } catch {
        $rejected = $true
    }
    if (-not $rejected) { throw "test_failed:$Name" }
    $script:passed++
}

try {
    New-Item -ItemType Directory -Path $checkout, $sourceRepo -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $checkout 'domain_watcher') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $checkout 'pyproject.toml') -Value '[build-system]' -NoNewline
    Set-Content -LiteralPath (Join-Path $checkout 'domain_watcher\pyproject.toml') `
        -Value '[build-system]' -NoNewline

    Assert-Equal 'project-root-default' $checkout `
        (Resolve-PluginProjectRoot -CheckoutRoot $checkout)
    Assert-Equal 'explicit-root' $checkout `
        (Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory '.')
    Assert-Equal 'nested-trailing-slash' (Join-Path $checkout 'domain_watcher') `
        (Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory 'domain_watcher/')
    Assert-Equal 'nested-backslash' (Join-Path $checkout 'domain_watcher') `
        (Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory 'domain_watcher\')

    Assert-Rejected 'parent-traversal' {
        Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory '..\outside'
    }
    Assert-Rejected 'embedded-traversal' {
        Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory 'domain_watcher/../outside'
    }
    Assert-Rejected 'absolute-path' {
        Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory $outside
    }
    Assert-Rejected 'drive-path' {
        Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory 'C:\outside'
    }
    Assert-Rejected 'missing-project' {
        Resolve-PluginProjectRoot -CheckoutRoot $checkout -ProjectSubdirectory 'missing'
    }

    & git -C $sourceRepo init --quiet
    & git -C $sourceRepo config user.name 'Plugin Path Test'
    & git -C $sourceRepo config user.email 'plugin-path-test@example.invalid'
    New-Item -ItemType Directory -Path (Join-Path $sourceRepo 'domain_watcher') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $sourceRepo 'domain_watcher\pyproject.toml') `
        -Value '[build-system]' -NoNewline
    & git -C $sourceRepo add --all
    & git -C $sourceRepo commit --quiet -m 'root and nested projects'
    $commit = (& git -C $sourceRepo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'test_setup_git_commit_failed' }
    Assert-PluginProjectTreeNoSymlinks -SourceRepository $sourceRepo `
        -SourceCommit $commit -ProjectSubdirectory 'domain_watcher'
    $script:passed++

    $linkTarget = Join-Path $testRoot 'outside-target'
    Set-Content -LiteralPath $linkTarget -Value '../../outside' -NoNewline
    $blob = (& git -C $sourceRepo hash-object -w $linkTarget).Trim()
    if ($LASTEXITCODE -ne 0 -or $blob -notmatch '^[0-9a-f]{40}$') {
        throw 'test_setup_git_symlink_blob_failed'
    }
    & git -C $sourceRepo update-index --add --cacheinfo "120000,$blob,domain_watcher/escape"
    if ($LASTEXITCODE -ne 0) { throw 'test_setup_git_symlink_index_failed' }
    & git -C $sourceRepo commit --quiet -m 'synthetic symlink tree entry'
    $symlinkCommit = (& git -C $sourceRepo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'test_setup_git_symlink_commit_failed' }
    Assert-Rejected 'git-tree-project-symlink' {
        Assert-PluginProjectTreeNoSymlinks -SourceRepository $sourceRepo `
            -SourceCommit $symlinkCommit -ProjectSubdirectory 'domain_watcher'
    }
    Assert-Rejected 'git-tree-ancestor-symlink' {
        Assert-PluginProjectTreeNoSymlinks -SourceRepository $sourceRepo `
            -SourceCommit $symlinkCommit -ProjectSubdirectory 'domain_watcher/escape/nested'
    }

    Write-Output "PASS project-path validation ($passed checks)"
} finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
