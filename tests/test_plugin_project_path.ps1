$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot '..\dev\plugin_project_path.ps1'
. (Resolve-Path -LiteralPath $helper).Path

$root = Join-Path ([IO.Path]::GetTempPath()) ('plugin-project-path-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $pluginRoot = Join-Path $root 'plugins\backup_manager'
    New-Item -ItemType Directory -Path $pluginRoot -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $pluginRoot 'pyproject.toml') -Value '[build-system]' -NoNewline
    Set-Content -LiteralPath (Join-Path $root 'pyproject.toml') -Value '[build-system]' -NoNewline

    if ((Resolve-PluginProjectRoot -CheckoutRoot $root -ProjectSubdirectory 'plugins/backup_manager') -ne $pluginRoot) {
        throw 'expected authorized relative subdirectory to resolve'
    }
    if ((Resolve-PluginProjectRoot -CheckoutRoot $root -ProjectSubdirectory '.') -ne $root) {
        throw 'expected repository root project to remain supported'
    }

    foreach ($invalid in @('..', '../outside', 'plugins/../../outside', 'C:\outside', '/outside', 'plugins:backup')) {
        $rejected = $false
        try { Resolve-PluginProjectRoot -CheckoutRoot $root -ProjectSubdirectory $invalid | Out-Null }
        catch { $rejected = $true }
        if (-not $rejected) { throw ('unsafe path accepted: ' + $invalid) }
    }

    $git = Get-Command git -ErrorAction Stop
    & $git.Source -C $root init --quiet
    & $git.Source -C $root config user.email 'test@example.invalid'
    & $git.Source -C $root config user.name 'Path Test'
    $target = 'outside-target'
    $oid = ($target | & $git.Source -C $root hash-object -w --stdin | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $oid -notmatch '^[0-9a-f]{40}$') { throw 'git symlink fixture unavailable' }
    & $git.Source -C $root update-index --add --cacheinfo "120000,$oid,plugins/backup_manager/escape"
    if ($LASTEXITCODE -ne 0) { throw 'git symlink fixture creation failed' }
    & $git.Source -C $root add pyproject.toml plugins/backup_manager/pyproject.toml
    & $git.Source -C $root commit --quiet -m 'path fixture'
    if ($LASTEXITCODE -ne 0) { throw 'git fixture commit failed' }

    $rejectedSymlink = $false
    try {
        Assert-PluginProjectTreeNoSymlinks -SourceRepository $root `
            -SourceCommit ((& $git.Source -C $root rev-parse HEAD).Trim()) `
            -ProjectSubdirectory 'plugins/backup_manager'
    } catch { $rejectedSymlink = $true }
    if (-not $rejectedSymlink) { throw 'git symlink inside project was accepted' }
    Write-Output 'PASS plugin project path root/subdirectory/traversal/symlink'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
