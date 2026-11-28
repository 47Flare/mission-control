function Resolve-PluginProjectRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CheckoutRoot,
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$ProjectSubdirectory = '.'
    )

    $rootItem = Get-Item -LiteralPath $CheckoutRoot -Force -ErrorAction Stop
    if (-not $rootItem.PSIsContainer -or
        ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'plugin_dev_project_checkout_invalid'
    }
    $root = [IO.Path]::GetFullPath($rootItem.FullName).TrimEnd(
        [IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)

    if ([string]::IsNullOrWhiteSpace($ProjectSubdirectory)) {
        throw 'plugin_dev_project_subdirectory_invalid'
    }
    $relative = $ProjectSubdirectory.Replace('\', '/')
    if ($relative -ne '.' -and (
        [IO.Path]::IsPathRooted($ProjectSubdirectory) -or
        $relative.StartsWith('/') -or
        $relative -match '^[A-Za-z]:' -or
        $relative.Contains(':')
    )) {
        throw 'plugin_dev_project_subdirectory_invalid'
    }

    $project = $root
    if ($relative -ne '.') {
        $relative = $relative.TrimEnd('/')
        $parts = $relative.Split('/')
        $invalidParts = @($parts | Where-Object {
            $_ -in @('', '.', '..') -or
            $_.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0
        })
        if ($parts.Count -eq 0 -or $invalidParts.Count -gt 0) {
            throw 'plugin_dev_project_subdirectory_invalid'
        }

        foreach ($part in $parts) {
            $project = Join-Path $project $part
            $item = Get-Item -LiteralPath $project -Force -ErrorAction Stop
            if (-not $item.PSIsContainer -or
                ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'plugin_dev_project_path_reparse_or_invalid'
            }
        }
    }

    $project = [IO.Path]::GetFullPath($project)
    $prefix = $root + [IO.Path]::DirectorySeparatorChar
    if ($project -ne $root -and
        -not $project.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'plugin_dev_project_path_outside_checkout'
    }

    $manifest = Get-Item -LiteralPath (Join-Path $project 'pyproject.toml') `
        -Force -ErrorAction Stop
    if ($manifest.PSIsContainer -or
        ($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'plugin_dev_project_manifest_invalid'
    }
    $manifestPath = [IO.Path]::GetFullPath($manifest.FullName)
    $manifestPrefix = $project + [IO.Path]::DirectorySeparatorChar
    if (-not $manifestPath.StartsWith($manifestPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'plugin_dev_project_manifest_outside_project'
    }
    return $project
}

function Assert-PluginProjectTreeNoSymlinks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceRepository,
        [Parameter(Mandatory = $true)]
        [string]$SourceCommit,
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$ProjectSubdirectory = '.'
    )

    if ($SourceCommit -notmatch '^[0-9a-fA-F]{40}$') {
        throw 'plugin_dev_source_commit_invalid'
    }
    $normalized = $ProjectSubdirectory.Replace('\', '/').TrimEnd('/')
    if ([string]::IsNullOrWhiteSpace($normalized)) { $normalized = '.' }
    if ($normalized -ne '.') {
        $invalidParts = @($normalized.Split('/') | Where-Object {
            $_ -in @('', '.', '..')
        })
        if ($normalized.StartsWith('/') -or $normalized -match '^[A-Za-z]:' -or
            $normalized.Contains(':') -or $invalidParts.Count -gt 0) {
            throw 'plugin_dev_project_subdirectory_invalid'
        }
    }

    $entries = @(& git -C $SourceRepository ls-tree -r --full-tree $SourceCommit 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'plugin_dev_source_tree_unavailable' }
    foreach ($entry in $entries) {
        $match = [regex]::Match($entry, '^(?<mode>[0-7]{6}) (?<type>blob|commit) (?<oid>[0-9a-fA-F]{40})\t(?<path>.+)$')
        if (-not $match.Success) { throw 'plugin_dev_source_tree_invalid' }
        if ($match.Groups['mode'].Value -ne '120000') { continue }

        $path = $match.Groups['path'].Value.Replace('\', '/')
        $insideProject = $normalized -eq '.' -or $path -eq $normalized -or
            $path.StartsWith($normalized + '/', [StringComparison]::OrdinalIgnoreCase)
        $ancestorOfProject = $normalized -ne '.' -and
            $normalized.StartsWith($path + '/', [StringComparison]::OrdinalIgnoreCase)
        if ($insideProject -or $ancestorOfProject) {
            throw 'plugin_dev_project_tree_symlink_unsupported'
        }
    }
}
