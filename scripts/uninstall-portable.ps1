# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Removes the per-user portable LockTier installation.

.DESCRIPTION
    Removes only the files installed by install-portable.ps1 (LockTier.Desktop.exe,
    LockTier.Service.exe, install.json) and the Start Menu shortcut. User data is kept unless
    -RemoveData is specified. No administrator rights are required and no Windows service or firewall
    rule is touched.

.PARAMETER InstallDir
    Installation directory. Defaults to %LOCALAPPDATA%\Programs\LockTier.

.PARAMETER RemoveData
    Also remove the local LockTier database (locktier.db and WAL sidecars). Unknown files are kept.

.EXAMPLE
    .\scripts\uninstall-portable.ps1

.EXAMPLE
    .\scripts\uninstall-portable.ps1 -RemoveData
#>
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\LockTier"),
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"
$commonLib = Join-Path $PSScriptRoot "lib\Common.ps1"
if (Test-Path -LiteralPath $commonLib) {
    . $commonLib
} else {
    function Test-ReparsePath {
        param([string]$Path)
        $current = [IO.Path]::GetFullPath($Path)
        while ($current) {
            if (Test-Path -LiteralPath $current) {
                try {
                    $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                    if ($null -eq $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $true }
                }
                catch {
                    return $true
                }
            }
            $parent = Split-Path -Parent $current
            if (-not $parent -or $parent -eq $current) { break }
            $current = $parent
        }
        return $false
    }
}

function Remove-SafeItem {
    param(
        [string]$Path,
        [switch]$Recurse
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }

    if (Test-ReparsePath $Path) {
        Write-Warning "Skipped reparse point: $Path"
        return $false
    }

    if ($Recurse) {
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
    else {
        Remove-Item -LiteralPath $Path -Force
    }

    return $true
}

if (Get-Process -Name "LockTier.Desktop","LockTier.Service","Netpetra.Desktop","Netpetra.Service" -ErrorAction SilentlyContinue) {
    throw "LockTier is running. Close it before uninstalling."
}

$installRootPrefix = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
$companionProcessNames = @("locktier", "locktier-neurald", "LockTier.McpGuard", "membridged", "membridge-mcp")
foreach ($proc in @(Get-Process -Name $companionProcessNames -ErrorAction SilentlyContinue)) {
    try {
        $procPath = $null
        try { $procPath = $proc.Path } catch { }
        if ([string]::IsNullOrWhiteSpace($procPath) -or
            -not [IO.Path]::GetFullPath($procPath).StartsWith($installRootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        try { [void]$proc.WaitForExit(3000) } catch { }
        Write-Host "Stopped companion process: $($proc.ProcessName) (PID $($proc.Id))"
    }
    catch {
        Write-Warning "Could not stop $($proc.ProcessName) (PID $($proc.Id)): $($_.Exception.Message)"
    }
}

$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
foreach ($startupName in @("LockTier", "Netpetra")) {
    $startupValue = Get-ItemProperty -Path $runKey -Name $startupName -ErrorAction SilentlyContinue
    if ($null -ne $startupValue) {
        Remove-ItemProperty -Path $runKey -Name $startupName -ErrorAction SilentlyContinue
        Write-Host "Removed $startupName autostart entry."
    }
}

$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$shortcutPath = Join-Path $startMenu "LockTier.lnk"
$legacyShortcutPath = Join-Path $startMenu "Netpetra.lnk"
foreach ($candidate in @($shortcutPath, $legacyShortcutPath)) {
    if (Test-Path -LiteralPath $candidate) {
        if (Remove-SafeItem -Path $candidate) {
            Write-Host "Removed shortcut: $candidate"
        }
    }
}

$cliExe = Join-Path $InstallDir "locktier.exe"
if ((Test-Path -LiteralPath $cliExe) -and -not (Test-ReparsePath $cliExe)) {
    try {
        & $cliExe remove-hooks | Out-Null
        Write-Host "Removed LockTier-managed AI agent guard hooks."
    }
    catch {
        Write-Warning "Could not run '$cliExe remove-hooks': $($_.Exception.Message)"
    }
}

$managedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$installRootFull = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
$manifestPath = Join-Path $InstallDir "install.json"
if ((Test-Path -LiteralPath $manifestPath -PathType Leaf) -and -not (Test-ReparsePath $manifestPath)) {
    try {
        $manifestObj = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        if ($manifestObj -and $manifestObj.managedFiles) {
            foreach ($rel in @($manifestObj.managedFiles)) {
                if ([string]::IsNullOrWhiteSpace($rel)) { continue }
                $relStr = [string]$rel
                if ($relStr.Contains("..") -or [IO.Path]::IsPathRooted($relStr)) { continue }
                $candidateFull = [IO.Path]::GetFullPath((Join-Path $InstallDir $relStr))
                if ($candidateFull.StartsWith($installRootFull, [StringComparison]::OrdinalIgnoreCase) -and
                    (Test-Path -LiteralPath $candidateFull -PathType Leaf)) {
                    [void]$managedPaths.Add($candidateFull)
                }
            }
        }
    }
    catch {
        Write-Warning "Could not parse install.json managedFiles: $($_.Exception.Message)"
    }
}

$installedFiles = @(
    (Join-Path $InstallDir "LockTier.Desktop.exe"),
    (Join-Path $InstallDir "LockTier.Service.exe"),
    (Join-Path $InstallDir "Netpetra.Desktop.exe"),
    (Join-Path $InstallDir "Netpetra.Service.exe"),
    (Join-Path $InstallDir "locktier.exe"),
    (Join-Path $InstallDir "locktier-neurald.exe"),
    (Join-Path $InstallDir "LockTier.McpGuard.exe"),
    (Join-Path $InstallDir "membridged.exe"),
    (Join-Path $InstallDir "membridge-mcp.exe"),
    (Join-Path $InstallDir "e_sqlite3.dll"),
    (Join-Path $InstallDir "onnxruntime.dll"),
    (Join-Path $InstallDir "vcruntime140.dll"),
    (Join-Path $InstallDir "vcruntime140_1.dll"),
    (Join-Path $InstallDir "msvcp140.dll"),
    (Join-Path $InstallDir "msvcp140_1.dll"),
    (Join-Path $InstallDir "payload-sha256.json"),
    (Join-Path $InstallDir "install.json")
)
foreach ($f in $installedFiles) { [void]$managedPaths.Add([IO.Path]::GetFullPath($f)) }

foreach ($file in $managedPaths) {
    if (Test-Path -LiteralPath $file) {
        if (Remove-SafeItem -Path $file) {
            Write-Host "Removed: $file"
        }
    }
}

# Only the license files the installer adds; anything else in the folder is left alone.
$licenseDir = Join-Path $InstallDir "licenses"
foreach ($document in "LICENSE", "LICENSE-COMMERCIAL.md", "NOTICE", "AUTHORS.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md",
    "dotnet\DOTNET-LIBRARY-LICENSE.txt", "dotnet\LICENSE.TXT", "dotnet\THIRD-PARTY-NOTICES.TXT") {
    $licenseFile = Join-Path $licenseDir $document
    if (Test-Path -LiteralPath $licenseFile) { [void](Remove-SafeItem -Path $licenseFile) }
}
foreach ($folder in (Join-Path $licenseDir "dotnet"), $licenseDir) {
    if ((Test-Path -LiteralPath $folder) -and -not (Get-ChildItem -LiteralPath $folder -Force)) {
        [void](Remove-SafeItem -Path $folder)
    }
}

$communityDir = Join-Path $InstallDir "community"
$communityFeed = Join-Path $communityDir "feed.json"
if (Test-Path -LiteralPath $communityFeed) {
    if (Remove-SafeItem -Path $communityFeed) {
        Write-Host "Removed: $communityFeed"
    }
}
if ((Test-Path -LiteralPath $communityDir) -and -not (Get-ChildItem -LiteralPath $communityDir -Force)) {
    [void](Remove-SafeItem -Path $communityDir)
}

$legacyInstallDir = Join-Path $env:LOCALAPPDATA "Programs\Netpetra"
foreach ($dir in @($InstallDir, $legacyInstallDir)) {
    if (Test-Path -LiteralPath $dir) {
        $remaining = @(Get-ChildItem -LiteralPath $dir -Force)
        if ($remaining.Count -eq 0) {
            if (Remove-SafeItem -Path $dir) {
                Write-Host "Removed empty directory: $dir"
            }
        }
        else {
            Write-Host "Kept $dir because it still contains files:" -ForegroundColor Yellow
            $remaining | ForEach-Object { Write-Host "  $($_.Name)" }
        }
    }
}

if ($RemoveData) {
    foreach ($dataDir in @((Join-Path $env:LOCALAPPDATA "LockTier"), (Join-Path $env:LOCALAPPDATA "Netpetra"))) {
        foreach ($name in @("locktier.db", "locktier.db-wal", "locktier.db-shm", "netpetra.db", "netpetra.db-wal", "netpetra.db-shm")) {
            $path = Join-Path $dataDir $name
            if (Test-Path -LiteralPath $path) {
                if (Remove-SafeItem -Path $path) {
                    Write-Host "Removed data file: $path"
                }
            }
        }

        if (Test-Path -LiteralPath $dataDir) {
            $remainingData = @(Get-ChildItem -LiteralPath $dataDir -Force)
            if ($remainingData.Count -eq 0) {
                if (Remove-SafeItem -Path $dataDir) {
                    Write-Host "Removed empty data directory: $dataDir"
                }
            }
        }
    }
}
else {
    Write-Host "Local data was kept at $(Join-Path $env:LOCALAPPDATA 'LockTier'). Use -RemoveData to delete it."
}

Write-Host "LockTier portable installation removed." -ForegroundColor Green
