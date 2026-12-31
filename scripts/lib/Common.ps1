# SPDX-License-Identifier: GPL-3.0-or-later
# Shared PowerShell helpers for LockTier build, run, and portable install scripts.
# Must stay compatible with Windows PowerShell 5.1.

function Resolve-Dotnet {
    param(
        [string]$NotFoundMessage = "dotnet CLI not found. Install the .NET 10 SDK."
    )

    $dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
    if ($dotnet) {
        $sdks = & $dotnet --list-sdks 2>$null
        if (-not $sdks) { $dotnet = $null }
    }

    if (-not $dotnet) {
        foreach ($candidate in @(
            (Join-Path $env:USERPROFILE ".dotnet-sdk\dotnet.exe"),
            (Join-Path $env:USERPROFILE ".dotnet\dotnet.exe")
        )) {
            if (Test-Path $candidate) { $dotnet = $candidate; break }
        }
    }

    if (-not $dotnet) { throw $NotFoundMessage }
    return $dotnet
}

function Test-ReparsePath {
    param([string]$Path)

    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            try {
                $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                if ($null -eq $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    return $true
                }
            }
            catch {
                # Fail closed on broken/inaccessible reparse points.
                return $true
            }
        }

        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) {
            break
        }

        $current = $parent
    }

    return $false
}
