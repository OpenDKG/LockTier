<#
.SYNOPSIS
    Starts the LockTier desktop shell.

.DESCRIPTION
    Without parameters: runs the latest source with `dotnet run` (requires the .NET SDK).
    -Standalone: starts the published single-file EXE (no SDK needed); publishes it first if missing.

.EXAMPLE
    .\scripts\run-local.ps1

.EXAMPLE
    .\scripts\run-local.ps1 -Standalone
#>
param(
    [switch]$Standalone
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "artifacts\publish\win-x64\LockTier.Desktop.exe"

if ($Standalone) {
    if (-not (Test-Path $exe)) {
        & (Join-Path $PSScriptRoot "publish-standalone.ps1")
    }

    Start-Process -FilePath $exe
    Write-Host "Started: $exe" -ForegroundColor Green
    return
}

$dotnet = Resolve-Dotnet -NotFoundMessage "dotnet CLI not found on PATH. Install the .NET 10 SDK (global.json) or use -Standalone."

& $dotnet run --project (Join-Path $root "src\LockTier.Desktop.Avalonia.Windows\LockTier.Desktop.Avalonia.Windows.csproj") -c Release
