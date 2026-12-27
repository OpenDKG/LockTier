# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [string]$DkgHome = ""
)

$ErrorActionPreference = "Stop"

if ($DkgHome) {
    $env:LOCKTIER_DKG_HOME = $DkgHome
}

$env:LOCKTIER_DKG_LIVE_TEST = "1"
$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
$dotnet = if ($dotnetCmd) { $dotnetCmd.Source } else { Join-Path $env:USERPROFILE ".dotnet\dotnet.exe" }

& $dotnet test "tests/LockTier.Presentation.Tests/LockTier.Presentation.Tests.csproj" `
    -c Release -p:RestoreLockedMode=true `
    --filter "FullyQualifiedName~DkgMemoryLiveIntegrationTests"
