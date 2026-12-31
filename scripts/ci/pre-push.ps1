# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [switch]$Linux,
    [switch]$SkipCargo
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $repoRoot

function Resolve-DotNet {
    if (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe") {
        return "$env:USERPROFILE\.dotnet\dotnet.exe"
    }
    return "dotnet"
}

$dotnet = Resolve-DotNet
Write-Host "=== [1/7] Action Pin Verification ===" -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repoRoot\scripts\test-verify-action-pins.ps1"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repoRoot\scripts\verify-action-pins.ps1" -WorkflowDirectory "$repoRoot\.github\workflows"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== [2/7] Locked-Mode Restore ===" -ForegroundColor Cyan
& $dotnet restore LockTier.Portable.slnx --locked-mode
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $dotnet restore LockTier.sln --locked-mode
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== [3/7] Release Build ===" -ForegroundColor Cyan
& $dotnet build LockTier.sln -c Release --no-restore --nologo
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== [4/7] All 16 Test Projects (Zero-Failed / Zero-Skipped TRX Gate) ===" -ForegroundColor Cyan
$resultsDir = Join-Path ([System.IO.Path]::GetTempPath()) ("locktier-prepush-trx-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
try {
    $testProjects = Get-ChildItem -Path "$repoRoot\tests" -Recurse -Filter "*.Tests.csproj" | Sort-Object FullName
    $runList = @($testProjects)
    $uiProj = $testProjects | Where-Object { $_.Name -eq "LockTier.UI.Avalonia.Tests.csproj" } | Select-Object -First 1
    if ($null -ne $uiProj) { $runList += $uiProj }

    $idx = 0
    foreach ($proj in $runList) {
        $idx++
        $trxName = "$($proj.BaseName)-$idx.trx"
        Write-Host "--- Testing $($proj.Name) (run $idx) ---"
        & $dotnet test $proj.FullName -c Release --no-build --no-restore -m:1 --nologo --logger "trx;LogFileName=$trxName" --results-directory $resultsDir
        if ($LASTEXITCODE -ne 0) { throw "dotnet test failed for $($proj.Name) (exit $LASTEXITCODE)" }
        $trxPath = Join-Path $resultsDir $trxName
        if (Test-Path $trxPath) {
            [xml]$xml = Get-Content $trxPath
            $counters = $xml.TestRun.ResultSummary.Counters
            if ([int]$counters.failed -gt 0 -or [int]$counters.notExecuted -gt 0) {
                throw "TRX gate failed for $($proj.Name): failed=$($counters.failed) skipped/notExecuted=$($counters.notExecuted)"
            }
        }
    }
}
finally {
    if (Test-Path $resultsDir) { Remove-Item $resultsDir -Recurse -Force -ErrorAction SilentlyContinue }
}

if (-not $SkipCargo) {
    Write-Host "=== [5/7] Rust locktier-neurald Cargo Tests ===" -ForegroundColor Cyan
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        & cargo test --locked --manifest-path tools/locktier-neurald/Cargo.toml
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Warning "cargo not found on PATH; skipping local Rust tests."
    }
}

Write-Host "=== [6/7] Cross-OS & Flake Static Lint ===" -ForegroundColor Cyan
$changedFiles = @()
$gitDiff = git diff --name-only origin/main..HEAD 2>$null
if ($gitDiff) { $changedFiles += $gitDiff }
$staged = git diff --cached --name-only 2>$null
if ($staged) { $changedFiles += $staged }
$changedFiles = $changedFiles | Sort-Object -Unique | Where-Object { $_ -and (Test-Path $_) }

$lintErrors = @()
foreach ($f in $changedFiles) {
    if ($f -notlike "*.cs") { continue }
    $content = Get-Content -Path $f -Raw
    if ($f -like "tests/*") {
        if (($content -match 'Environment\.SetEnvironmentVariable|SetLocalGuardMode\(') -and ($content -notmatch '\[Collection\(')) {
            $lintErrors += "$f : Mutates env/shared guard mode without xUnit [Collection(...)]"
        }
        if (($content -match 'new\s+HttpListener\s*\(') -and ($f -notlike "*TestLoopbackHelpers.cs")) {
            $lintErrors += "$f : Direct 'new HttpListener()' in tests; use TestLoopbackHelpers"
        }
        if ($content -match 'StandardOutput\.ReadToEnd\(\)\s*;\s*\r?\n\s*[^\r\n]*StandardError\.ReadToEnd\(\)') {
            $lintErrors += "$f : Synchronous StandardOutput.ReadToEnd() followed by StandardError.ReadToEnd() (pipe deadlock risk)"
        }
    }
    if ($f -like "src/*" -and $content -match 'GetFolderPath\s*\(\s*Environment\.SpecialFolder\.') {
        if ($content -notmatch 'IsNullOrWhiteSpace|IsNullOrEmpty') {
            $lintErrors += "$f : Uses Environment.SpecialFolder without empty-string guard"
        }
    }
}

if ($lintErrors.Count -gt 0) {
    Write-Host "Static lint failed:" -ForegroundColor Red
    $lintErrors | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}

if ($Linux) {
    Write-Host "=== [7/7] Linux Portable Verification ===" -ForegroundColor Cyan
    if (Get-Command wsl -ErrorAction SilentlyContinue) {
        $wslPath = (wsl wslpath -a ($repoRoot -replace '\\', '/')).Trim()
        & wsl bash -lc 'cd "$1" && dotnet test LockTier.Portable.slnx -c Release' _ "$wslPath"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } elseif (Get-Command docker -ErrorAction SilentlyContinue) {
        & docker run --rm -v "${repoRoot}:/src" -w /src mcr.microsoft.com/dotnet/sdk:10.0 dotnet test LockTier.Portable.slnx -c Release
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Error "Neither WSL2 nor Docker is available for -Linux check."
        exit 1
    }
}

Write-Host "ALL PRE-PUSH GATES PASSED." -ForegroundColor Green
exit 0
