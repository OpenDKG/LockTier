# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Installs LockTier as a per-user portable application.

.DESCRIPTION
    Copies the published LockTier.Desktop.exe and LockTier.Service.exe into
    %LOCALAPPDATA%\Programs\LockTier, writes a small install manifest with their SHA-256 hashes,
    and creates a Start Menu shortcut. No administrator rights, Windows service registration,
    firewall changes or network access are required.

.PARAMETER Source
    Path to LockTier.Desktop.exe. Defaults to the standalone build in artifacts\publish\win-x64.

.PARAMETER ServiceSource
    Path to LockTier.Service.exe. Defaults to artifacts\publish\service.

.PARAMETER InstallDir
    Target directory. Defaults to %LOCALAPPDATA%\Programs\LockTier.

.PARAMETER NoShortcut
    Skip the Start Menu shortcut.

.EXAMPLE
    .\scripts\install-portable.ps1

.EXAMPLE
    .\scripts\install-portable.ps1 -Source D:\Dist\LockTier.Desktop.exe -NoShortcut
#>
param(
    [string]$Source = "",
    [string]$ServiceSource = "",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\LockTier"),
    [switch]$NoShortcut,
    [switch]$RequireSignedRelease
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
                $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
                if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $true }
            }
            $parent = Split-Path -Parent $current
            if (-not $parent -or $parent -eq $current) { break }
            $current = $parent
        }
        return $false
    }
}
$root = Split-Path -Parent $PSScriptRoot

if (Test-ReparsePath $InstallDir) {
    throw "Install location contains a junction or symbolic link: $InstallDir"
}

if (-not $Source) {
    $Source = Join-Path $root "artifacts\publish\win-x64\LockTier.Desktop.exe"
}

if (-not $ServiceSource) {
    $candidate = Join-Path (Split-Path $Source -Parent) "LockTier.Service.exe"
    if (Test-Path $candidate) {
        $ServiceSource = $candidate
    }
    else {
        $ServiceSource = Join-Path $root "artifacts\publish\service\LockTier.Service.exe"
    }
}

if (-not (Test-Path $Source -PathType Leaf)) {
    throw "LockTier.Desktop.exe was not found at '$Source'. Run .\scripts\publish-standalone.ps1 first or pass -Source."
}

$hasService = Test-Path $ServiceSource -PathType Leaf
if (-not $hasService) {
    Write-Warning "LockTier.Service.exe was not found at '$ServiceSource'. Installing the desktop in-process mode only."
}

$legacyProcesses = Get-Process -Name "LockTier.Desktop","LockTier.Service","Netpetra.Desktop","Netpetra.Service","locktier","locktier-neurald","LockTier.McpGuard","membridged","membridge-mcp" -ErrorAction SilentlyContinue
if ($legacyProcesses) {
    throw "LockTier is running. Close it before installing."
}

$sourceItem = Get-Item $Source
$hash = (Get-FileHash $sourceItem.FullName -Algorithm SHA256).Hash
$version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($sourceItem.FullName).ProductVersion
if ([string]::IsNullOrWhiteSpace($version)) {
    $version = "0.0.0"
}

$packageRoot = Split-Path -Parent $sourceItem.FullName
$serviceRoot = if ($hasService) { Split-Path -Parent (Get-Item -LiteralPath $ServiceSource).FullName } else { $null }
$hasDistinctServiceRoot = $hasService -and (-not [string]::IsNullOrWhiteSpace($serviceRoot)) -and
    (-not [string]::Equals(
        [IO.Path]::GetFullPath($serviceRoot).TrimEnd('\', '/'),
        [IO.Path]::GetFullPath($packageRoot).TrimEnd('\', '/'),
        [StringComparison]::OrdinalIgnoreCase))

$dllFiles = @(Get-ChildItem -LiteralPath $packageRoot -Filter "*.dll" -File -ErrorAction SilentlyContinue)
$runtimeConfigFiles = @(Get-ChildItem -LiteralPath $packageRoot -File -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like "*.deps.json" -or $_.Name -like "*.runtimeconfig.json" -or $_.Name -ieq "payload-sha256.json"
})
$serviceDllFiles = @()
$serviceRuntimeConfigFiles = @()
if ($hasDistinctServiceRoot) {
    $existingDllNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $dllFiles) { [void]$existingDllNames.Add($d.Name) }
    $serviceDllFiles = @(Get-ChildItem -LiteralPath $serviceRoot -Filter "*.dll" -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -like "LockTier.Service*" -or -not $existingDllNames.Contains($_.Name)
    })
    $existingCfgNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $runtimeConfigFiles) { [void]$existingCfgNames.Add($c.Name) }
    $serviceRuntimeConfigFiles = @(Get-ChildItem -LiteralPath $serviceRoot -File -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -like "*.deps.json" -or $_.Name -like "*.runtimeconfig.json" -or $_.Name -ieq "payload-sha256.json") -and
        ($_.Name -like "LockTier.Service*" -or -not $existingCfgNames.Contains($_.Name))
    })
}
$companionExes = @()
foreach ($companion in "locktier.exe", "locktier-neurald.exe", "LockTier.McpGuard.exe", "membridged.exe", "membridge-mcp.exe") {
    $companionSrc = Join-Path $packageRoot $companion
    if (Test-Path -LiteralPath $companionSrc -PathType Leaf) {
        $companionExes += (Get-Item -LiteralPath $companionSrc)
    }
}

# Verify ECDSA P-256 release signature and SHA-256 hashes of ALL binaries (Desktop, Service,
# sibling native DLLs, and bundled companion EXEs) BEFORE creating or copying anything into $InstallDir.
$localSums = Join-Path $packageRoot "SHA256SUMS.txt"
$localSig = Join-Path $packageRoot "SHA256SUMS.txt.sig"
if ($RequireSignedRelease -or (Test-Path -LiteralPath $localSig -PathType Leaf)) {
    if (-not (Test-Path -LiteralPath $localSums -PathType Leaf) -or -not (Test-Path -LiteralPath $localSig -PathType Leaf)) {
        throw "Signed release verification requested but SHA256SUMS.txt or SHA256SUMS.txt.sig is missing."
    }
    $spki = [Convert]::FromBase64String('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==')
    if ($spki.Length -ne 91 -or $spki[26] -ne 0x04) { throw "Invalid pinned SPKI key." }
    $blob = New-Object byte[] 72
    $blob[0] = 0x45; $blob[1] = 0x43; $blob[2] = 0x53; $blob[3] = 0x31
    $blob[4] = 32; $blob[5] = 0; $blob[6] = 0; $blob[7] = 0
    [Array]::Copy($spki, 27, $blob, 8, 64)
    $der = [Convert]::FromBase64String((Get-Content -LiteralPath $localSig -Raw).Trim())
    if ($der.Length -lt 8 -or $der[0] -ne 0x30) { throw "Invalid DER ECDSA signature." }
    $seqLen = [int]$der[1]; $pos = 2
    if (($seqLen -band 0x80) -ne 0) {
        $lenBytes = $seqLen -band 0x7F
        if ($lenBytes -lt 1 -or $lenBytes -gt 2 -or ($pos + $lenBytes) -gt $der.Length) { throw "Invalid DER SEQUENCE length." }
        $seqLen = 0
        for ($i = 0; $i -lt $lenBytes; $i++) { $seqLen = ($seqLen -shl 8) -bor $der[$pos + $i] }
        $pos += $lenBytes
    }
    if (($pos + $seqLen) -ne $der.Length) { throw "Invalid DER SEQUENCE total length or trailing bytes." }
    if ($pos + 2 -gt $der.Length -or $der[$pos] -ne 0x02) { throw "Invalid DER signature (missing R)." }
    $rLen = [int]$der[$pos + 1]; $rStart = $pos + 2; $pos = $rStart + $rLen
    if ($rLen -le 0 -or $pos -gt $der.Length -or ($der[$rStart] -band 0x80) -ne 0 -or ($rLen -gt 1 -and $der[$rStart] -eq 0 -and ($der[$rStart + 1] -band 0x80) -eq 0)) { throw "Invalid DER integer (R)." }
    if ($pos + 2 -gt $der.Length -or $der[$pos] -ne 0x02) { throw "Invalid DER signature (missing S)." }
    $sLen = [int]$der[$pos + 1]; $sStart = $pos + 2
    if ($sLen -le 0 -or ($sStart + $sLen) -ne $der.Length -or ($der[$sStart] -band 0x80) -ne 0 -or ($sLen -gt 1 -and $der[$sStart] -eq 0 -and ($der[$sStart + 1] -band 0x80) -eq 0)) { throw "Invalid DER integer (S)." }
    $p1363 = New-Object byte[] 64
    function Copy-Int32($src, $start, $len, $dst, $dstOff) {
        while ($len -gt 0 -and $src[$start] -eq 0) { $start++; $len-- }
        if ($len -gt 32) { throw "DER integer overflow." }
        [Array]::Copy($src, $start, $dst, $dstOff + (32 - $len), $len)
    }
    Copy-Int32 $der $rStart $rLen $p1363 0
    Copy-Int32 $der $sStart $sLen $p1363 32
    $key = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    try {
        $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($key)
        try {
            $ecdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
            if (-not $ecdsa.VerifyData([IO.File]::ReadAllBytes($localSums), $p1363)) {
                throw "ECDSA P-256 signature verification failed for portable SHA256SUMS.txt."
            }
        } finally { $ecdsa.Dispose() }
    } finally { $key.Dispose() }
    $firstLine = (Get-Content -LiteralPath $localSums -TotalCount 1).Trim()
    if ($firstLine -notmatch '^# locktier-release: v[0-9]+\.[0-9]+\.[0-9]+') {
        throw "Portable SHA256SUMS.txt is missing a valid '# locktier-release: vX.Y.Z' header."
    }
    $sumMap = @{}
    foreach ($line in (Get-Content -LiteralPath $localSums)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
            $sumMap[$Matches[2]] = $Matches[1].ToLowerInvariant()
        }
    }

    # Distinguish an archive-level release SHA256SUMS.txt (entries ending in .zip / installer .exe /
    # platform packages) from an inner per-binary portable manifest so running install-portable.ps1
    # from an extracted portable ZIP alongside the release sums file does not fail-closed on missing
    # inner binary entries unless -RequireSignedRelease was explicitly requested.
    $isArchiveLevelSums = ($sumMap.Count -gt 0) -and
        (-not $sumMap.ContainsKey("LockTier.Desktop.exe")) -and
        (@($sumMap.Keys | Where-Object {
            $_ -notmatch '(?i)(\.(zip|tar\.gz|tgz|dmg|pkg|deb|rpm|appimage|msi)$|(?:setup|installer)\.exe$)'
        }).Count -eq 0)

    if (-not ($isArchiveLevelSums -and -not $RequireSignedRelease)) {
        $allBinariesToVerify = @($sourceItem.FullName)
        if ($hasService) { $allBinariesToVerify += $ServiceSource }
        foreach ($dll in $dllFiles) { $allBinariesToVerify += $dll.FullName }
        foreach ($cfg in $runtimeConfigFiles) { $allBinariesToVerify += $cfg.FullName }
        foreach ($sDll in $serviceDllFiles) { $allBinariesToVerify += $sDll.FullName }
        foreach ($sCfg in $serviceRuntimeConfigFiles) { $allBinariesToVerify += $sCfg.FullName }
        foreach ($comp in $companionExes) { $allBinariesToVerify += $comp.FullName }

        foreach ($binPath in $allBinariesToVerify) {
            $binName = [IO.Path]::GetFileName($binPath)
            if (-not $sumMap.ContainsKey($binName)) {
                throw "SHA256SUMS.txt is missing a required checksum entry for ${binName}. Refusing unverified install."
            }
            $actualBinHash = (Get-FileHash -LiteralPath $binPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualBinHash -ne $sumMap[$binName]) {
                throw "SHA-256 mismatch for ${binName}: expected $($sumMap[$binName]), got $actualBinHash."
            }
        }
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$managedFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$target = Join-Path $InstallDir "LockTier.Desktop.exe"
Copy-Item $sourceItem.FullName $target -Force
[void]$managedFiles.Add("LockTier.Desktop.exe")

# Copy required sibling shared-runtime DLLs, deps/runtimeconfig manifests, and bundled companions.
foreach ($dll in $dllFiles) {
    Copy-Item -LiteralPath $dll.FullName -Destination (Join-Path $InstallDir $dll.Name) -Force
    [void]$managedFiles.Add($dll.Name)
}
foreach ($cfg in $runtimeConfigFiles) {
    Copy-Item -LiteralPath $cfg.FullName -Destination (Join-Path $InstallDir $cfg.Name) -Force
    [void]$managedFiles.Add($cfg.Name)
}
foreach ($comp in $companionExes) {
    Copy-Item -LiteralPath $comp.FullName -Destination (Join-Path $InstallDir $comp.Name) -Force
    [void]$managedFiles.Add($comp.Name)
}

$communitySource = Join-Path $packageRoot "community"
$communityDest = Join-Path $InstallDir "community"
if ((Test-Path -LiteralPath (Join-Path $communitySource "feed.json") -PathType Leaf)) {
    if ((Test-ReparsePath $communitySource) -or (Test-ReparsePath $communityDest)) {
        throw "Community folder contains a junction or symbolic link."
    }
    $reparseInCommunity = @(Get-ChildItem -LiteralPath $communitySource -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    })
    if ($reparseInCommunity.Count -gt 0) {
        throw "Community folder contains a symbolic link or junction: $($reparseInCommunity[0].FullName)"
    }
    Copy-Item -LiteralPath $communitySource -Destination $InstallDir -Recurse -Force
}

# Keep the license texts with the installed programs, in one folder of our own.
$licenseTarget = Join-Path $InstallDir "licenses"
foreach ($document in "LICENSE", "LICENSE-COMMERCIAL.md", "NOTICE", "AUTHORS.md", "THIRD_PARTY_NOTICES.md", "SECURITY.md",
    "licenses\dotnet\DOTNET-LIBRARY-LICENSE.txt", "licenses\dotnet\LICENSE.TXT", "licenses\dotnet\THIRD-PARTY-NOTICES.TXT") {
    $from = Join-Path $packageRoot $document
    if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { continue }
    $to = Join-Path $licenseTarget ($document -replace '^licenses\\', '')
    if (Test-ReparsePath (Split-Path -Parent $to)) {
        throw "License folder contains a junction or symbolic link: $to"
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $to) | Out-Null
    Copy-Item -LiteralPath $from -Destination $to -Force
}

$serviceHash = $null
$serviceTarget = Join-Path $InstallDir "LockTier.Service.exe"
if ($hasService) {
    $serviceHash = (Get-FileHash $ServiceSource -Algorithm SHA256).Hash
    Copy-Item $ServiceSource $serviceTarget -Force
    [void]$managedFiles.Add("LockTier.Service.exe")
    foreach ($sDll in $serviceDllFiles) {
        Copy-Item -LiteralPath $sDll.FullName -Destination (Join-Path $InstallDir $sDll.Name) -Force
        [void]$managedFiles.Add($sDll.Name)
    }
    foreach ($sCfg in $serviceRuntimeConfigFiles) {
        Copy-Item -LiteralPath $sCfg.FullName -Destination (Join-Path $InstallDir $sCfg.Name) -Force
        [void]$managedFiles.Add($sCfg.Name)
    }
}

$manifest = [ordered]@{
    product        = "LockTier"
    version        = $version
    sha256         = $hash
    serviceSha256  = $serviceHash
    managedFiles   = @($managedFiles | Sort-Object)
    installedUtc   = (Get-Date).ToUniversalTime().ToString("O")
    source         = $sourceItem.FullName
}
$manifestJson = $manifest | ConvertTo-Json
[System.IO.File]::WriteAllText(
    (Join-Path $InstallDir "install.json"),
    $manifestJson,
    (New-Object System.Text.UTF8Encoding($false)))

if (-not $NoShortcut) {
    $startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
    $shortcutPath = Join-Path $startMenu "LockTier.lnk"
    $legacyShortcutPath = Join-Path $startMenu "Netpetra.lnk"
    if (Test-Path $legacyShortcutPath) {
        Remove-Item -LiteralPath $legacyShortcutPath -Force
    }

    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $target
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.Description = "LockTier - Open-Source Firewall & Security Monitor"
    $shortcut.Save()

    Write-Host "Start Menu shortcut: $shortcutPath"
}

Write-Host "Installed LockTier $version" -ForegroundColor Green
Write-Host "  executable: $target"
Write-Host "  sha256:     $hash"
if ($hasService) {
    Write-Host "  service:    $serviceTarget (run manually; not registered)"
    Write-Host "  service sha256: $serviceHash"
}
# Migrate the legacy executable/shortcut names. User data is handled by the app.
$legacyInstallDir = Join-Path $env:LOCALAPPDATA "Programs\Netpetra"
if ((Test-Path $legacyInstallDir) -and -not (Test-ReparsePath $legacyInstallDir)) {
    foreach ($legacyFile in @("Netpetra.Desktop.exe", "Netpetra.Service.exe", "install.json", "LockTier.Desktop.exe", "LockTier.Service.exe")) {
        $candidate = Join-Path $legacyInstallDir $legacyFile
        if ((Test-Path $candidate) -and -not (Test-ReparsePath $candidate)) { Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue }
    }
    $legacyCommunity = Join-Path $legacyInstallDir "community"
    if ((Test-Path $legacyCommunity) -and -not (Test-ReparsePath $legacyCommunity)) {
        $legacyRemaining = @(Get-ChildItem $legacyCommunity -Force -ErrorAction SilentlyContinue)
        $legacyOnlyFeed = $legacyRemaining.Count -le 1 -and ($legacyRemaining.Count -eq 0 -or $legacyRemaining[0].Name -eq "feed.json")
        if ($legacyOnlyFeed) { Remove-Item -LiteralPath $legacyCommunity -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $remaining = @(Get-ChildItem $legacyInstallDir -Force -ErrorAction SilentlyContinue)
    if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $legacyInstallDir -Force -ErrorAction SilentlyContinue }
}
$legacyRunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Remove-ItemProperty -Path $legacyRunKey -Name "Netpetra" -ErrorAction SilentlyContinue
Write-Host "  data:       $(Join-Path $env:LOCALAPPDATA 'LockTier') (migrated by the app; legacy data is preserved if migration cannot move it)"
Write-Host "No administrator rights, Windows service registration or firewall rule were used."
