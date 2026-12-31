# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Downloads, verifies and installs the latest LockTier release for the current user.

.DESCRIPTION
    Fetches the GitHub release asset and SHA256SUMS.txt, verifies the archive, extracts it, runs the
    portable installer and optionally launches LockTier. No administrator rights, service
    registration or firewall change is performed.

.PARAMETER Version
    Release tag without the leading v (for example 0.4.0). Defaults to the latest release.

.PARAMETER InstallDir
    Target directory. Defaults to %LOCALAPPDATA%\Programs\LockTier.

.PARAMETER NoLaunch
    Install without starting the desktop.

.PARAMETER Repository
    GitHub repository to install from, as owner/name. Defaults to the public OpenDKG/LockTier.

.PARAMETER Token
    Optional GitHub token for a private repository. When omitted for a private repository, the
    installer reads LOCKTIER_GITHUB_TOKEN, NETPETRA_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN. Tokens are
    never sent to the public OpenDKG/LockTier endpoints unless you pass -Token explicitly. Never pass a
    token on a shared command line.

.PARAMETER PublicRelease
    Download from the OpenDKG public releases without using GitHub credentials. Kept for backwards
    compatibility; it forces the repository to OpenDKG/LockTier and ignores any token.

.EXAMPLE
    irm https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1 | iex

.EXAMPLE
    .\install-from-github.ps1 -Version 0.4.0 -NoLaunch

.EXAMPLE
    # Private upstream repository: reuse an authenticated GitHub CLI session.
    $env:LOCKTIER_GITHUB_TOKEN = gh auth token
    .\install-from-github.ps1 -Repository OpenDKG/LockTier
#>
param(
    [ValidatePattern('^$|^latest$|^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$')]
    [string]$Version = "",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\LockTier"),
    [ValidateSet('', 'full', 'partial', 'slim', 'ai-only', 'ai-devsecops', 'enterprise')]
    [string]$Profile = "",
    [switch]$NoLaunch,
    [string]$Token = "",
    [switch]$PublicRelease,
    [Alias('Repo')]
    [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')]
    [string]$Repository = "OpenDKG/LockTier"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Expand-ZipSafely {
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][string]$DestinationDir
    )
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $fullDest = [IO.Path]::GetFullPath($DestinationDir)
    if (-not $fullDest.EndsWith([IO.Path]::DirectorySeparatorChar)) {
        $fullDest += [IO.Path]::DirectorySeparatorChar
    }
    $archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            $destPath = [IO.Path]::GetFullPath((Join-Path $fullDest $entry.FullName))
            if (-not $destPath.StartsWith($fullDest, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Zip entry escapes destination directory: $($entry.FullName)"
            }
            if ([string]::IsNullOrEmpty($entry.Name) -or $entry.FullName.EndsWith("/") -or $entry.FullName.EndsWith("\")) {
                New-Item -ItemType Directory -Force -Path $destPath | Out-Null
            }
            else {
                $parentDir = [IO.Path]::GetDirectoryName($destPath)
                if ($parentDir) {
                    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
                }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destPath, $true)
            }
        }
    }
    finally {
        $archive.Dispose()
    }
}
$repo = if ($PublicRelease) { "OpenDKG/LockTier" } else { $Repository }
$isPublicRepository = $repo -eq "OpenDKG/LockTier"
$headers = @{
    "User-Agent" = "LockTier-Installer"
    "Accept" = "application/vnd.github+json"
}

$tokenValue = if ($PublicRelease -or ($isPublicRepository -and -not $PSBoundParameters.ContainsKey("Token"))) {
    # Never forward ambient credentials to the public repository's endpoints.
    ""
}
elseif (-not [string]::IsNullOrWhiteSpace($Token)) {
    $Token
}
elseif (-not [string]::IsNullOrWhiteSpace($env:LOCKTIER_GITHUB_TOKEN)) {
    $env:LOCKTIER_GITHUB_TOKEN
}
elseif (-not [string]::IsNullOrWhiteSpace($env:NETPETRA_GITHUB_TOKEN)) {
    $env:NETPETRA_GITHUB_TOKEN
}
elseif (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
    $env:GH_TOKEN
}
else {
    $env:GITHUB_TOKEN
}

$usingToken = -not [string]::IsNullOrWhiteSpace($tokenValue)
if ($usingToken) {
    $headers["Authorization"] = "Bearer $tokenValue"
}

$pinnedTag = $null
$releaseUri = if ($Version -and $Version -ne "latest") {
    $pinnedTag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    "https://api.github.com/repos/$repo/releases/tags/$pinnedTag"
}
else {
    "https://api.github.com/repos/$repo/releases/latest"
}

Write-Host "Reading LockTier release metadata..." -ForegroundColor Cyan
try {
    $release = Invoke-RestMethod -Uri $releaseUri -Headers $headers
}
catch {
    if ($PublicRelease -or $isPublicRepository) {
        throw "Could not read the public OpenDKG release metadata. $($_.Exception.Message)"
    }
    throw "Could not read release metadata. If the repository is private, set LOCKTIER_GITHUB_TOKEN (for example: `$env:LOCKTIER_GITHUB_TOKEN = gh auth token). $($_.Exception.Message)"
}

if ($pinnedTag -and ([string]$release.tag_name -ne $pinnedTag)) {
    throw "Release tag mismatch: requested $pinnedTag, but API returned '$($release.tag_name)'."
}

$zipAsset = $release.assets | Where-Object { $_.name -like "LockTier-*-win-x64.zip" } | Select-Object -First 1
if (-not $zipAsset) {
    # Deprecated compatibility bridge for legacy Netpetra releases (scheduled for removal in v1.6.0).
    $zipAsset = $release.assets | Where-Object { $_.name -like "Netpetra-*-win-x64.zip" } | Select-Object -First 1
    if ($zipAsset) {
        Write-Warning "Using the legacy Netpetra archive from this release (deprecated; removal scheduled for v1.6.0). A newer LockTier-named release is preferred."
    }
}

function Assert-NotReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    $current = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
            if ($item -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw "Refusing to operate through a symbolic link or NTFS junction: $current"
            }
        }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $current) { break }
        $current = $parent
    }
}

function Test-SemVerLessThan {
    param(
        [Parameter(Mandatory)][string]$Candidate,
        [Parameter(Mandatory)][string]$Installed
    )
    $a = (($Candidate -replace '^v', '') -split '[-+]')[0]
    $b = (($Installed -replace '^v', '') -split '[-+]')[0]
    $pa = $a -split '\.'
    $pb = $b -split '\.'
    for ($i = 0; $i -lt 3; $i++) {
        $va = if ($i -lt $pa.Length) { [int]$pa[$i] } else { 0 }
        $vb = if ($i -lt $pb.Length) { [int]$pb[$i] } else { 0 }
        if ($va -ne $vb) { return ($va -lt $vb) }
    }
    return $false
}

function Test-LockTierReleaseSignature {
    param(
        [Parameter(Mandatory)][string]$SumsPath,
        [Parameter(Mandatory)][string]$SigPath,
        [Parameter(Mandatory)][string]$ExpectedTag
    )
    $spki = [Convert]::FromBase64String('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==')
    if ($spki.Length -ne 91 -or $spki[26] -ne 0x04) { throw 'Invalid pinned SPKI key.' }
    $blob = New-Object byte[] 72
    $blob[0] = 0x45; $blob[1] = 0x43; $blob[2] = 0x53; $blob[3] = 0x31
    $blob[4] = 32; $blob[5] = 0; $blob[6] = 0; $blob[7] = 0
    [Array]::Copy($spki, 27, $blob, 8, 64)

    $der = [Convert]::FromBase64String((Get-Content -LiteralPath $SigPath -Raw).Trim())
    if ($der.Length -lt 8 -or $der[0] -ne 0x30) { throw 'Invalid DER ECDSA signature.' }
    $seqLen = [int]$der[1]; $pos = 2
    if (($seqLen -band 0x80) -ne 0) {
        $lenBytes = $seqLen -band 0x7F
        if ($lenBytes -lt 1 -or $lenBytes -gt 2 -or ($pos + $lenBytes) -gt $der.Length) { throw 'Invalid DER SEQUENCE length.' }
        $seqLen = 0
        for ($i = 0; $i -lt $lenBytes; $i++) { $seqLen = ($seqLen -shl 8) -bor $der[$pos + $i] }
        $pos += $lenBytes
    }
    if (($pos + $seqLen) -ne $der.Length) { throw 'Invalid DER SEQUENCE total length or trailing bytes.' }
    if ($pos + 2 -gt $der.Length -or $der[$pos] -ne 0x02) { throw 'Invalid DER signature (missing R).' }
    $rLen = [int]$der[$pos + 1]; $rStart = $pos + 2; $pos = $rStart + $rLen
    if ($rLen -le 0 -or $pos -gt $der.Length -or ($der[$rStart] -band 0x80) -ne 0 -or ($rLen -gt 1 -and $der[$rStart] -eq 0 -and ($der[$rStart + 1] -band 0x80) -eq 0)) { throw 'Invalid DER integer (R).' }
    if ($pos + 2 -gt $der.Length -or $der[$pos] -ne 0x02) { throw 'Invalid DER signature (missing S).' }
    $sLen = [int]$der[$pos + 1]; $sStart = $pos + 2
    if ($sLen -le 0 -or ($sStart + $sLen) -ne $der.Length -or ($der[$sStart] -band 0x80) -ne 0 -or ($sLen -gt 1 -and $der[$sStart] -eq 0 -and ($der[$sStart + 1] -band 0x80) -eq 0)) { throw 'Invalid DER integer (S).' }
    $p1363 = New-Object byte[] 64
    function Copy-Int32($src, $start, $len, $dst, $dstOff) {
        while ($len -gt 0 -and $src[$start] -eq 0) { $start++; $len-- }
        if ($len -gt 32) { throw 'DER integer overflow.' }
        [Array]::Copy($src, $start, $dst, $dstOff + (32 - $len), $len)
    }
    Copy-Int32 $der $rStart $rLen $p1363 0
    Copy-Int32 $der $sStart $sLen $p1363 32

    $data = [IO.File]::ReadAllBytes($SumsPath)
    $key = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    try {
        $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($key)
        try {
            $ecdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
            if (-not $ecdsa.VerifyData($data, $p1363)) {
                throw 'ECDSA P-256 signature verification failed for SHA256SUMS.txt.'
            }
        } finally { $ecdsa.Dispose() }
    } finally { $key.Dispose() }

    $allLines = Get-Content -LiteralPath $SumsPath
    $headerMatches = @($allLines | ForEach-Object {
        $t = $_.Trim("`r", ' ', "`t")
        if ($t -match '^#\s*locktier-release:\s*(\S+)$') { $Matches[1] }
    } | Where-Object { $_ })
    if ($headerMatches.Count -eq 0) {
        throw "Signed SHA256SUMS.txt is missing the required '# locktier-release: $ExpectedTag' header."
    }
    if ($headerMatches.Count -gt 1) {
        throw "Signed SHA256SUMS.txt contains duplicate '# locktier-release:' headers ($($headerMatches.Count)). Refusing install."
    }
    if ($headerMatches[0] -ne $ExpectedTag) {
        throw "Release tag binding mismatch: expected '# locktier-release: $ExpectedTag', got '# locktier-release: $($headerMatches[0])'."
    }
}

Assert-NotReparsePoint -Path $InstallDir
Write-Host "Note: install-from-github.ps1 installs the Portable / User-only build under $InstallDir (no privileged LockTier.Service elevation or Layer 12 OS Hardening). For full WFP Firewall + Layer 12 protection in C:\Program Files\LockTier, run LockTier-Setup.exe." -ForegroundColor Yellow

$sumAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
$sigAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt.sig" } | Select-Object -First 1
if (-not $zipAsset -or -not $sumAsset -or -not $sigAsset) {
    throw "The release does not contain a LockTier archive, SHA256SUMS.txt, and SHA256SUMS.txt.sig. Refusing unverified install."
}

$temp = Join-Path $env:TEMP ("locktier-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $temp | Out-Null

try {
    if ([IO.Path]::GetFileName($zipAsset.name) -ne $zipAsset.name) {
        throw "The release archive name is not a plain file name: $($zipAsset.name)"
    }

    $zipPath = Join-Path $temp $zipAsset.name
    $sumPath = Join-Path $temp "SHA256SUMS.txt"
    $sigPath = Join-Path $temp "SHA256SUMS.txt.sig"

    $assetHeaders = $headers.Clone()
    if ($usingToken) {
        # Private release assets are downloaded through the API asset URL.
        $assetHeaders["Accept"] = "application/octet-stream"
    }

    $zipUri = if ($usingToken) { $zipAsset.url } else { $zipAsset.browser_download_url }
    $sumUri = if ($usingToken) { $sumAsset.url } else { $sumAsset.browser_download_url }
    $sigUri = if ($usingToken) { $sigAsset.url } else { $sigAsset.browser_download_url }

    # Step 1: Download & verify ECDSA-signed SHA256SUMS.txt BEFORE downloading the binary archive.
    Write-Host "Fetching and verifying SHA256SUMS.txt and SHA256SUMS.txt.sig..." -ForegroundColor Cyan
    Invoke-WebRequest -UseBasicParsing -Uri $sumUri -Headers $assetHeaders -OutFile $sumPath
    Invoke-WebRequest -UseBasicParsing -Uri $sigUri -Headers $assetHeaders -OutFile $sigPath

    $expectedTag = if ($pinnedTag) { $pinnedTag } else { [string]$release.tag_name }
    Test-LockTierReleaseSignature -SumsPath $sumPath -SigPath $sigPath -ExpectedTag $expectedTag
    Write-Host "ECDSA P-256 release signature and single tag binding ($expectedTag) verified." -ForegroundColor Green

    # Step 2: Anti-downgrade check when 'latest' (no explicit -Version) is requested.
    if ([string]::IsNullOrWhiteSpace($pinnedTag)) {
        $existingDesktop = Join-Path $InstallDir "LockTier.Desktop.exe"
        if (Test-Path -LiteralPath $existingDesktop) {
            Assert-NotReparsePoint -Path $existingDesktop
            $existingVer = (Get-Item -LiteralPath $existingDesktop).VersionInfo.ProductVersion
            if ($existingVer -and ($existingVer -match '([0-9]+\.[0-9]+\.[0-9]+)')) {
                if (Test-SemVerLessThan -Candidate $expectedTag -Installed $Matches[1]) {
                    throw "Refusing downgrade under 'latest': installed LockTier is v$($Matches[1]), server offered $expectedTag. Pass -Version $expectedTag explicitly to downgrade."
                }
            }
        }
    }

    # Match the whole line so a shorter asset name cannot match inside a longer one.
    $sumPattern = "^\s*([0-9a-fA-F]{64})\s+\*?" + [regex]::Escape($zipAsset.name) + "\s*$"
    $sumMatch = Get-Content $sumPath | ForEach-Object { [regex]::Match($_, $sumPattern) } |
        Where-Object { $_.Success } | Select-Object -First 1
    if (-not $sumMatch) {
        throw "SHA256SUMS.txt does not contain a valid entry for $($zipAsset.name)."
    }

    # Step 3: Only now download and hash-verify the binary archive.
    Write-Host "Downloading $($zipAsset.name)..." -ForegroundColor Cyan
    Invoke-WebRequest -UseBasicParsing -Uri $zipUri -Headers $assetHeaders -OutFile $zipPath

    $expected = $sumMatch.Groups[1].Value.ToUpperInvariant()
    $actual = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "Checksum mismatch. Expected $expected, got $actual."
    }

    Write-Host "Checksum verified." -ForegroundColor Green
    Assert-NotReparsePoint -Path $InstallDir
    $extractDir = Join-Path $temp "payload"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Expand-ZipSafely -ZipPath $zipPath -DestinationDir $extractDir

    $desktop = Join-Path $extractDir "LockTier.Desktop.exe"
    $installer = Join-Path $extractDir "install-portable.ps1"
    if (-not (Test-Path $desktop) -or -not (Test-Path $installer)) {
        throw "The archive is incomplete."
    }

    & $installer -Source $desktop -InstallDir $InstallDir

    if (-not [string]::IsNullOrWhiteSpace($Profile)) {
        $normProfile = $Profile.Trim().ToLowerInvariant()
        if ($normProfile -eq "ai-devsecops") {
            $normProfile = "ai-only"
        }
        $profileDir = Join-Path $env:LOCALAPPDATA "LockTier"
        Assert-NotReparsePoint -Path $profileDir
        New-Item -ItemType Directory -Force -Path $profileDir | Out-Null
        $profilePath = Join-Path $profileDir "install-profile.json"
        Assert-NotReparsePoint -Path $profilePath
        $profileJson = [ordered]@{
            schemaVersion = 1
            profile = $normProfile
            appliedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            firewallShieldEnabled = ($normProfile -ne "ai-only")
            privacyShieldEnabled = ($normProfile -ne "ai-only")
            agentHooksInstalled = ($normProfile -in @("full", "ai-only", "enterprise"))
            neuralEnabled = $true
            enterpriseProvisioned = ($normProfile -eq "enterprise")
        } | ConvertTo-Json -Depth 3
        [System.IO.File]::WriteAllText($profilePath, $profileJson, [System.Text.UTF8Encoding]::new($false))
        Write-Host "Recorded install profile: $normProfile" -ForegroundColor Green
    }

    if (-not $NoLaunch) {
        $installed = Join-Path $InstallDir "LockTier.Desktop.exe"
        Start-Process -FilePath $installed
        Write-Host "Started LockTier." -ForegroundColor Green
    }
}
finally {
    Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
}
