# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [ValidatePattern('^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$')]
    [string]$Repo = 'OpenDKG/LockTier',
    [ValidatePattern('^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?)$')]
    [string]$Version = 'latest',
    [ValidateSet('standard', 'ai-only', 'ai-devsecops', 'web3', 'web3-shield')]
    [string]$Profile = 'standard',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'LockTier\bin')
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

$pinnedTag = $null
$apiUrl = if ($Version -eq 'latest') {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $pinnedTag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
    "https://api.github.com/repos/$Repo/releases/tags/$pinnedTag"
}

Write-Host "[LockTier CLI] Fetching release metadata from $Repo ($Version)..." -ForegroundColor Cyan
$headers = @{ 'User-Agent' = 'LockTier-CLI-Installer/2.0' }
$release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
if ($pinnedTag -and ([string]$release.tag_name -ne $pinnedTag)) {
    throw "Release tag mismatch: requested $pinnedTag, but API returned '$($release.tag_name)'."
}
$asset = $release.assets | Where-Object { $_.name -eq 'locktier-cli-win-x64.zip' } | Select-Object -First 1
if (-not $asset) {
    throw "Release $($release.tag_name) does not contain locktier-cli-win-x64.zip."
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

$sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
$sigAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt.sig' } | Select-Object -First 1
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("locktier-cli-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    if (-not $sumsAsset -or -not $sigAsset) {
        throw "Release $($release.tag_name) is missing SHA256SUMS.txt or SHA256SUMS.txt.sig. Refusing unverified install."
    }

    # Step 1: Download & verify ECDSA-signed SHA256SUMS.txt BEFORE downloading the binary archive.
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
    $sigPath = Join-Path $tmpDir 'SHA256SUMS.txt.sig'
    Invoke-WebRequest -Uri $sumsAsset.browser_download_url -OutFile $sumsPath -Headers $headers -UseBasicParsing
    Invoke-WebRequest -Uri $sigAsset.browser_download_url -OutFile $sigPath -Headers $headers -UseBasicParsing
    $expectedTag = if ($pinnedTag) { $pinnedTag } else { [string]$release.tag_name }
    Test-LockTierReleaseSignature -SumsPath $sumsPath -SigPath $sigPath -ExpectedTag $expectedTag
    Write-Host "[LockTier CLI] ECDSA P-256 release signature and single tag binding ($expectedTag) verified." -ForegroundColor Green

    # Step 2: Anti-downgrade check when 'latest' is requested against an existing locktier.exe.
    if ($Version -eq 'latest') {
        $existingExe = Join-Path $InstallDir 'locktier.exe'
        if (Test-Path -LiteralPath $existingExe) {
            Assert-NotReparsePoint -Path $existingExe
            $existingOut = (& $existingExe --version 2>$null | Out-String)
            if ($existingOut -match '([0-9]+\.[0-9]+\.[0-9]+)') {
                $installedVer = $Matches[1]
                if (Test-SemVerLessThan -Candidate ([string]$release.tag_name) -Installed $installedVer) {
                    throw "Refusing downgrade under 'latest': installed locktier is v$installedVer, server offered $($release.tag_name). Pass -Version $($release.tag_name) explicitly to downgrade."
                }
            }
        }
    }

    $expectedLine = Get-Content $sumsPath |
        ForEach-Object { $_.Trim("`r", ' ', "`t") } |
        Where-Object { $_ -match '^[0-9a-fA-F]{64}\s+\*?locktier-cli-win-x64\.zip$' } |
        Select-Object -First 1
    if (-not $expectedLine) {
        throw "SHA256SUMS.txt does not contain a checksum entry for $($asset.name). Refusing unverified install."
    }

    # Step 3: Only now download and hash-verify the binary archive.
    $zipPath = Join-Path $tmpDir $asset.name
    Write-Host "[LockTier CLI] Downloading $($asset.name) ($($release.tag_name))..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -Headers $headers -UseBasicParsing

    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ine $expectedHash) {
        throw "SHA-256 mismatch for $($asset.name): expected $expectedHash, got $actualHash"
    }
    Write-Host "[LockTier CLI] SHA-256 verified ($actualHash)." -ForegroundColor Green

    Assert-NotReparsePoint -Path $InstallDir
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $fullInstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            $destPath = [System.IO.Path]::GetFullPath((Join-Path $InstallDir $entry.FullName))
            if (-not $destPath.StartsWith($fullInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refused Zip-Slip archive entry outside install directory: $($entry.FullName)"
            }
            $destParent = Split-Path -Parent $destPath
            if ($destParent -and -not (Test-Path -LiteralPath $destParent)) {
                New-Item -ItemType Directory -Force -Path $destParent | Out-Null
            }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destPath, $true)
        }
    }
    finally {
        $archive.Dispose()
    }

    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if (-not $envKey) {
        $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    }
    try {
        $hasPathValue = $envKey.GetValueNames() -contains 'Path'
        $valueKind = if ($hasPathValue) {
            $envKey.GetValueKind('Path')
        } else {
            [Microsoft.Win32.RegistryValueKind]::ExpandString
        }
        $userPath = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $entries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        $normalizedInstallDir = $InstallDir.TrimEnd('\')
        $alreadyPresent = $entries | Where-Object {
            $_.TrimEnd('\') -ieq $normalizedInstallDir -or
            [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $normalizedInstallDir
        }
        if (-not $alreadyPresent) {
            $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
            $envKey.SetValue('Path', $newPath, $valueKind)
            $env:Path = "$env:Path;$InstallDir"
            try {
                if (-not ('LockTier.NativeMethods' -as [type])) {
                    Add-Type -Namespace 'LockTier' -Name 'NativeMethods' -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd,
    uint Msg,
    UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out UIntPtr lpdwResult);
'@
                }
                $result = [UIntPtr]::Zero
                [void][LockTier.NativeMethods]::SendMessageTimeout(
                    [IntPtr]0xffff,
                    0x001A,
                    [UIntPtr]::Zero,
                    'Environment',
                    0x0002,
                    5000,
                    [ref]$result)
            }
            catch {
                # Non-fatal if desktop window broadcast is unavailable.
            }
            Write-Host "[LockTier CLI] Added $InstallDir to your User PATH." -ForegroundColor Green
        }
    }
    finally {
        $envKey.Dispose()
    }

    $exePath = Join-Path $InstallDir 'locktier.exe'
    Write-Host "[LockTier CLI] Installed to $exePath (profile=$Profile)" -ForegroundColor Green
    & $exePath version

    $profileDir = Join-Path $env:LOCALAPPDATA 'LockTier'
    Assert-NotReparsePoint -Path $profileDir
    New-Item -ItemType Directory -Force -Path $profileDir | Out-Null
    $profilePath = Join-Path $profileDir 'install-profile.json'
    Assert-NotReparsePoint -Path $profilePath
    $normProfile = if ($Profile -in @('ai-only', 'ai-devsecops')) { 'ai-only' } elseif ($Profile -in @('web3', 'web3-shield')) { 'web3-shield' } else { 'standard' }
    $hooksEnabled = ($normProfile -in @('ai-only', 'web3-shield'))
    $profileJson = [ordered]@{
        schemaVersion = 1
        profile = $normProfile
        appliedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        firewallShieldEnabled = $false
        privacyShieldEnabled = $false
        agentHooksInstalled = $hooksEnabled
        neuralEnabled = $hooksEnabled
        enterpriseProvisioned = $false
    } | ConvertTo-Json -Depth 3
    [System.IO.File]::WriteAllText($profilePath, $profileJson, [System.Text.UTF8Encoding]::new($false))

    if ($normProfile -eq 'ai-only') {
        Write-Host "[LockTier AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)." -ForegroundColor Cyan
        Write-Host "Next steps: locktier scan-org .  |  locktier vault list  |  locktier gateway --redact --pii-dlp" -ForegroundColor Cyan
    } elseif ($normProfile -eq 'web3-shield') {
        Write-Host "[LockTier Web3 Shield] Endpoint & Vault CLI profile ready." -ForegroundColor Cyan
        Write-Host "Next steps: locktier clipboard-check  |  locktier harden  |  locktier vault list" -ForegroundColor Cyan
    } else {
        Write-Host "Run 'locktier --help' to get started (open a new terminal if 'locktier' is not yet in PATH)." -ForegroundColor Cyan
    }
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}
