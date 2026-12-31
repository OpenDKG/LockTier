# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Explicitly save, enable or restore Windows DNS settings for Privacy Shield.

.DESCRIPTION
    This is a manual, administrator-only helper. It is never called by LockTier automatically.
    Save first, enable only after the LockTier Privacy Shield resolver is listening on port 53,
    and restore immediately if resolution fails. The saved file contains interface aliases and
    DNS addresses, not query history.

.EXAMPLE
    .\scripts\privacy-shield-dns.ps1 -Action Save

.EXAMPLE
    .\scripts\privacy-shield-dns.ps1 -Action Enable -InterfaceAlias "Ethernet"

.EXAMPLE
    .\scripts\privacy-shield-dns.ps1 -Action Restore
#>
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Save", "Enable", "Restore")]
    [string]$Action = "Save",
    [Parameter(Mandatory = $false)]
    [string]$InterfaceAlias = "",
    [Parameter(Mandatory = $false)]
    [string]$BackupPath = ""
)

$ErrorActionPreference = "Stop"

function Assert-SafeInterfaceAlias {
    param([string]$Alias)
    if ([string]::IsNullOrWhiteSpace($Alias)) {
        throw "InterfaceAlias must not be empty."
    }
    # Allow Unicode/non-English and Wi-Fi Direct ('*') adapter names while rejecting control chars
    # and shell/PowerShell metacharacters.
    if ($Alias.Length -gt 128 -or $Alias -match '[\x00-\x1F\x7F;|&`$<>\"''\\\/\{\}!~\?\[\]]') {
        throw "Invalid InterfaceAlias '$Alias': contains disallowed control or shell characters."
    }
}

function Test-SiteLocalDefaultIpv6Dns {
    param([string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address)) { return $false }
    $withoutZone = ($Address.Trim() -split '%', 2)[0]
    return $withoutZone -match '^fec0:0{0,4}:0{0,4}:ffff:'
}

function Assert-ValidAddressFamily {
    param($Family)
    if ($Family -eq 2 -or "$Family" -ieq "IPv4") {
        return "IPv4"
    }
    if ($Family -eq 23 -or "$Family" -ieq "IPv6") {
        return "IPv6"
    }
    throw "Invalid address family '$Family': expected IPv4 (2) or IPv6 (23)."
}

function Assert-ValidIpAddress {
    param(
        [string]$Address,
        [ValidateSet("", "IPv4", "IPv6")]
        [string]$ExpectedFamily = ""
    )
    if ([string]::IsNullOrWhiteSpace($Address)) {
        throw "DNS server address must not be empty."
    }
    $trimmed = $Address.Trim()
    # Reject shell metacharacters, whitespace, and integer-form IPv4 shorthands; allow numeric IPv6 zone IDs (%<digits>).
    if ($trimmed -ne $Address -or $trimmed.Length -gt 56 -or $trimmed -notmatch '^[0-9a-fA-F:\.]+(%[0-9]{1,10})?$' -or $trimmed -notmatch '[\.:]') {
        throw "Invalid DNS server IP address '$Address'."
    }
    if ($trimmed.Contains('%') -and -not $trimmed.Contains(':')) {
        throw "Invalid DNS server IP address '$Address'."
    }
    [System.Net.IPAddress]$parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($trimmed, [ref]$parsed)) {
        throw "Invalid DNS server IP address '$Address'."
    }
    if ($ExpectedFamily -eq "IPv4" -and $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "DNS server address '$Address' is not a valid IPv4 address."
    }
    if ($ExpectedFamily -eq "IPv6" -and $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        throw "DNS server address '$Address' is not a valid IPv6 address."
    }
    return $parsed.IPAddressToString
}

function Assert-NoReparsePointInPath {
    param([string]$TargetPath)
    $current = [System.IO.Path]::GetFullPath($TargetPath)
    while (-not [string]::IsNullOrEmpty($current)) {
        if ([System.IO.File]::Exists($current) -or [System.IO.Directory]::Exists($current)) {
            $attrs = [System.IO.File]::GetAttributes($current)
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to access path through a symbolic link or junction: $current"
            }
        }
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
}

function Assert-SafeBackupPath {
    param([string]$PathValue)
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "BackupPath must not be empty."
    }
    if ($PathValue.Length -gt 260 -or $PathValue -match '[\x00-\x1F\x7F;|`$<>\"\*\?]') {
        throw "Invalid BackupPath: contains disallowed characters."
    }
    if ($PathValue.StartsWith("\\", [System.StringComparison]::Ordinal)) {
        throw "Invalid BackupPath: UNC and device paths are not permitted."
    }
    if (-not [System.IO.Path]::IsPathRooted($PathValue)) {
        throw "Invalid BackupPath: path must be absolute."
    }
    foreach ($segment in ($PathValue -split '[\\/]')) {
        if ($segment -eq '..') {
            throw "Invalid BackupPath: directory traversal segments are not permitted."
        }
    }
    $fullPath = [System.IO.Path]::GetFullPath($PathValue)
    if (-not $fullPath.EndsWith(".json", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Invalid BackupPath: backup file must use a .json extension."
    }
    Assert-NoReparsePointInPath -TargetPath $fullPath
    return $fullPath
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Privacy Shield DNS changes require an elevated PowerShell window."
}

if (-not $BackupPath) {
    $BackupPath = Join-Path $env:ProgramData "LockTier\privacy-shield-dns-backup.json"
}
$BackupPath = Assert-SafeBackupPath -PathValue $BackupPath

function Get-DnsSnapshot {
    Get-DnsClientServerAddress |
        Where-Object { $_.AddressFamily -in 2, 23 } |
        ForEach-Object {
            [pscustomobject]@{
                interfaceAlias = $_.InterfaceAlias
                interfaceIndex = $_.InterfaceIndex
                addressFamily = [int]$_.AddressFamily
                serverAddresses = @($_.ServerAddresses)
            }
        }
}

switch ($Action) {
    "Save" {
        $directory = Split-Path -Parent $BackupPath
        if ($directory) {
            New-Item -ItemType Directory -Force -Path $directory | Out-Null
            Assert-NoReparsePointInPath -TargetPath $BackupPath
        }

        [pscustomobject]@{
            capturedUtc = [DateTimeOffset]::UtcNow.ToString("O")
            machine = $env:COMPUTERNAME
            interfaces = @(Get-DnsSnapshot)
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $BackupPath -Encoding UTF8
        Write-Host "Saved DNS settings to $BackupPath" -ForegroundColor Green
        break
    }

    "Enable" {
        if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
            throw "No DNS backup exists at $BackupPath. Run -Action Save first."
        }

        if (-not $InterfaceAlias) {
            throw "Pass -InterfaceAlias explicitly. This script does not change every adapter by default."
        }
        Assert-SafeInterfaceAlias -Alias $InterfaceAlias

        $matchingAdapters = @(Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -ieq $InterfaceAlias })
        if ($matchingAdapters.Count -eq 0) {
            throw "Network interface '$InterfaceAlias' was not found."
        }
        $canonicalAlias = $matchingAdapters[0].InterfaceAlias

        $snapshot = Get-Content -LiteralPath $BackupPath -Raw | ConvertFrom-Json
        $v4Fallbacks = @()
        $v6Fallbacks = @()
        foreach ($entry in @($snapshot.interfaces)) {
            if ($entry.interfaceAlias -ine $canonicalAlias) { continue }
            foreach ($addr in @($entry.serverAddresses)) {
                if ([string]::IsNullOrWhiteSpace([string]$addr)) { continue }
                if (Test-SiteLocalDefaultIpv6Dns -Address ([string]$addr)) { continue }
                $validatedIp = Assert-ValidIpAddress -Address ([string]$addr)
                if ($validatedIp -eq "127.0.0.1" -or $validatedIp -eq "::1") { continue }
                if ($validatedIp -match ":") { $v6Fallbacks += $validatedIp } else { $v4Fallbacks += $validatedIp }
            }
        }
        $v4Targets = @("127.0.0.1") + @($v4Fallbacks | Select-Object -Unique)
        $v6Targets = @("::1") + @($v6Fallbacks | Select-Object -Unique)

        $udpListener = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object {
            $_.LocalAddress -in @("127.0.0.1", "::1", "0.0.0.0", "::")
        })
        $tcpListener = @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | Where-Object {
            $_.LocalAddress -in @("127.0.0.1", "::1", "0.0.0.0", "::")
        })
        if ($udpListener.Count -eq 0 -and $tcpListener.Count -eq 0) {
            throw "No local DNS resolver is listening on port 53 (127.0.0.1/::1). Start LockTier Privacy Shield before redirecting DNS."
        }

        $v4Adapter = $matchingAdapters | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -First 1
        if ($null -eq $v4Adapter) {
            throw "Network interface '$canonicalAlias' does not expose an IPv4 DNS client configuration."
        }
        $previousV4 = @($v4Adapter.ServerAddresses)
        $v4Adapter | Set-DnsClientServerAddress -ServerAddresses $v4Targets
        $v6Adapter = $matchingAdapters | Where-Object { $_.AddressFamily -eq 23 } | Select-Object -First 1
        if ($null -ne $v6Adapter) {
            try {
                $v6Adapter | Set-DnsClientServerAddress -ServerAddresses $v6Targets
            }
            catch {
                $v6Error = $_.Exception.Message
                try {
                    if ($previousV4.Count -eq 0) {
                        $v4Adapter | Set-DnsClientServerAddress -ResetServerAddresses
                    }
                    else {
                        $v4Adapter | Set-DnsClientServerAddress -ServerAddresses $previousV4
                    }
                }
                catch {
                    Write-Warning "Failed to roll back IPv4 DNS after IPv6 failure: $($_.Exception.Message)"
                }
                throw "IPv6 loopback DNS could not be set for '$canonicalAlias' (IPv4 rolled back): $v6Error"
            }
        }

        Write-Host "Set '$canonicalAlias' DNS to the Privacy Shield loopback resolver." -ForegroundColor Yellow
        Write-Host "Restore with: $PSCommandPath -Action Restore -BackupPath '$BackupPath'" -ForegroundColor Yellow
        break
    }

    "Restore" {
        if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
            throw "DNS backup not found: $BackupPath"
        }

        $snapshot = Get-Content -LiteralPath $BackupPath -Raw | ConvertFrom-Json
        $allAdapters = @(Get-DnsClientServerAddress)
        foreach ($entry in @($snapshot.interfaces)) {
            if ($null -eq $entry) { continue }
            try {
                Assert-SafeInterfaceAlias -Alias $entry.interfaceAlias
                $family = Assert-ValidAddressFamily -Family $entry.addressFamily
                $familyCode = if ($family -eq "IPv6") { 23 } else { 2 }
                $targetAdapter = $allAdapters |
                    Where-Object { $_.InterfaceAlias -ieq $entry.interfaceAlias -and [int]$_.AddressFamily -eq $familyCode } |
                    Select-Object -First 1
                if ($null -eq $targetAdapter) {
                    Write-Warning "Skipping '$($entry.interfaceAlias)' ($family): interface not present."
                    continue
                }
                $validatedAddresses = @()
                foreach ($addr in @($entry.serverAddresses)) {
                    if ([string]::IsNullOrWhiteSpace([string]$addr)) { continue }
                    if (Test-SiteLocalDefaultIpv6Dns -Address ([string]$addr)) { continue }
                    $validatedAddresses += (Assert-ValidIpAddress -Address ([string]$addr) -ExpectedFamily $family)
                }
                if ($validatedAddresses.Count -eq 0) {
                    $targetAdapter | Set-DnsClientServerAddress -ResetServerAddresses
                }
                else {
                    $targetAdapter | Set-DnsClientServerAddress -ServerAddresses $validatedAddresses
                }
                Write-Host "Restored $($entry.interfaceAlias) ($family)" -ForegroundColor Green
            }
            catch {
                Write-Warning "Could not restore '$($entry.interfaceAlias)': $($_.Exception.Message)"
            }
        }
        break
    }

    default {
        throw "Unsupported action: $Action"
    }
}
