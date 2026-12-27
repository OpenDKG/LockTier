// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using LockTier.Infrastructure.Windows.Dns;

namespace LockTier.Desktop.Avalonia.Windows;

/// <summary>
/// Explicit UAC-gated adapter DNS helper. LockTier never elevates itself or changes DNS silently;
/// the user confirms the Windows elevation prompt for each action. The adapter keeps its previous
/// DNS servers behind the resolver, so a stopped or hung resolver cannot take the network down.
/// </summary>
internal static class PrivacyShieldDnsHelper
{
    public static string MachineBackupPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier",
        "privacy-shield-dns-backup.json");

    public static string BackupPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LockTier",
        "privacy-shield-dns-backup.json");

    public static async Task<int> EnableAsync(
        string interfaceAlias,
        string resolverAddress,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(interfaceAlias);
        ArgumentException.ThrowIfNullOrWhiteSpace(resolverAddress);

        var alias = Escape(interfaceAlias);
        var machineBackup = Escape(MachineBackupPath);
        var planner = BuildAddressPlan(interfaceAlias, resolverAddress);
        var setV4 = BuildSetLine(planner.IPv4);
        var setV6 = BuildSetLine(planner.IPv6);

        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $machine = '{{machineBackup}}'
            $alias = '{{alias}}'
            $machineDir = Split-Path -Parent $machine
            if (Test-Path -LiteralPath $machineDir) {
              $dirItem = Get-Item -LiteralPath $machineDir -Force
              if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to write DNS backup into reparse point '$machineDir'."
              }
            } else {
              New-Item -ItemType Directory -Force -Path $machineDir | Out-Null
            }
            if (Test-Path -LiteralPath $machine) {
              $fileItem = Get-Item -LiteralPath $machine -Force
              if ($fileItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to use reparse point DNS backup '$machine'."
              }
            } else {
              $entries = @(Get-DnsClientServerAddress | Where-Object { $_.AddressFamily -in 2,23 } | ForEach-Object {
                [pscustomobject]@{
                  interfaceAlias = $_.InterfaceAlias
                  interfaceIndex = $_.InterfaceIndex
                  addressFamily = [int]$_.AddressFamily
                  serverAddresses = @($_.ServerAddresses)
                }
              })
              [pscustomobject]@{
                capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
                machine = $env:COMPUTERNAME
                interfaces = $entries
              } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $machine -Encoding UTF8
            }
            {{setV4}}{{setV6}}
            Write-Host "DNS for '$alias' now points at the Privacy Shield loopback resolver."
            """;

        return await RunElevatedAsync(script, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<int> RestoreAsync(CancellationToken cancellationToken)
    {
        var machineBackup = Escape(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "LockTier",
            "privacy-shield-dns-backup.json"));

        var script = $$"""
            $ErrorActionPreference = 'Stop'
            # Restore from the machine-wide snapshot written by the elevated helper when present
            # and owned by SYSTEM/Administrators. If no valid backup exists (or any adapter still
            # points at loopback), fall back to resetting active adapters to automatic DHCP DNS
            # so the user can always recover internet connectivity in one click.
            $backup = '{{machineBackup}}'
            $restoredFromBackup = $false
            if (Test-Path -LiteralPath $backup) {
              $item = Get-Item -LiteralPath $backup -Force
              $isReparse = [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
              $ownerSid = $null
              try {
                $ownerSid = (New-Object System.Security.Principal.NTAccount((Get-Acl -LiteralPath $backup).Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
              } catch {
                $ownerSid = $null
              }
              if ((-not $isReparse) -and ($ownerSid -in @('S-1-5-18', 'S-1-5-32-544'))) {
                $snapshot = Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
                foreach ($entry in @($snapshot.interfaces)) {
                  $alias = [string]$entry.interfaceAlias
                  if (-not (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue)) {
                    continue
                  }
                  $clean = @()
                  foreach ($address in @($entry.serverAddresses)) {
                    $parsed = $null
                    $text = [string]$address
                    if ([System.Net.IPAddress]::TryParse($text, [ref]$parsed) -and $text -notin @('127.0.0.1', '::1')) {
                      $clean += $text
                    }
                  }
                  if ($clean.Count -eq 0) {
                    Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses
                  } else {
                    Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses $clean
                  }
                }
                $restoredFromBackup = $true
              }
            }

            # Safety pass: reset any adapter still pointing at loopback (127.0.0.1 / ::1), or if
            # no backup existed, reset every Up network adapter back to automatic DHCP DNS.
            $loopbackAdapters = @(Get-DnsClientServerAddress | Where-Object {
              $_.AddressFamily -in 2,23 -and ($_.ServerAddresses -contains '127.0.0.1' -or $_.ServerAddresses -contains '::1')
            } | Select-Object -ExpandProperty InterfaceIndex -Unique)

            if ($loopbackAdapters.Count -gt 0) {
              foreach ($idx in $loopbackAdapters) {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue
              }
            } elseif (-not $restoredFromBackup) {
              $upAdapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex -Unique)
              foreach ($idx in $upAdapters) {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue
              }
            }

            Clear-DnsClientCache -ErrorAction SilentlyContinue
            Write-Host 'Adapter DNS settings restored to automatic/saved defaults.'
            """;

        return await RunElevatedAsync(script, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Resolver first, the adapter's earlier servers behind it. Only a family that has a real
    /// fallback is changed, so the helper never creates a single-server adapter.
    /// </summary>
    internal static (IReadOnlyList<string> IPv4, IReadOnlyList<string> IPv6) BuildAddressPlan(
        string interfaceAlias,
        string resolverAddress)
    {
        if (!IPAddress.TryParse(resolverAddress, out var resolver))
        {
            throw new ArgumentException("The resolver address is not a valid IP address.", nameof(resolverAddress));
        }

        var previous = ReadSavedServers(interfaceAlias) ?? ReadCurrentServers(interfaceAlias);
        var ipv4 = resolver.AddressFamily == AddressFamily.InterNetwork
            ? DnsAdapterPlan.Build(resolver.ToString(), previous)
            : [];
        var ipv6 = resolver.AddressFamily == AddressFamily.InterNetworkV6
            ? DnsAdapterPlan.Build(resolver.ToString(), previous)
            : DnsAdapterPlan.Build(IPAddress.IPv6Loopback.ToString(), previous);

        return (
            DnsAdapterPlan.HasFallback(ipv4) ? ipv4 : Array.Empty<string>(),
            DnsAdapterPlan.HasFallback(ipv6) ? ipv6 : Array.Empty<string>());
    }

    private static string BuildSetLine(IReadOnlyList<string> servers) =>
        servers.Count < 2
            ? string.Empty
            : $"Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @('" +
              string.Join("','", servers.Select(Escape)) + "')\r\n";

    private static string[]? ReadSavedServers(string interfaceAlias)
    {
        if (DnsAdapterSnapshot.TryReadServerAddresses(MachineBackupPath, interfaceAlias, out var machineAddresses))
        {
            return machineAddresses.ToArray();
        }

        return DnsAdapterSnapshot.TryReadServerAddresses(BackupPath, interfaceAlias, out var addresses)
            ? addresses.ToArray()
            : null;
    }
    private static string[] ReadCurrentServers(string interfaceAlias)
    {
        try
        {
            var network = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(candidate => string.Equals(candidate.Name, interfaceAlias, StringComparison.OrdinalIgnoreCase));
            return network?
                .GetIPProperties()
                .DnsAddresses
                .Select(address => address.ToString())
                .ToArray() ?? [];
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    private static async Task<int> RunElevatedAsync(string script, CancellationToken cancellationToken)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var startInfo = new ProcessStartInfo(
            LockTier.Infrastructure.Windows.WindowsSystemExecutables.PowerShell,
            $"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("The elevated DNS helper could not start.");
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return process.ExitCode;
    }

    internal static string Escape(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(value.Length + 8);
        foreach (var ch in value)
        {
            if (ch is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B')
            {
                sb.Append(ch);
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }
}
