// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using LockTier.Infrastructure.Windows.Dns;

namespace LockTier.Service;

/// <summary>
/// Failsafe for the adapter DNS change the Privacy Shield helper makes. If the resolver is not
/// running (disabled, stopped or failed) while an adapter still points at 127.0.0.1, every name
/// lookup on that adapter dies. The service therefore restores the saved DNS, or resets the adapter
/// to DHCP when no backup is available, so stopping LockTier or the service always returns the machine
/// to a working network. The service runs as LocalSystem and needs no elevation prompt.
/// </summary>
public static class PrivacyDnsFailSafe
{
    private static readonly string BackupPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier",
        "privacy-shield-dns-backup.json");

    public static string? LastError { get; private set; }

    /// <summary>True when a Privacy Shield DNS backup file created by LockTier is present on disk.</summary>
    public static bool HasBackupFile() => File.Exists(BackupPath);

    /// <summary>Removes the stale Privacy Shield DNS backup file after a successful restore.</summary>
    public static void DeleteBackupFile()
    {
        try
        {
            if (File.Exists(BackupPath) && !LockTier.Contracts.PathSafety.IsReparsePointInPath(BackupPath))
            {
                File.Delete(BackupPath);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>True when any non-loopback adapter still sends DNS to the loopback resolver.</summary>
    public static bool AnyAdapterUsesLoopbackDns()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Any(adapter => adapter.GetIPProperties().DnsAddresses.Any(System.Net.IPAddress.IsLoopback));
        }
        catch (NetworkInformationException)
        {
            return false;
        }
    }

    /// <summary>
    /// Ensures either the preferred adapter or the active default-route adapter points at the
    /// loopback resolver while retaining its previous non-loopback servers as fallback.
    /// Intended strictly for the elevated service host; unit tests must not invoke this on live NICs.
    /// </summary>
    private static readonly string[] VpnAdapterKeywords =
    [
        "protonvpn", "proton vpn", "wireguard", "wintun", "mullvad", "openvpn",
        "tap-windows", "nordlynx", "nordlayer", "cloudflarewarp", "cloudflare warp",
        "tailscale", "zerotier", "expressvpn", "surfshark", "anyconnect",
        "globalprotect", "pangp", "fortinet", "fortissl", "forticlient",
        "zscaler", "sonicwall", "checkpoint", "check point", "cisco secure client",
        "ivanti", "pulsesecure", "sophos", "ivpn", "windscribe",
        "wan miniport (ikev2)", "wan miniport (l2tp)", "wan miniport (pptp)",
        "wan miniport (sstp)",
    ];

    /// <summary>
    /// True when an adapter's driver-supplied description matches a known consumer, SME, or corporate
    /// VPN tunnel. The connection alias (adapter name) is user-renamable, so it is only used as a
    /// fallback on platforms that do not expose a description; matching it would let a renamed
    /// physical NIC disable DNS enforcement.
    /// </summary>
    public static bool IsVpnAdapterName(string? name, string? description)
    {
        if (!TryGetAdapterIdentity(name, description, out var identity))
        {
            return false;
        }

        return VpnAdapterKeywords.Any(k => identity.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly string[] WindowsPseudoTunnelKeywords =
    [
        "teredo", "isatap", "6to4", "ip-https", "iphttps",
        "microsoft kernel debug", "vethernet", "hyper-v", "wsl",
    ];

    /// <summary>
    /// True when an adapter's driver-supplied description matches a known Windows pseudo-tunnel
    /// (Teredo, ISATAP, 6to4, IP-HTTPS) or local Hyper-V/WSL virtual switch. These interfaces may
    /// report <see cref="NetworkInterfaceType.Tunnel"/> with a unicast IP but are not VPN tunnels
    /// and must not disable Privacy Shield across the host.
    /// </summary>
    public static bool IsWindowsPseudoTunnelOrVirtualSwitch(string? name, string? description)
    {
        if (!TryGetAdapterIdentity(name, description, out var identity))
        {
            return false;
        }

        return WindowsPseudoTunnelKeywords.Any(k => identity.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Pure VPN detection decision for one active non-loopback adapter. Known VPN driver
    /// descriptions always defer; generic <see cref="NetworkInterfaceType.Tunnel"/> interfaces only
    /// defer when they carry a non-link-local unicast IP and are not Windows pseudo-tunnels or
    /// Hyper-V/WSL virtual switches.
    /// </summary>
    internal static bool IsActiveVpnCandidate(
        NetworkInterfaceType interfaceType,
        string? name,
        string? description,
        IEnumerable<IPAddress> unicastAddresses)
    {
        if (IsVpnAdapterName(name, description))
        {
            return true;
        }

        if (interfaceType != NetworkInterfaceType.Tunnel ||
            IsWindowsPseudoTunnelOrVirtualSwitch(name, description))
        {
            return false;
        }

        return unicastAddresses.Any(address =>
            !IPAddress.IsLoopback(address) &&
            !address.IsIPv6LinkLocal);
    }

    /// <summary>
    /// Detects whether an active VPN tunnel interface is currently Up on this machine.
    /// Used to avoid overriding DNS routing when a user runs Proton VPN, Mullvad, WireGuard,
    /// OpenVPN, Tailscale, or similar VPN clients.
    /// </summary>
    public static bool TryDetectActiveVpnAdapter(out string vpnAdapterName)
    {
        vpnAdapterName = string.Empty;
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var unicast = adapter.GetIPProperties().UnicastAddresses.Select(u => u.Address);
                if (IsActiveVpnCandidate(adapter.NetworkInterfaceType, adapter.Name, adapter.Description, unicast))
                {
                    vpnAdapterName = string.IsNullOrWhiteSpace(adapter.Name) ? adapter.Description : adapter.Name;
                    return true;
                }
            }
        }
        catch (NetworkInformationException)
        {
        }

        return false;
    }

    public static bool EnsureAdapterPointed(
        string? preferredAdapterAlias,
        string resolverAddress = "127.0.0.1",
        bool strictFailClosedDns = false,
        bool ipv6ResolverListening = true)
    {
        // Privacy guarantee: when no explicit adapter override is configured and an active VPN
        // tunnel (e.g. Proton VPN, Mullvad, WireGuard, OpenVPN) is running, do not redirect the
        // host DNS to 127.0.0.1/Cloudflare so the VPN's own DNS routing is preserved.
        if (string.IsNullOrWhiteSpace(preferredAdapterAlias) &&
            TryDetectActiveVpnAdapter(out var activeVpn))
        {
            LastError = $"Active VPN detected ({activeVpn}) — automatic 127.0.0.1 DNS setup skipped to preserve your VPN's DNS routing.";
            return false;
        }

        var adapters = SelectTargetAdapters(preferredAdapterAlias);
        if (adapters.Length == 0)
        {
            LastError = "No active default-route network adapter was found for automatic 127.0.0.1 DNS setup.";
            return false;
        }

        var adapterCommands = new List<string>(adapters.Length);
        var anyNeededUpdate = false;
        string? lastPlanError = null;

        foreach (var adapter in adapters)
        {
            var currentIps = adapter.GetIPProperties().DnsAddresses;
            var (needsV4, needsV6) = NeedsDnsPointing(currentIps, strictFailClosedDns);
            if (!ipv6ResolverListening)
            {
                needsV6 = false;
            }

            if (!needsV4 && !needsV6)
            {
                continue;
            }

            anyNeededUpdate = true;
            var currentStrings = currentIps.Select(address => address.ToString()).ToArray();
            var savedStrings = DnsAdapterSnapshot.TryReadServerAddresses(BackupPath, adapter.Name, out var saved)
                ? saved.ToArray()
                : [];
            var gatewayAndDhcp = adapter.GetIPProperties().GatewayAddresses
                .Select(gw => gw.Address)
                .Concat(adapter.GetIPProperties().DhcpServerAddresses)
                .Where(addr => !IPAddress.IsLoopback(addr) && !IPAddress.Any.Equals(addr) && !IPAddress.IPv6Any.Equals(addr))
                .Select(addr => addr.ToString())
                .ToArray();

            var previous = BuildFallbackCandidates(savedStrings, currentStrings, gatewayAndDhcp);
            var ipv4Plan = DnsAdapterPlan.Build(
                resolverAddress,
                previous.Where(text => IPAddress.TryParse(text, out var addr) && !addr.IsIPv6SiteLocal),
                strictFailClosed: strictFailClosedDns);
            var ipv6Plan = DnsAdapterPlan.Build(
                IPAddress.IPv6Loopback.ToString(),
                previous.Where(text => IPAddress.TryParse(text, out var addr) && !addr.IsIPv6SiteLocal),
                strictFailClosed: strictFailClosedDns);

            var applyV4 = needsV4 && (strictFailClosedDns || DnsAdapterPlan.HasFallback(ipv4Plan));
            var applyV6 = ipv6ResolverListening && needsV6 && (strictFailClosedDns || DnsAdapterPlan.HasFallback(ipv6Plan));
            if (!applyV4 && !applyV6)
            {
                lastPlanError = needsV4
                    ? $"Adapter '{adapter.Name}' has no valid IPv4 fallback DNS/gateway yet."
                    : $"Adapter '{adapter.Name}' has no valid IPv6 fallback DNS/gateway yet.";
                continue;
            }

            var aliasLiteral = EscapePowerShellSingleQuoted(adapter.Name);
            var setV4Block = applyV4
                ? $$"""
                    try {
                      Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @('{{string.Join("','", ipv4Plan.Select(EscapePowerShellSingleQuoted))}}')
                    } catch {
                      netsh interface ipv4 set dnsservers name="$alias" static '{{EscapePowerShellSingleQuoted(ipv4Plan[0])}}' validate=no | Out-Null
                      {{string.Join("\n      ", ipv4Plan.Skip(1).Select((addr, i) => $"netsh interface ipv4 add dnsservers name=\"$alias\" '{EscapePowerShellSingleQuoted(addr)}' index={i + 2} validate=no | Out-Null"))}}
                    }
                    """
                : string.Empty;
            var setV6Block = applyV6
                ? $$"""
                    try {
                      Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @('{{string.Join("','", ipv6Plan.Select(EscapePowerShellSingleQuoted))}}')
                    } catch {
                      try {
                        netsh interface ipv6 set dnsservers name="$alias" static '{{EscapePowerShellSingleQuoted(ipv6Plan[0])}}' validate=no | Out-Null
                        {{string.Join("\n        ", ipv6Plan.Skip(1).Select((addr, i) => $"netsh interface ipv6 add dnsservers name=\"$alias\" '{EscapePowerShellSingleQuoted(addr)}' index={i + 2} validate=no | Out-Null"))}}
                      } catch { }
                    }
                    """
                : string.Empty;

            adapterCommands.Add($$"""
                $alias = '{{aliasLiteral}}'
                if (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue) {
                  {{setV4Block}}
                  {{setV6Block}}
                  Write-Host "Privacy Shield DNS automatically pointed '$alias' at the loopback resolver."
                }
                """);
        }

        if (!anyNeededUpdate)
        {
            LastError = null;
            return false;
        }

        if (adapterCommands.Count == 0)
        {
            LastError = lastPlanError;
            return false;
        }

        if (LockTier.Contracts.PathSafety.IsReparsePointInPath(BackupPath))
        {
            LastError = "Refusing to write Privacy Shield DNS backup through a reparse point or symlink.";
            return false;
        }

        var backupLiteral = EscapePowerShellSingleQuoted(BackupPath);
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $backup = '{{backupLiteral}}'
            $directory = Split-Path -Parent $backup
            if (Test-Path -LiteralPath $directory) {
              $dirItem = Get-Item -LiteralPath $directory -Force
              if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing to write Privacy Shield DNS backup into a reparse-point directory.'
              }
            } else {
              New-Item -ItemType Directory -Force -Path $directory | Out-Null
            }
            $dirItem = Get-Item -LiteralPath $directory -Force
            if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
              throw 'Refusing to write Privacy Shield DNS backup into a reparse-point directory.'
            }
            if (Test-Path -LiteralPath $backup) {
              $backupItem = Get-Item -LiteralPath $backup -Force
              if ($backupItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing to use a reparse-point Privacy Shield DNS backup file.'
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
              } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $backup -Encoding UTF8
            }
            {{string.Join("\n", adapterCommands)}}
            ipconfig /flushdns | Out-Null
            """;

        return RunHiddenPowerShell(script);
    }

    internal static (bool NeedsV4, bool NeedsV6) NeedsDnsPointing(
        IEnumerable<IPAddress> currentIps,
        bool strictFailClosedDns = false)
    {
        var list = currentIps as IList<IPAddress> ?? currentIps.ToArray();
        var validV4 = list
            .Where(address => address.AddressFamily == AddressFamily.InterNetwork &&
                              !IPAddress.Any.Equals(address))
            .ToArray();
        var needsV4 = validV4.Length == 0 ||
                      !IPAddress.IsLoopback(validV4[0]) ||
                      (strictFailClosedDns && validV4.Any(address => !IPAddress.IsLoopback(address)));

        var validV6 = list
            .Where(address => address.AddressFamily == AddressFamily.InterNetworkV6 &&
                              !address.IsIPv6SiteLocal &&
                              !address.IsIPv6Multicast &&
                              !IPAddress.IPv6Any.Equals(address))
            .ToArray();
        var hasNonLoopbackV6 = validV6.Any(address => !IPAddress.IsLoopback(address));
        var needsV6 = strictFailClosedDns
            ? hasNonLoopbackV6
            : hasNonLoopbackV6 && !IPAddress.IsLoopback(validV6[0]);

        return (needsV4, needsV6);
    }

    /// <summary>
    /// Restores saved DNS for adapters that point at the loopback resolver right now. Only touched
    /// adapters change, and only when the resolver is not running. Returns true when something was
    /// changed or attempted.
    /// </summary>
    public static bool RestoreIfNeeded()
    {
        if (!AnyAdapterUsesLoopbackDns())
        {
            return false;
        }

        var backup = EscapePowerShellSingleQuoted(BackupPath);
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $backup = '{{backup}}'
            $targets = @(
              @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { @($_.ServerAddresses) -contains '127.0.0.1' }) +
              @(Get-DnsClientServerAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                Where-Object { @($_.ServerAddresses) -contains '::1' })
            )
            if ($targets.Count -eq 0) { exit 0 }
            $usable = $false
            if (Test-Path -LiteralPath $backup) {
              $item = Get-Item -LiteralPath $backup -Force
              $ownerSid = $null
              try {
                $acl = Get-Acl -LiteralPath $backup
                $sidObj = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
                if ($sidObj) { $ownerSid = $sidObj.Value }
              } catch { }
              if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                  $ownerSid -in @('S-1-5-18', 'S-1-5-32-544')) {
                $snapshot = Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
                $valid = $true
                $sanitizedEntries = @()
                foreach ($entry in @($snapshot.interfaces)) {
                  $cleanAddrs = @()
                  foreach ($address in @($entry.serverAddresses)) {
                    $parsed = $null
                    if (-not [System.Net.IPAddress]::TryParse([string]$address, [ref]$parsed)) {
                      $valid = $false
                      break
                    }
                    if ([System.Net.IPAddress]::IsLoopback($parsed) -or
                        $parsed.Equals([System.Net.IPAddress]::Any) -or
                        $parsed.Equals([System.Net.IPAddress]::IPv6Any)) {
                      continue
                    }
                    $cleanAddrs += $parsed.ToString()
                  }
                  if (-not $valid) { break }
                  $sanitizedEntries += [pscustomobject]@{
                    interfaceAlias = $entry.interfaceAlias
                    addressFamily = [int]$entry.addressFamily
                    serverAddresses = $cleanAddrs
                  }
                }
                if ($valid) {
                  $usable = $true
                  $covered = @()
                  foreach ($entry in $sanitizedEntries) {
                    $familyInt = [int]$entry.addressFamily
                    $matching = @($targets | Where-Object {
                      $_.InterfaceAlias -eq $entry.interfaceAlias -and [int]$_.AddressFamily -eq $familyInt
                    })
                    if ($matching.Count -gt 0) {
                      $covered += "$($entry.interfaceAlias)|$familyInt"
                      $familyName = if ($familyInt -eq 23) { 'IPv6' } else { 'IPv4' }
                      $familyTargets = @(Get-DnsClientServerAddress -InterfaceAlias $entry.interfaceAlias -AddressFamily $familyName -ErrorAction SilentlyContinue)
                      if ($familyTargets.Count -gt 0) {
                        if (@($entry.serverAddresses).Count -eq 0) {
                          Set-DnsClientServerAddress -InputObject $familyTargets -ResetServerAddresses
                        } else {
                          Set-DnsClientServerAddress -InputObject $familyTargets -ServerAddresses @($entry.serverAddresses)
                        }
                      }
                    }
                  }
                  foreach ($target in $targets) {
                    $key = "$($target.InterfaceAlias)|$([int]$target.AddressFamily)"
                    if ($covered -notcontains $key) {
                      Set-DnsClientServerAddress -InputObject $target -ResetServerAddresses
                    }
                  }
                }
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
              }
            }
            if (-not $usable) {
              # No trustworthy snapshot: fall back to DHCP instead of applying attacker input.
              foreach ($target in $targets) {
                Set-DnsClientServerAddress -InputObject $target -ResetServerAddresses
              }
            }
            ipconfig /flushdns | Out-Null
            Write-Host "Privacy Shield DNS failsafe processed $($targets.Count) adapter(s)."
            """;

        return RunHiddenPowerShell(script);
    }

    /// <summary>
    /// Selects candidate fallback DNS servers from saved backup entries, current adapter entries,
    /// and gateway/DHCP addresses, preserving both IPv4 and IPv6 fallbacks independently so a saved
    /// IPv4-only backup never drops live IPv6 router DNS servers needed to configure <c>::1</c>.
    /// </summary>
    public static IReadOnlyList<string> BuildFallbackCandidates(
        IEnumerable<string>? savedAddresses,
        IEnumerable<string>? currentAddresses,
        IEnumerable<string>? gatewayAndDhcpAddresses)
    {
        var savedValid = FilterNonLoopbackAddresses(savedAddresses);
        var currentValid = FilterNonLoopbackAddresses(currentAddresses);
        var fallbackValid = FilterNonLoopbackAddresses(gatewayAndDhcpAddresses);

        var ipv4 = HasValidFamily(savedValid, AddressFamily.InterNetwork)
            ? FilterFamily(savedValid, AddressFamily.InterNetwork)
            : HasValidFamily(currentValid, AddressFamily.InterNetwork)
                ? FilterFamily(currentValid, AddressFamily.InterNetwork)
                : FilterFamily(fallbackValid, AddressFamily.InterNetwork);

        var ipv6 = HasValidFamily(savedValid, AddressFamily.InterNetworkV6)
            ? FilterFamily(savedValid, AddressFamily.InterNetworkV6)
            : HasValidFamily(currentValid, AddressFamily.InterNetworkV6)
                ? FilterFamily(currentValid, AddressFamily.InterNetworkV6)
                : FilterFamily(fallbackValid, AddressFamily.InterNetworkV6);

        return ipv4
            .Concat(ipv6)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// True when the adapter's driver-supplied description looks like a virtual or tunnel interface.
    /// The user-renamable alias is only consulted when no description is available, so renaming a
    /// physical NIC cannot push it behind another adapter during target selection.
    /// </summary>
    public static bool IsVirtualInterface(string? name, string? description)
    {
        if (!TryGetAdapterIdentity(name, description, out var identity))
        {
            return false;
        }

        return identity.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("WSL", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Docker", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("VMware", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Cloudflare", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("NordLayer", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Zscaler", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("PanGP", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("AnyConnect", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Forti", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("SonicWall", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("CheckPoint", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Check Point", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryGetAdapterIdentity(string? name, string? description, out string identity)
    {
        identity = string.IsNullOrWhiteSpace(description) ? (name ?? string.Empty) : description;
        return !string.IsNullOrWhiteSpace(identity);
    }

    private static string[] FilterNonLoopbackAddresses(IEnumerable<string>? addresses) =>
        (addresses ?? [])
        .Where(text => IPAddress.TryParse(text, out var addr) &&
                       !IPAddress.IsLoopback(addr) &&
                       !IPAddress.Any.Equals(addr) &&
                       !IPAddress.IPv6Any.Equals(addr) &&
                       !addr.IsIPv6SiteLocal)
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();

    private static bool HasValidFamily(IEnumerable<string> addresses, AddressFamily family) =>
        addresses.Any(text => IPAddress.TryParse(text, out var addr) &&
                              addr.AddressFamily == family);

    private static IEnumerable<string> FilterFamily(IEnumerable<string> addresses, AddressFamily family) =>
        addresses.Where(text => IPAddress.TryParse(text, out var addr) &&
                                addr.AddressFamily == family);

    internal sealed record AdapterCandidate(
        string Name,
        string Description,
        NetworkInterfaceType InterfaceType,
        bool HasDefaultGateway);

    /// <summary>
    /// Selects all target adapter names to redirect: when <paramref name="preferredAdapterAlias"/>
    /// is pinned, returns only that adapter; otherwise returns every active non-VPN default-route
    /// adapter (preferring physical/non-virtual adapters when any exist, falling back to non-VPN
    /// virtual adapters such as VM NICs).
    /// </summary>
    internal static IReadOnlyList<string> SelectTargetAdapterNames(
        IEnumerable<AdapterCandidate> activeNonLoopbackAdapters,
        string? preferredAdapterAlias)
    {
        var candidates = activeNonLoopbackAdapters
            .Where(adapter => adapter.InterfaceType != NetworkInterfaceType.Loopback &&
                              adapter.InterfaceType != NetworkInterfaceType.Tunnel)
            .ToArray();

        if (!string.IsNullOrWhiteSpace(preferredAdapterAlias))
        {
            var preferred = candidates.FirstOrDefault(adapter =>
                string.Equals(adapter.Name, preferredAdapterAlias.Trim(), StringComparison.OrdinalIgnoreCase));
            return preferred is not null ? [preferred.Name] : [];
        }

        var routedNonVpn = candidates
            .Where(adapter => adapter.HasDefaultGateway &&
                              !IsVpnAdapterName(adapter.Name, adapter.Description))
            .OrderBy(adapter => adapter.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var physical = routedNonVpn
            .Where(adapter => !IsVirtualInterface(adapter.Name, adapter.Description))
            .Select(adapter => adapter.Name)
            .ToArray();
        if (physical.Length > 0)
        {
            return physical;
        }

        return routedNonVpn.Select(adapter => adapter.Name).ToArray();
    }

    private static NetworkInterface[] SelectTargetAdapters(string? preferredAdapterAlias)
    {
        try
        {
            var active = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                .ToArray();

            var descriptors = active.Select(adapter => new AdapterCandidate(
                adapter.Name,
                adapter.Description,
                adapter.NetworkInterfaceType,
                adapter.GetIPProperties().GatewayAddresses.Any(gw =>
                    (gw.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(gw.Address)) ||
                    (gw.Address.AddressFamily == AddressFamily.InterNetworkV6 && !IPAddress.IPv6Any.Equals(gw.Address)))));

            var selectedNames = new HashSet<string>(
                SelectTargetAdapterNames(descriptors, preferredAdapterAlias),
                StringComparer.OrdinalIgnoreCase);

            return active
                .Where(adapter => selectedNames.Contains(adapter.Name))
                .OrderBy(adapter => adapter.Name, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    internal static string EscapePowerShellSingleQuoted(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        // PowerShell treats ASCII apostrophe and Unicode smart single quotes (U+2018..U+201B)
        // as single-quoted string terminators; double every one of them to prevent breakout.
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

    internal static ProcessStartInfo CreateHiddenPowerShellStart(string script)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return new ProcessStartInfo(
            LockTier.Infrastructure.Windows.WindowsSystemExecutables.PowerShell,
            $"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
    }

    private static bool RunHiddenPowerShell(string script)
    {
        try
        {
            using var process = Process.Start(CreateHiddenPowerShellStart(script));

            if (process is null)
            {
                LastError = "Could not start PowerShell to configure adapter DNS.";
                return false;
            }

            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(45_000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                LastError = "Timed out while configuring adapter DNS to 127.0.0.1.";
                return false;
            }

            _ = stdout.Wait(500);
            _ = stderr.Wait(500);
            if (process.ExitCode == 0)
            {
                LastError = null;
                return true;
            }

            var errorText = stderr.IsCompletedSuccessfully ? stderr.Result.Trim() : string.Empty;
            if (string.IsNullOrWhiteSpace(errorText) && stdout.IsCompletedSuccessfully)
            {
                errorText = stdout.Result.Trim();
            }

            LastError = string.IsNullOrWhiteSpace(errorText)
                ? $"Adapter DNS configuration exited with code {process.ExitCode}."
                : $"Adapter DNS configuration failed: {errorText}";
            return false;
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            LastError = $"Adapter DNS configuration failed: {exception.Message}";
            return false;
        }
    }
}
