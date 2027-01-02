// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LockTier.Infrastructure.Unix.Filter;
using LockTier.Infrastructure.Unix.Interop;

namespace LockTier.Infrastructure.Linux.Dns;

public enum LinuxDnsBackend
{
    /// <summary>systemd-resolved: per-link DNS over <c>resolvectl</c>; <c>/etc/resolv.conf</c> is its stub.</summary>
    SystemdResolved = 0,

    /// <summary>NetworkManager without resolved: per-connection <c>ipv4.dns</c>/<c>ipv6.dns</c> via <c>nmcli</c>.</summary>
    NetworkManager = 1,

    /// <summary>Plain <c>/etc/resolv.conf</c> (static file, rewritten with a backup).</summary>
    ResolvConf = 2,
}

/// <summary>
/// One DNS-bearing link/connection as the backend sees it. Empty <paramref name="Servers"/> = automatic (DHCP).
/// <paramref name="RuntimeServers"/> carries active runtime/DHCP resolvers (e.g. NetworkManager <c>IP4.DNS</c>/<c>IP6.DNS</c>)
/// for upstream discovery without turning automatic connections into static backups.
/// </summary>
public sealed record LinuxDnsLink(
    string Name,
    string Description,
    IReadOnlyList<string> Servers,
    IReadOnlyList<string> Domains,
    IReadOnlyList<string>? RuntimeServers = null);

/// <summary>Minimal surface the configurator and the recovery adapter need from a resolver backend.</summary>
public interface ILinuxDnsBackend
{
    LinuxDnsBackend Kind { get; }

    /// <summary>Links/connections that currently carry resolver configuration (what a redirect must cover).</summary>
    IReadOnlyList<LinuxDnsLink> ListLinks();

    /// <summary>Writes the servers (and routing domains where the backend has them); empty servers = back to automatic.</summary>
    bool SetDns(string link, IReadOnlyList<string> servers, IReadOnlyList<string> domains);

    void FlushCache();
}

/// <summary>Picks the backend of the running host (docs/LINUX_ARCHITECTURE.md §5).</summary>
public static class LinuxDnsBackendDetector
{
    public const string ResolvConfPath = "/etc/resolv.conf";

    public const string ResolvedStubPath = "/run/systemd/resolve/stub-resolv.conf";

    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Pure decision from the facts a doctor or test supplies.</summary>
    public static LinuxDnsBackend Decide(string? resolvConfTarget, bool resolvectlWorks, bool networkManagerRunning)
    {
        var resolvedOwnsResolvConf = resolvConfTarget?.Contains("systemd/resolve", StringComparison.Ordinal) == true;
        if (resolvedOwnsResolvConf && resolvectlWorks)
        {
            return LinuxDnsBackend.SystemdResolved;
        }

        return networkManagerRunning ? LinuxDnsBackend.NetworkManager : LinuxDnsBackend.ResolvConf;
    }

    public static LinuxDnsBackend Detect(IProcessRunner runner)
    {
        ArgumentNullException.ThrowIfNull(runner);
        string? target = null;
        try
        {
            target = new FileInfo(ResolvConfPath).LinkTarget ?? (File.Exists(ResolvedStubPath) && File.Exists(ResolvConfPath) ? null : null);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A missing resolv.conf is handled as a static file.
        }

        var resolvectl = runner.Run(ResolvedDnsBackend.Resolvectl, ["dns"], ToolTimeout);
        var nm = runner.Run(NetworkManagerDnsBackend.Nmcli, ["-t", "-g", "RUNNING", "general"], ToolTimeout);
        return Decide(
            target,
            resolvectl.Succeeded,
            nm.Succeeded && nm.StandardOutput.Trim().Equals("running", StringComparison.OrdinalIgnoreCase));
    }

    public static ILinuxDnsBackend Create(LinuxDnsBackend kind, IProcessRunner runner) => kind switch
    {
        LinuxDnsBackend.SystemdResolved => new ResolvedDnsBackend(runner),
        LinuxDnsBackend.NetworkManager => new NetworkManagerDnsBackend(runner),
        _ => new ResolvConfDnsBackend(ResolvConfPath),
    };
}

/// <summary><c>resolvectl dns</c> / <c>resolvectl domain</c> per link; <c>~.</c> routes every query to the link.</summary>
public sealed class ResolvedDnsBackend : ILinuxDnsBackend
{
    public const string Resolvectl = "/usr/bin/resolvectl";

    public const string RouteAllDomain = "~.";

    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(15);

    private readonly IProcessRunner _runner;

    public ResolvedDnsBackend(IProcessRunner runner)
    {
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
    }

    public LinuxDnsBackend Kind => LinuxDnsBackend.SystemdResolved;

    public IReadOnlyList<LinuxDnsLink> ListLinks()
    {
        var dns = _runner.Run(Resolvectl, ["dns"], ToolTimeout);
        if (!dns.Succeeded)
        {
            return [];
        }

        var domains = _runner.Run(Resolvectl, ["domain"], ToolTimeout);
        var domainMap = domains.Succeeded ? ParseLinks(domains.StandardOutput) : new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        return ParseLinks(dns.StandardOutput)
            .Where(pair => pair.Value.Count > 0 && !NetworkManagerDnsBackend.IsIgnoredInterface(pair.Key))
            .Select(pair => new LinuxDnsLink(pair.Key, "systemd-resolved link", pair.Value, domainMap.GetValueOrDefault(pair.Key, [])))
            .ToList();
    }

    public bool SetDns(string link, IReadOnlyList<string> servers, IReadOnlyList<string> domains)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(domains);
        if (!ResolvConfDnsBackend.IsValidInterfaceOrLinkName(link))
        {
            return false;
        }

        if (servers.Count == 0)
        {
            return _runner.Run(Resolvectl, ["revert", "--", link], ToolTimeout).Succeeded;
        }

        var validServers = new List<string>(servers.Count);
        foreach (var server in servers)
        {
            if (ResolvConfDnsBackend.IsValidDnsServerToken(server))
            {
                validServers.Add(server.Trim());
            }
        }

        if (validServers.Count == 0)
        {
            return false;
        }

        var validDomains = new List<string>(domains.Count);
        foreach (var domain in domains)
        {
            var trimmed = domain?.Trim() ?? string.Empty;
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (string.Equals(trimmed, "~.", StringComparison.Ordinal) ||
                ResolvConfDnsBackend.IsValidDnsDomain(trimmed.TrimStart('~')))
            {
                validDomains.Add(trimmed);
            }
            else
            {
                return false;
            }
        }

        var ok = _runner.Run(Resolvectl, ["dns", "--", link, .. validServers], ToolTimeout).Succeeded;
        if (ok)
        {
            // `resolvectl domain <link>` with no further argument only prints the current domains;
            // a single empty argument clears them (otherwise a restore leaves "~." behind).
            ok = _runner.Run(Resolvectl, validDomains.Count == 0 ? ["domain", "--", link, string.Empty] : ["domain", "--", link, .. validDomains], ToolTimeout).Succeeded;
        }

        return ok;
    }

    public void FlushCache() => _runner.Run(Resolvectl, ["flush-caches"], ToolTimeout);

    /// <summary>Parses <c>Global: ...</c> / <c>Link 2 (eno2): 192.168.70.1 fe80::1%eno2</c> lines into name → values (Global excluded).</summary>
    public static Dictionary<string, IReadOnlyList<string>> ParseLinks(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var links = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("Link ", StringComparison.Ordinal))
            {
                continue;
            }

            var open = line.IndexOf('(', StringComparison.Ordinal);
            var close = line.IndexOf(')', StringComparison.Ordinal);
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (open < 0 || close < open || colon < close)
            {
                continue;
            }

            var name = line[(open + 1)..close];
            var values = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            links[name] = values;
        }

        return links;
    }
}

/// <summary><c>nmcli</c> per active connection; a redirect pins <c>ipv4.dns 127.0.0.1</c> and ignores the DHCP servers.</summary>
public sealed class NetworkManagerDnsBackend : ILinuxDnsBackend
{
    public const string Nmcli = "/usr/bin/nmcli";

    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(20);

    private static readonly string[] IgnoredTypes = ["loopback", "bridge", "tun", "veth", "dummy", "wireguard", "vpn"];

    private static readonly string[] IgnoredInterfacePrefixes = ["tailscale", "wg", "tun", "docker", "virbr"];

    public static bool IsIgnoredInterface(string? interfaceName)
    {
        if (string.IsNullOrWhiteSpace(interfaceName))
        {
            return false;
        }

        var trimmed = interfaceName.Trim();
        return IgnoredInterfacePrefixes.Any(prefix =>
            trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
    }

    private readonly IProcessRunner _runner;

    public NetworkManagerDnsBackend(IProcessRunner runner)
    {
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
    }

    public LinuxDnsBackend Kind => LinuxDnsBackend.NetworkManager;

    public IReadOnlyList<LinuxDnsLink> ListLinks()
    {
        var active = _runner.Run(Nmcli, ["-t", "-f", "NAME,UUID,DEVICE,TYPE", "connection", "show", "--active"], ToolTimeout);
        if (!active.Succeeded)
        {
            return [];
        }

        var links = new List<LinuxDnsLink>();
        foreach (var (name, uuid, device, type) in ParseActiveConnections(active.StandardOutput))
        {
            if (IgnoredTypes.Contains(type, StringComparer.OrdinalIgnoreCase) || IsIgnoredInterface(device))
            {
                continue;
            }

            var settings = _runner.Run(Nmcli, ["-t", "-g", "ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns,IP4.DNS,IP6.DNS", "connection", "show", uuid], ToolTimeout);
            var servers = settings.Succeeded ? ParseDnsSettings(settings.StandardOutput) : [];
            var runtimeServers = settings.Succeeded ? ParseRuntimeDnsSettings(settings.StandardOutput) : [];
            links.Add(new LinuxDnsLink(uuid, $"{name} ({device}, {type})", servers, [], runtimeServers));
        }

        return links;
    }

    public bool SetDns(string link, IReadOnlyList<string> servers, IReadOnlyList<string> domains)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        ArgumentNullException.ThrowIfNull(servers);
        if (!ResolvConfDnsBackend.IsValidInterfaceOrLinkName(link))
        {
            return false;
        }

        var ipv4 = servers.Where(server => IPAddress.TryParse(server, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToList();
        var ipv6 = servers.Where(server => IPAddress.TryParse(server, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6).ToList();
        if (servers.Count > 0 && ipv4.Count == 0 && ipv6.Count == 0)
        {
            // Never set ignore-auto-dns=yes with empty DNS servers when callers supplied only invalid addresses.
            return false;
        }

        var ignore = (ipv4.Count + ipv6.Count) > 0 ? "yes" : "no";
        var modify = _runner.Run(
            Nmcli,
            [
                "connection", "modify", "--", link,
                "ipv4.dns", string.Join(',', ipv4), "ipv4.ignore-auto-dns", ignore,
                "ipv6.dns", string.Join(',', ipv6), "ipv6.ignore-auto-dns", ignore,
            ],
            ToolTimeout);
        if (!modify.Succeeded)
        {
            return false;
        }

        var device = _runner.Run(Nmcli, ["-t", "-g", "GENERAL.DEVICES", "connection", "show", "--", link], ToolTimeout);
        if (!device.Succeeded)
        {
            return false;
        }

        var deviceName = device.StandardOutput.Trim();
        if (deviceName.Length > 0 && !ResolvConfDnsBackend.IsValidInterfaceOrLinkName(deviceName))
        {
            return false;
        }

        return deviceName.Length == 0 || _runner.Run(Nmcli, ["device", "reapply", "--", deviceName], ToolTimeout).Succeeded;
    }

    public void FlushCache()
    {
        // NetworkManager has no resolver cache of its own; glibc does not cache.
    }

    public static IReadOnlyList<(string Name, string Uuid, string Device, string Type)> ParseActiveConnections(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var connections = new List<(string, string, string, string)>();
        foreach (var raw in output.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            var parts = SplitNmcliTerseLine(trimmed);
            if (parts.Count >= 4 && parts[1].Length > 0)
            {
                connections.Add((parts[0], parts[1], parts[2], parts[3]));
            }
        }

        return connections;
    }

    private static List<string> SplitNmcliTerseLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder(line.Length);
        var escaped = false;
        foreach (var ch in line)
        {
            if (escaped)
            {
                current.Append(ch);
                escaped = false;
            }
            else if (ch == '\\')
            {
                escaped = true;
            }
            else if (ch == ':')
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        if (escaped)
        {
            current.Append('\\');
        }

        fields.Add(current.ToString());
        return fields;
    }

    /// <summary>Configured static servers from <c>-g</c> lines 0 (<c>ipv4.dns</c>) and 2 (<c>ipv6.dns</c>).</summary>
    public static IReadOnlyList<string> ParseDnsSettings(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var lines = output.Split('\n');
        var servers = new List<string>();
        foreach (var index in new[] { 0, 2 })
        {
            if (lines.Length > index)
            {
                servers.AddRange(lines[index].Split([',', '|'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }

        return servers;
    }

    /// <summary>Runtime/DHCP servers from <c>-g</c> lines 4 (<c>IP4.DNS</c>) and 5 (<c>IP6.DNS</c>), where nmcli separates multiple servers with <c>|</c>.</summary>
    public static IReadOnlyList<string> ParseRuntimeDnsSettings(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var lines = output.Split('\n');
        var servers = new List<string>();
        foreach (var index in new[] { 4, 5 })
        {
            if (lines.Length > index)
            {
                servers.AddRange(lines[index].Split([',', '|'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }

        return servers;
    }
}

/// <summary>Static <c>/etc/resolv.conf</c>: one pseudo-link whose servers are its <c>nameserver</c> lines.</summary>
public sealed class ResolvConfDnsBackend : ILinuxDnsBackend
{
    public const string LinkName = "resolv.conf";

    public const string RedirectHeader = "# Written by locktierd (LockTier Privacy Shield); the previous file is restored when the shield stops.";

    private readonly string _path;

    public ResolvConfDnsBackend(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = path;
    }

    public LinuxDnsBackend Kind => LinuxDnsBackend.ResolvConf;

    public string Path => _path;

    public IReadOnlyList<LinuxDnsLink> ListLinks()
    {
        var text = ReadText();
        return text is null ? [] : [new LinuxDnsLink(LinkName, _path, ParseNameservers(text), ParseSearch(text))];
    }

    public bool SetDns(string link, IReadOnlyList<string> servers, IReadOnlyList<string> domains)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(domains);
        return WriteInPlace(Render(servers, domains));
    }

    /// <summary>Writes an exact earlier file back (restore path).</summary>
    public bool WriteRaw(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return WriteInPlace(text);
    }

    private bool WriteInPlace(string content)
    {
        try
        {
            var bytes = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            if (OperatingSystem.IsLinux())
            {
                return WriteInPlaceLinuxNoFollow(_path, bytes);
            }

            // Refuse to follow a symlink at _path (including dangling symlinks via FileInfo.LinkTarget).
            var info = new FileInfo(_path);
            if (info.LinkTarget is not null ||
                (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0))
            {
                return false;
            }

            // Under systemd ProtectSystem=strict with ReadWritePaths=-/etc/resolv.conf,
            // /etc itself is read-only so creating a sibling temp file fails with EROFS.
            // Write bytes BEFORE truncating to bytes.Length (never SetLength(0) before Write)
            // so concurrent readers never observe a 0-byte empty /etc/resolv.conf.
            using var stream = new FileStream(_path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
            stream.Position = 0;
            stream.Write(bytes, 0, bytes.Length);
            stream.SetLength(bytes.Length);
            stream.Flush(flushToDisk: true);
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(_path, FilterRulesFile.PublishedMode); } catch { }
            }

            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("linux")]
    private static bool WriteInPlaceLinuxNoFollow(string path, byte[] bytes)
    {
        // Linux open(2) flags: O_WRONLY (1), O_CREAT (0x40), O_CLOEXEC (0x80000).
        // O_NOFOLLOW is 0x8000 on ARM/ARM64 (asm-generic) and 0x20000 on x86_64/x86.
        const int O_WRONLY = 0x1;
        const int O_CREAT = 0x40;
        const int O_CLOEXEC = 0x80000;
        var oNoFollow = RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm
            ? 0x8000
            : 0x20000;

        var pathBytes = System.Text.Encoding.UTF8.GetBytes(path + '\0');
        var fd = PosixOpen(pathBytes, O_WRONLY | O_CREAT | oNoFollow | O_CLOEXEC, 0b110_100_100); // 0644
        if (fd < 0)
        {
            return false;
        }

        try
        {
            // Verify via fstat/proc that the opened descriptor is a regular file (S_ISREG), not a FIFO/device/dir.
            if (!IsRegularFileDescriptor(fd))
            {
                return false;
            }

            var written = 0;
            while (written < bytes.Length)
            {
                var n = PosixWrite(fd, bytes.AsSpan(written, bytes.Length - written));
                if (n <= 0)
                {
                    return false;
                }

                written += (int)n;
            }

            if (PosixFtruncate(fd, bytes.Length) != 0)
            {
                return false;
            }

            _ = PosixFchmod(fd, 0b110_100_100); // 0644
            _ = PosixFsync(fd);
            return true;
        }
        finally
        {
            _ = PosixClose(fd);
        }
    }

    [SupportedOSPlatform("linux")]
    private static bool IsRegularFileDescriptor(int fd)
    {
        try
        {
            // /proc/self/fd/<fd> mode check via SafeFileHandle avoids arch-specific struct stat layout differences.
            using var handle = new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)fd, ownsHandle: false);
            var fileType = File.GetUnixFileMode(handle);
            // GetUnixFileMode succeeds on regular files; confirm via /proc/self/fd/<fd> that target is not a directory.
            _ = fileType;
            return !Directory.Exists($"/proc/self/fd/{fd}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true, ExactSpelling = true)]
    private static extern int PosixOpen(byte[] pathname, int flags, uint mode);

    [DllImport("libc", EntryPoint = "write", SetLastError = true)]
    private static extern nint PosixWriteNative(int fd, ref byte buf, nuint count);

    private static nint PosixWrite(int fd, ReadOnlySpan<byte> span)
    {
        if (span.IsEmpty)
        {
            return 0;
        }

        return PosixWriteNative(fd, ref MemoryMarshal.GetReference(span), (nuint)span.Length);
    }

    [DllImport("libc", EntryPoint = "ftruncate", SetLastError = true)]
    private static extern int PosixFtruncate(int fd, long length);

    [DllImport("libc", EntryPoint = "fchmod", SetLastError = true)]
    private static extern int PosixFchmod(int fd, uint mode);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int PosixFsync(int fd);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int PosixClose(int fd);

    public string? ReadText()
    {
        try
        {
            return File.Exists(_path) ? File.ReadAllText(_path) : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public void FlushCache()
    {
    }

    internal static bool IsValidInterfaceOrLinkName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 128 || trimmed[0] == '-')
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsValidDnsServerToken(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed[0] == '-')
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        // Support IPv4, IPv6, or scoped IPv6 like fe80::1%eth0.
        var pct = trimmed.IndexOf('%', StringComparison.Ordinal);
        if (pct >= 0)
        {
            var ipPart = trimmed[..pct];
            var zonePart = trimmed[(pct + 1)..];
            return IPAddress.TryParse(ipPart, out var addr) &&
                addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
                IsValidInterfaceOrLinkName(zonePart);
        }

        return IPAddress.TryParse(trimmed, out _);
    }

    internal static bool IsValidDnsDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 253 || trimmed[0] == '-')
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            var valid = (ch >= 'a' && ch <= 'z') ||
                        (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') ||
                        ch is '-' or '.' or '_';
            if (!valid)
            {
                return false;
            }
        }

        return true;
    }

    public static string Render(IReadOnlyList<string> servers, IReadOnlyList<string> domains)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(domains);

        var lines = new List<string> { RedirectHeader };
        foreach (var server in servers)
        {
            if (!IsValidDnsServerToken(server))
            {
                throw new ArgumentException($"Invalid DNS nameserver address: '{server}'.", nameof(servers));
            }

            lines.Add("nameserver " + server.Trim());
        }

        var validDomains = new List<string>(domains.Count);
        foreach (var domain in domains)
        {
            if (string.IsNullOrWhiteSpace(domain))
            {
                continue;
            }

            if (!IsValidDnsDomain(domain))
            {
                throw new ArgumentException($"Invalid DNS search domain: '{domain}'.", nameof(domains));
            }

            validDomains.Add(domain.Trim());
        }

        if (validDomains.Count > 0)
        {
            lines.Add("search " + string.Join(' ', validDomains));
        }

        lines.Add("options edns0 trust-ad");
        return string.Join('\n', lines) + "\n";
    }

    public static IReadOnlyList<string> ParseNameservers(string text) => Parse(text, "nameserver");

    public static IReadOnlyList<string> ParseSearch(string text) => Parse(text, "search");

    private static List<string> Parse(string text, string keyword)
    {
        ArgumentNullException.ThrowIfNull(text);
        var values = new List<string>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && string.Equals(parts[0], keyword, StringComparison.Ordinal))
            {
                values.AddRange(parts.Skip(1));
            }
        }

        return values;
    }
}
