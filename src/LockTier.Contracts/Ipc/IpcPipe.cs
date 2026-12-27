// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Contracts.Ipc;

public static class IpcPipe
{
    /// <summary>Local-only pipe name; the server applies an explicit DACL and SID check.</summary>
    public const string Name = "LockTier.Service.v1";

    /// <summary>Unix domain socket path of the Linux daemon (matches <c>LinuxServicePaths</c>).</summary>
    public const string LinuxSocketPath = "/run/locktier/locktier.sock";

    /// <summary>Unix domain socket path of the macOS daemon.</summary>
    public const string MacOsSocketPath = "/var/run/locktier/locktier.sock";

    /// <summary>Unix domain socket of the macOS/Linux daemon (absolute path, used as-is).</summary>
    public static string UnixSocketPath =>
        OperatingSystem.IsLinux() ? LinuxSocketPath : MacOsSocketPath;

    /// <summary>Overrides <see cref="UnixSocketPath"/> on Unix (development and tests).</summary>
    public const string UnixSocketVariable = "LOCKTIER_IPC_SOCKET";

    /// <summary>
    /// Platform endpoint: the Windows pipe name, or the daemon socket path on Unix. .NET pipe
    /// streams are Unix domain sockets on Unix and use a rooted pipe name as the socket path.
    /// </summary>
    public static string Endpoint => EndpointFor(
        OperatingSystem.IsWindows(),
        OperatingSystem.IsLinux(),
        Environment.GetEnvironmentVariable(UnixSocketVariable));

    public static string EndpointFor(bool windows, string? unixOverride) =>
        EndpointFor(windows, OperatingSystem.IsLinux(), unixOverride);

    public static string EndpointFor(bool windows, bool linux, string? unixOverride) =>
        windows
            ? Name
            : string.IsNullOrWhiteSpace(unixOverride)
                ? (linux ? LinuxSocketPath : MacOsSocketPath)
                : unixOverride.Trim();

    /// <summary>Maps the default <see cref="Name"/> to <see cref="Endpoint"/>; explicit names pass through.</summary>
    public static string Resolve(string pipeName) =>
        string.Equals(pipeName, Name, StringComparison.Ordinal) ? Endpoint : pipeName;
}

public static class IpcErrorCodes
{
    public const string UnknownCommand = "unknown_command";
    public const string NotSupported = "not_supported";
    public const string MessageTooLarge = "message_too_large";
    public const string InvalidRequest = "invalid_request";
    public const string Unauthorized = "unauthorized";
    public const string InternalError = "internal_error";
    public const string ServiceUnavailable = "service_unavailable";
}
