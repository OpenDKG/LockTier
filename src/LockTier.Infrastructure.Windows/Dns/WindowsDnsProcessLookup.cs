// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using LockTier.Infrastructure.Windows.IpHelper;
using LockTier.Service.Hosting.Dns;

namespace LockTier.Infrastructure.Windows.Dns;

/// <summary>
/// Windows process facts for DNS attribution: owner pid from the IP Helper UDP/TCP owner tables
/// (short-cached for 300 ms during tracker bursts), parent pid from a 5 s cached Toolhelp snapshot,
/// and image path directly from Win32 <c>QueryFullProcessImageNameW</c> (avoiding <c>Process.MainModule</c>
/// DLL enumeration overhead).
/// </summary>
public sealed class WindowsDnsProcessLookup : IDnsProcessLookup
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint Th32CsSnapProcess = 0x00000002;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    private static readonly TimeSpan ParentCacheLifetime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan SocketTableCacheLifetime = TimeSpan.FromMilliseconds(300);
    private static readonly TimeSpan MissRefreshMinInterval = TimeSpan.FromMilliseconds(20);

    private readonly Func<Dictionary<int, int>> _readParentMap;
    private readonly Func<bool, bool, IReadOnlyList<(ushort LocalPort, uint OwningPid)>> _readSocketTable;
    private readonly Func<long> _getTimestamp;
    private readonly Func<long, long, TimeSpan> _getElapsedTime;

    private readonly object _parentGate = new();
    private Dictionary<int, int> _parentMap = [];
    private long _parentStamp;

    private readonly object _socketGate = new();
    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> _udp4Cache = [];
    private long _udp4Stamp;
    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> _udp6Cache = [];
    private long _udp6Stamp;
    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> _tcp4Cache = [];
    private long _tcp4Stamp;
    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> _tcp6Cache = [];
    private long _tcp6Stamp;

    public WindowsDnsProcessLookup()
        : this(
            ReadParentMap,
            ReadSocketTableLive,
            Stopwatch.GetTimestamp,
            Stopwatch.GetElapsedTime)
    {
    }

    internal WindowsDnsProcessLookup(
        Func<Dictionary<int, int>>? readParentMap = null,
        Func<bool, bool, IReadOnlyList<(ushort LocalPort, uint OwningPid)>>? readSocketTable = null,
        Func<long>? getTimestamp = null,
        Func<long, long, TimeSpan>? getElapsedTime = null)
    {
        _readParentMap = readParentMap ?? ReadParentMap;
        _readSocketTable = readSocketTable ?? ReadSocketTableLive;
        _getTimestamp = getTimestamp ?? Stopwatch.GetTimestamp;
        _getElapsedTime = getElapsedTime ?? Stopwatch.GetElapsedTime;
    }

    /// <summary>Creates the shared caching attributor over the Windows lookup.</summary>
    public static IDnsAppAttributor CreateAttributor() => new ProcessDnsAppAttributor(new WindowsDnsProcessLookup());

    public int SystemProcessIdLimit => 4;

    public (string Name, string Path) Describe(int processId)
    {
        if (processId <= 4)
        {
            return (string.Empty, string.Empty);
        }

        var path = TryQueryImagePathFast(processId);
        if (!string.IsNullOrEmpty(path))
        {
            var lastSep = path.LastIndexOfAny(['\\', '/']);
            var name = lastSep >= 0 ? path[(lastSep + 1)..] : path;
            return (name, path);
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            return (process.ProcessName + ".exe", string.Empty);
        }
        catch (Exception exception) when (exception is
                     ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return (string.Empty, string.Empty);
        }
    }

    public int ParentProcessId(int processId)
    {
        if (processId <= 4)
        {
            return 0;
        }

        var map = GetParentMap(refreshOnMiss: false);
        if (map.TryGetValue(processId, out var ppid))
        {
            return ppid;
        }

        // Newly spawned AI child process missed the 5s Toolhelp32 snapshot: perform a rate-limited
        // refresh (min 20ms interval) instead of returning 0/Unknown for up to 5 seconds.
        map = GetParentMap(refreshOnMiss: true);
        return map.TryGetValue(processId, out ppid) ? ppid : 0;
    }

    private Dictionary<int, int> GetParentMap(bool refreshOnMiss)
    {
        lock (_parentGate)
        {
            var now = _getTimestamp();
            var lifetime = refreshOnMiss ? MissRefreshMinInterval : ParentCacheLifetime;
            if (_parentStamp != 0 && _getElapsedTime(_parentStamp, now) < lifetime)
            {
                return _parentMap;
            }

            _parentMap = _readParentMap();
            _parentStamp = now;
            return _parentMap;
        }
    }

    private static Dictionary<int, int> ReadParentMap()
    {
        var map = new Dictionary<int, int>(256);
        var snapshot = CreateToolhelp32Snapshot(Th32CsSnapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == InvalidHandleValue)
        {
            return map;
        }

        try
        {
            var entry = new ProcessEntry32 { Size = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (!Process32First(snapshot, ref entry))
            {
                return map;
            }

            do
            {
                if (entry.ProcessId > 4)
                {
                    map[(int)entry.ProcessId] = (int)entry.ParentProcessId;
                }

                entry.Size = (uint)Marshal.SizeOf<ProcessEntry32>();
            }
            while (Process32Next(snapshot, ref entry));
        }
        finally
        {
            _ = CloseHandle(snapshot);
        }

        return map;
    }

    private static string TryQueryImagePathFast(int processId)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        if (handle == IntPtr.Zero)
        {
            return string.Empty;
        }

        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            return QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0
                ? new string(buffer, 0, (int)size)
                : string.Empty;
        }
        finally
        {
            _ = CloseHandle(handle);
        }
    }

    public int FindOwningProcess(IPEndPoint source, bool tcp)
    {
        try
        {
            var targetPort = (ushort)source.Port;
            var isV6 = source.AddressFamily == AddressFamily.InterNetworkV6;
            var table = GetSocketTable(tcp, isV6, refreshOnMiss: false);
            var pid = FindPortInTable(table, targetPort);
            if (pid > 4)
            {
                return pid;
            }

            // Brand-new ephemeral port missed the 300ms socket-table cache: perform a rate-limited
            // refresh (min 20ms interval) instead of returning 0/Unknown.
            table = GetSocketTable(tcp, isV6, refreshOnMiss: true);
            return FindPortInTable(table, targetPort);
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return 0;
        }
    }

    private static int FindPortInTable(IReadOnlyList<(ushort LocalPort, uint OwningPid)> table, ushort targetPort)
    {
        for (var i = 0; i < table.Count; i++)
        {
            var row = table[i];
            if (row.LocalPort == targetPort && row.OwningPid > 4)
            {
                return (int)row.OwningPid;
            }
        }

        return 0;
    }

    private static IReadOnlyList<(ushort LocalPort, uint OwningPid)> ReadSocketTableLive(bool tcp, bool isV6)
    {
        if (tcp && isV6)
        {
            return NativeMethods.QueryTcpV6()
                .Where(r => r.State is >= 3 and <= 10 && r.OwningPid > 4)
                .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                .ToList();
        }

        if (tcp)
        {
            return NativeMethods.QueryTcpV4()
                .Where(r => r.State is >= 3 and <= 10 && r.OwningPid > 4)
                .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                .ToList();
        }

        if (isV6)
        {
            return NativeMethods.QueryUdpV6()
                .Where(r => r.OwningPid > 4)
                .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                .ToList();
        }

        return NativeMethods.QueryUdpV4()
            .Where(r => r.OwningPid > 4)
            .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
            .ToList();
    }

    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> GetSocketTable(bool tcp, bool isV6, bool refreshOnMiss)
    {
        lock (_socketGate)
        {
            var now = _getTimestamp();
            var lifetime = refreshOnMiss ? MissRefreshMinInterval : SocketTableCacheLifetime;
            if (tcp && isV6)
            {
                if (_tcp6Stamp != 0 && _getElapsedTime(_tcp6Stamp, now) < lifetime)
                {
                    return _tcp6Cache;
                }

                _tcp6Cache = _readSocketTable(true, true);
                _tcp6Stamp = now;
                return _tcp6Cache;
            }

            if (tcp)
            {
                if (_tcp4Stamp != 0 && _getElapsedTime(_tcp4Stamp, now) < lifetime)
                {
                    return _tcp4Cache;
                }

                _tcp4Cache = _readSocketTable(true, false);
                _tcp4Stamp = now;
                return _tcp4Cache;
            }

            if (isV6)
            {
                if (_udp6Stamp != 0 && _getElapsedTime(_udp6Stamp, now) < lifetime)
                {
                    return _udp6Cache;
                }

                _udp6Cache = _readSocketTable(false, true);
                _udp6Stamp = now;
                return _udp6Cache;
            }

            if (_udp4Stamp != 0 && _getElapsedTime(_udp4Stamp, now) < lifetime)
            {
                return _udp4Cache;
            }

            _udp4Cache = _readSocketTable(false, false);
            _udp4Stamp = now;
            return _udp4Cache;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int PriorityClassBase;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "QueryFullProcessImageNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr processHandle,
        uint flags,
        [Out] char[] exeName,
        ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
