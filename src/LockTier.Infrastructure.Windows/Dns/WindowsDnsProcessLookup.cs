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

        var map = GetParentMap();
        return map.TryGetValue(processId, out var ppid) ? ppid : 0;
    }

    private Dictionary<int, int> GetParentMap()
    {
        lock (_parentGate)
        {
            var now = Stopwatch.GetTimestamp();
            if (_parentStamp != 0 && Stopwatch.GetElapsedTime(_parentStamp, now) < ParentCacheLifetime)
            {
                return _parentMap;
            }

            _parentMap = ReadParentMap();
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
            var table = GetSocketTable(tcp, isV6);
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
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return 0;
        }
    }

    private IReadOnlyList<(ushort LocalPort, uint OwningPid)> GetSocketTable(bool tcp, bool isV6)
    {
        lock (_socketGate)
        {
            var now = Stopwatch.GetTimestamp();
            if (tcp && isV6)
            {
                if (_tcp6Stamp != 0 && Stopwatch.GetElapsedTime(_tcp6Stamp, now) < SocketTableCacheLifetime)
                {
                    return _tcp6Cache;
                }

                _tcp6Cache = NativeMethods.QueryTcpV6()
                    .Where(r => r.State == 5 && r.OwningPid > 4)
                    .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                    .ToList();
                _tcp6Stamp = now;
                return _tcp6Cache;
            }

            if (tcp)
            {
                if (_tcp4Stamp != 0 && Stopwatch.GetElapsedTime(_tcp4Stamp, now) < SocketTableCacheLifetime)
                {
                    return _tcp4Cache;
                }

                _tcp4Cache = NativeMethods.QueryTcpV4()
                    .Where(r => r.State == 5 && r.OwningPid > 4)
                    .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                    .ToList();
                _tcp4Stamp = now;
                return _tcp4Cache;
            }

            if (isV6)
            {
                if (_udp6Stamp != 0 && Stopwatch.GetElapsedTime(_udp6Stamp, now) < SocketTableCacheLifetime)
                {
                    return _udp6Cache;
                }

                _udp6Cache = NativeMethods.QueryUdpV6()
                    .Where(r => r.OwningPid > 4)
                    .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                    .ToList();
                _udp6Stamp = now;
                return _udp6Cache;
            }

            if (_udp4Stamp != 0 && Stopwatch.GetElapsedTime(_udp4Stamp, now) < SocketTableCacheLifetime)
            {
                return _udp4Cache;
            }

            _udp4Cache = NativeMethods.QueryUdpV4()
                .Where(r => r.OwningPid > 4)
                .Select(r => (EndpointFormatter.HostPort(r.LocalPort), r.OwningPid))
                .ToList();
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
