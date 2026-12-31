// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using LockTier.Contracts.Firewall;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;

namespace LockTier.Infrastructure.Windows.Firewall;

/// <summary>
/// Abstraction for enforcing LockTier's outbound DoT/DoQ (port 853) bypass guard on Windows via
/// Windows Filtering Platform (WFP), where higher-weight <c>PERMIT</c> filters for exempt
/// processes beat the lower-weight port-853 <c>BLOCK</c> filter inside LockTier's dedicated
/// sublayer (unlike Windows Firewall COM <c>INetFwRule</c>, where a global Block rule overrides
/// every Allow rule).
/// </summary>
internal interface IWindowsEncryptedDnsBypassEnforcer
{
    RuleApplyResult Apply(RuleSpec spec);
    RuleApplyResult Remove(Guid managedRuleId);
    EffectiveRuleReport Verify(RuleSpec spec);
    RuleApplyResult RemoveAllAndDeleteSubLayer();
}

/// <summary>
/// Pure, testable representation of the ordered WFP filter plan for a port-853 rule.
/// </summary>
internal sealed record Port853WfpFilterEntry(
    FirewallAction Action,
    ulong Weight,
    NetworkProtocol Protocol,
    int RemotePort,
    string? ExemptAppPath);

internal sealed record Port853FilterPlan(
    Guid ManagedRuleId,
    NetworkProtocol Protocol,
    int RemotePort,
    IReadOnlyList<string> ExemptAppPaths,
    IReadOnlyList<Port853WfpFilterEntry> Filters)
{
    public const ulong PermitWeight = 100;
    public const ulong BlockWeight = 10;

    /// <summary>
    /// Evaluates an outbound connection against this plan using the exact same exemption logic
    /// as <see cref="EncryptedDnsBypassPolicy.ShouldBlockOutbound"/>:
    /// higher-weight permit for exempt processes beats the lower-weight port-853 block, and
    /// port 443 (HTTPS / HTTP/3) is never blocked.
    /// </summary>
    public FirewallAction EvaluateOutbound(
        int remotePort,
        NetworkProtocol protocol,
        string? processName,
        string? appPath = null)
    {
        if (remotePort != RemotePort || protocol != Protocol)
        {
            return FirewallAction.Allow;
        }

        if (!string.IsNullOrWhiteSpace(appPath) &&
            ExemptAppPaths.Any(p => string.Equals(p, appPath, StringComparison.OrdinalIgnoreCase)))
        {
            return FirewallAction.Allow;
        }

        return EncryptedDnsBypassPolicy.ShouldBlockOutbound(remotePort, protocol, processName, appPath)
            ? FirewallAction.Block
            : FirewallAction.Allow;
    }

    /// <summary>
    /// Builds the deterministic WFP filter plan for a port-853 <see cref="RuleSpec"/>, collecting
    /// LockTier's own binaries, Windows <c>svchost.exe</c> (<c>dnscache</c>), and active VPN
    /// processes whose names/paths satisfy <see cref="EncryptedDnsBypassPolicy.IsExemptProcess"/>.
    /// </summary>
    public static Port853FilterPlan Build(
        RuleSpec spec,
        IEnumerable<(string ProcessName, string? AppPath)>? runningProcesses = null,
        IEnumerable<string>? staticExemptPaths = null)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (!EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRule(spec))
        {
            throw new ArgumentException(
                "Port853FilterPlan only accepts LockTier port-853 TCP/UDP bypass rules.",
                nameof(spec));
        }

        var exemptPaths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddPath(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return;
            }

            var trimmed = candidate.Trim();
            if (seen.Add(trimmed))
            {
                exemptPaths.Add(trimmed);
            }
        }

        if (staticExemptPaths is not null)
        {
            foreach (var path in staticExemptPaths)
            {
                AddPath(path);
            }
        }
        else
        {
            foreach (var path in DiscoverDefaultExemptExecutablePaths())
            {
                AddPath(path);
            }
        }

        var processes = runningProcesses ?? EnumerateRunningProcessesBestEffort();
        foreach (var (procName, procPath) in processes)
        {
            if (!string.IsNullOrWhiteSpace(procPath) &&
                EncryptedDnsBypassPolicy.IsExemptProcess(procName, procPath))
            {
                AddPath(procPath);
            }
        }

        var filters = new List<Port853WfpFilterEntry>(exemptPaths.Count + 1);
        foreach (var exemptPath in exemptPaths)
        {
            filters.Add(new Port853WfpFilterEntry(
                FirewallAction.Allow,
                PermitWeight,
                spec.Protocol,
                EncryptedDnsBypassPolicy.EncryptedDnsPort,
                exemptPath));
        }

        filters.Add(new Port853WfpFilterEntry(
            FirewallAction.Block,
            BlockWeight,
            spec.Protocol,
            EncryptedDnsBypassPolicy.EncryptedDnsPort,
            null));

        return new Port853FilterPlan(
            spec.ManagedRuleId,
            spec.Protocol,
            EncryptedDnsBypassPolicy.EncryptedDnsPort,
            exemptPaths,
            filters);
    }

    private static List<string> DiscoverDefaultExemptExecutablePaths()
    {
        var results = new List<string>();

        // 1. LockTier's own current executable and installed service binary.
        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) && File.Exists(Environment.ProcessPath))
        {
            results.Add(Environment.ProcessPath);
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var serviceExe = Path.Combine(programFiles, "LockTier", "Service", "LockTier.Service.exe");
            if (File.Exists(serviceExe))
            {
                results.Add(serviceExe);
            }
        }

        // 2. OS DNS resolver (dnscache runs inside svchost.exe).
        var sysDir = Environment.SystemDirectory;
        if (!string.IsNullOrWhiteSpace(sysDir))
        {
            var svchost = Path.Combine(sysDir, "svchost.exe");
            if (File.Exists(svchost))
            {
                results.Add(svchost);
            }
        }

        return results;
    }

    private static List<(string ProcessName, string? AppPath)> EnumerateRunningProcessesBestEffort()
    {
        var results = new List<(string, string?)>();
        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch
        {
            return results;
        }

        foreach (var proc in processes)
        {
            using (proc)
            {
                try
                {
                    var name = proc.ProcessName;
                    // Only dynamically enumerate known VPN executables; LockTier binaries and
                    // canonical System32\svchost.exe are anchored statically above.
                    if (!EncryptedDnsBypassPolicy.IsKnownVpnProcessName(name))
                    {
                        continue;
                    }

                    string? path = null;
                    try
                    {
                        path = proc.MainModule?.FileName;
                    }
                    catch
                    {
                        // Protected/elevated process whose MainModule is inaccessible.
                    }

                    if (!string.IsNullOrWhiteSpace(path) &&
                        EncryptedDnsBypassPolicy.IsExemptProcess(name, path))
                    {
                        results.Add((name, path));
                    }
                }
                catch
                {
                    // Process exited during enumeration.
                }
            }
        }

        return results;
    }
}

/// <summary>
/// Production Windows Filtering Platform (WFP) enforcer for LockTier's port-853 DoT/DoQ bypass
/// guard. Installs higher-weight <c>FWP_ACTION_PERMIT</c> filters for LockTier, <c>svchost.exe</c>
/// (<c>dnscache</c>), and active VPN processes alongside a lower-weight <c>FWP_ACTION_BLOCK</c>
/// filter for TCP/UDP port 853 inside LockTier's dedicated WFP sublayer.
/// </summary>
internal sealed class WfpEncryptedDnsBypassEnforcer : IWindowsEncryptedDnsBypassEnforcer
{
    public static WfpEncryptedDnsBypassEnforcer Instance { get; } = new();

    private const uint RpcCAuthnWinnt = 10;
    private const uint ErrorSuccess = 0;
    private const uint FwpEFilterNotFound = 0x80320003;
    private const uint FwpESubLayerNotFound = 0x80320007;
    private const uint FwpEAlreadyExists = 0x80320009;

    internal const uint FwpActionBlock = 0x00000001 | 0x00001000;
    internal const uint FwpActionPermit = 0x00000002 | 0x00001000;

    internal const int FwpDataUint8 = 1;
    internal const int FwpDataUint16 = 2;
    internal const int FwpDataUint64 = 4;
    internal const int FwpDataByteBlob = 12;

    internal const int FwpMatchEqual = 0;

    private const byte IpProtoTcp = 6;
    private const byte IpProtoUdp = 17;

    private static readonly Guid SubLayerKey = new("85300000-4c4f-434b-5449-455257465001");
    private static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ConditionAleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    private const int MaxPermitSlotsPerRule = 64;

    public RuleApplyResult Apply(RuleSpec spec)
    {
        var plan = Port853FilterPlan.Build(spec);
        var osRuleName = OwnedRuleName.Create(spec.ManagedRuleId, spec.Direction);

        var openStatus = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out var engine);
        if (openStatus != ErrorSuccess)
        {
            return Failed(spec.ManagedRuleId, "wfp.open_failed", $"FwpmEngineOpen0 failed with 0x{openStatus:X8}.");
        }

        try
        {
            var txStatus = FwpmTransactionBegin0(engine, 0);
            if (txStatus != ErrorSuccess)
            {
                return Failed(spec.ManagedRuleId, "wfp.tx_begin_failed", $"FwpmTransactionBegin0 failed with 0x{txStatus:X8}.");
            }

            try
            {
                var subLayerStatus = EnsureSubLayer(engine);
                if (subLayerStatus != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(spec.ManagedRuleId, "wfp.sublayer_failed", $"FwpmSubLayerAdd0 failed with 0x{subLayerStatus:X8}.");
                }

                // Clear any previous filters for this rule ID before adding fresh ones.
                DeleteRuleFilters(engine, spec.ManagedRuleId);

                var ipProto = spec.Protocol == NetworkProtocol.Udp ? IpProtoUdp : IpProtoTcp;

                // 1. Add higher-weight PERMIT filters for every exempt executable path (IPv4 + IPv6).
                var permitSlot = 0;
                var hasCurrentProcessPath = !string.IsNullOrWhiteSpace(Environment.ProcessPath);
                var ownLockTierPermitAdded = false;
                foreach (var exemptPath in plan.ExemptAppPaths)
                {
                    if (permitSlot >= MaxPermitSlotsPerRule)
                    {
                        break;
                    }

                    var isCurrentProcess = hasCurrentProcessPath &&
                        string.Equals(exemptPath, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase);
                    var isOwnLockTier = hasCurrentProcessPath
                        ? isCurrentProcess
                        : ProtectedProcesses.IsOwnLockTierBinary(exemptPath);

                    var appIdStatus = FwpmGetAppIdFromFileName0(exemptPath, out var appIdBlobPtr);
                    if (appIdStatus != ErrorSuccess || appIdBlobPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    try
                    {
                        var v4Key = DeriveFilterKey(spec.ManagedRuleId, isV6: false, isBlock: false, slot: permitSlot);
                        var v6Key = DeriveFilterKey(spec.ManagedRuleId, isV6: true, isBlock: false, slot: permitSlot);
                        var s4 = AddFilter(engine, v4Key, LayerAleAuthConnectV4, FwpActionPermit, Port853FilterPlan.PermitWeight, ipProto, (ushort)plan.RemotePort, appIdBlobPtr, $"LockTier Port-853 Exempt Permit ({Path.GetFileName(exemptPath)})");
                        var s6 = AddFilter(engine, v6Key, LayerAleAuthConnectV6, FwpActionPermit, Port853FilterPlan.PermitWeight, ipProto, (ushort)plan.RemotePort, appIdBlobPtr, $"LockTier Port-853 Exempt Permit ({Path.GetFileName(exemptPath)})");
                        if (s4 != ErrorSuccess || s6 != ErrorSuccess)
                        {
                            _ = FwpmTransactionAbort0(engine);
                            return Failed(spec.ManagedRuleId, "wfp.permit_add_failed", $"Failed adding WFP permit filter for '{exemptPath}' (v4=0x{s4:X8}, v6=0x{s6:X8}).");
                        }

                        if (isOwnLockTier)
                        {
                            ownLockTierPermitAdded = true;
                        }

                        permitSlot++;
                    }
                    finally
                    {
                        FwpmFreeMemory0(ref appIdBlobPtr);
                    }
                }

                // Never install a global port-853 block filter if LockTier's own AppId could not be
                // resolved and permitted, as that would lock out LockTier's own upstream DNS traffic.
                if (!ownLockTierPermitAdded)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(
                        spec.ManagedRuleId,
                        "wfp.own_appid_unresolved",
                        "Refusing to install port-853 block filter because LockTier's own AppId could not be resolved for permit exemption.");
                }

                // 2. Add lower-weight BLOCK filter for TCP/UDP port 853 (IPv4 + IPv6).
                var blockV4Key = DeriveFilterKey(spec.ManagedRuleId, isV6: false, isBlock: true, slot: 0);
                var blockV6Key = DeriveFilterKey(spec.ManagedRuleId, isV6: true, isBlock: true, slot: 0);
                var b4 = AddFilter(engine, blockV4Key, LayerAleAuthConnectV4, FwpActionBlock, Port853FilterPlan.BlockWeight, ipProto, (ushort)plan.RemotePort, IntPtr.Zero, spec.Description ?? "LockTier Port-853 Bypass Block");
                var b6 = AddFilter(engine, blockV6Key, LayerAleAuthConnectV6, FwpActionBlock, Port853FilterPlan.BlockWeight, ipProto, (ushort)plan.RemotePort, IntPtr.Zero, spec.Description ?? "LockTier Port-853 Bypass Block");
                if (b4 != ErrorSuccess || b6 != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(spec.ManagedRuleId, "wfp.block_add_failed", $"Failed adding WFP port-853 block filter (v4=0x{b4:X8}, v6=0x{b6:X8}).");
                }

                var commitStatus = FwpmTransactionCommit0(engine);
                if (commitStatus != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(spec.ManagedRuleId, "wfp.tx_commit_failed", $"FwpmTransactionCommit0 failed with 0x{commitStatus:X8}.");
                }

                return new RuleApplyResult
                {
                    Success = true,
                    ManagedRuleId = spec.ManagedRuleId,
                    State = RuleState.Applied,
                    OsRuleName = osRuleName,
                    VerifiedUtc = DateTimeOffset.UtcNow,
                };
            }
            catch
            {
                _ = FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            _ = FwpmEngineClose0(engine);
        }
    }

    public RuleApplyResult Remove(Guid managedRuleId)
    {
        var openStatus = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out var engine);
        if (openStatus != ErrorSuccess)
        {
            return Failed(managedRuleId, "wfp.open_failed", $"FwpmEngineOpen0 failed with 0x{openStatus:X8}.");
        }

        try
        {
            var txStatus = FwpmTransactionBegin0(engine, 0);
            if (txStatus != ErrorSuccess)
            {
                return Failed(managedRuleId, "wfp.tx_begin_failed", $"FwpmTransactionBegin0 failed with 0x{txStatus:X8}.");
            }

            try
            {
                var deleteStatus = DeleteRuleFilters(engine, managedRuleId);
                if (deleteStatus != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(managedRuleId, "wfp.filter_delete_failed", $"FwpmFilterDeleteByKey0 failed with 0x{deleteStatus:X8}.");
                }

                var commitStatus = FwpmTransactionCommit0(engine);
                if (commitStatus != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(managedRuleId, "wfp.tx_commit_failed", $"FwpmTransactionCommit0 failed with 0x{commitStatus:X8}.");
                }

                return new RuleApplyResult
                {
                    Success = true,
                    ManagedRuleId = managedRuleId,
                    State = RuleState.Desired,
                    VerifiedUtc = DateTimeOffset.UtcNow,
                };
            }
            catch
            {
                _ = FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            _ = FwpmEngineClose0(engine);
        }
    }

    public EffectiveRuleReport Verify(RuleSpec spec)
    {
        var openStatus = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out var engine);
        if (openStatus != ErrorSuccess)
        {
            return new EffectiveRuleReport
            {
                ManagedRuleId = spec.ManagedRuleId,
                PresentInOs = false,
                MatchesSpec = false,
                EffectiveAction = null,
                Notes = [$"Could not open WFP engine (0x{openStatus:X8})."],
            };
        }

        try
        {
            var blockV4Key = DeriveFilterKey(spec.ManagedRuleId, isV6: false, isBlock: true, slot: 0);
            var blockV6Key = DeriveFilterKey(spec.ManagedRuleId, isV6: true, isBlock: true, slot: 0);
            var hasV4 = FilterExists(engine, blockV4Key);
            var hasV6 = FilterExists(engine, blockV6Key);
            var present = hasV4 && hasV6;

            return new EffectiveRuleReport
            {
                ManagedRuleId = spec.ManagedRuleId,
                PresentInOs = present,
                MatchesSpec = present,
                EffectiveAction = present ? FirewallAction.Block : null,
                Notes = present ? [] : ["WFP port-853 filter is not present in LockTier sublayer."],
            };
        }
        finally
        {
            _ = FwpmEngineClose0(engine);
        }
    }

    public RuleApplyResult RemoveAllAndDeleteSubLayer()
    {
        var openStatus = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out var engine);
        if (openStatus != ErrorSuccess)
        {
            return Failed(EncryptedDnsBypassPolicy.OutboundTcpRuleId, "wfp.open_failed", $"FwpmEngineOpen0 failed with 0x{openStatus:X8}.");
        }

        try
        {
            var txStatus = FwpmTransactionBegin0(engine, 0);
            if (txStatus != ErrorSuccess)
            {
                return Failed(EncryptedDnsBypassPolicy.OutboundTcpRuleId, "wfp.tx_begin_failed", $"FwpmTransactionBegin0 failed with 0x{txStatus:X8}.");
            }

            try
            {
                DeleteRuleFilters(engine, EncryptedDnsBypassPolicy.OutboundTcpRuleId);
                DeleteRuleFilters(engine, EncryptedDnsBypassPolicy.OutboundUdpRuleId);

                var subLayerKey = SubLayerKey;
                var subLayerStatus = FwpmSubLayerDeleteByKey0(engine, ref subLayerKey);
                if (subLayerStatus != ErrorSuccess && subLayerStatus != FwpESubLayerNotFound)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(
                        EncryptedDnsBypassPolicy.OutboundTcpRuleId,
                        "wfp.sublayer_delete_failed",
                        $"FwpmSubLayerDeleteByKey0 failed with 0x{subLayerStatus:X8}.");
                }

                var commitStatus = FwpmTransactionCommit0(engine);
                if (commitStatus != ErrorSuccess)
                {
                    _ = FwpmTransactionAbort0(engine);
                    return Failed(EncryptedDnsBypassPolicy.OutboundTcpRuleId, "wfp.tx_commit_failed", $"FwpmTransactionCommit0 failed with 0x{commitStatus:X8}.");
                }

                return new RuleApplyResult
                {
                    Success = true,
                    ManagedRuleId = EncryptedDnsBypassPolicy.OutboundTcpRuleId,
                    State = RuleState.Desired,
                    VerifiedUtc = DateTimeOffset.UtcNow,
                };
            }
            catch
            {
                _ = FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            _ = FwpmEngineClose0(engine);
        }
    }

    private static uint EnsureSubLayer(IntPtr engine)
    {
        var key = SubLayerKey;
        var getStatus = FwpmSubLayerGetByKey0(engine, ref key, out var existingPtr);
        if (getStatus == ErrorSuccess)
        {
            if (existingPtr != IntPtr.Zero)
            {
                FwpmFreeMemory0(ref existingPtr);
            }

            return ErrorSuccess;
        }

        if (getStatus != FwpESubLayerNotFound)
        {
            return getStatus;
        }

        var subLayer = new FwpmSubLayer0
        {
            subLayerKey = SubLayerKey,
            displayData = new FwpmDisplayData0
            {
                name = "LockTier Encrypted DNS Bypass Guard",
                description = "Exempt-aware WFP sublayer for LockTier Privacy Shield port-853 DoT/DoQ bypass blocking.",
            },
            flags = 0,
            weight = 0x7FFF,
        };

        var addStatus = FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
        return addStatus == FwpEAlreadyExists ? ErrorSuccess : addStatus;
    }

    private static uint DeleteRuleFilters(IntPtr engine, Guid managedRuleId)
    {
        var firstError = ErrorSuccess;
        foreach (var isV6 in new[] { false, true })
        {
            var blockKey = DeriveFilterKey(managedRuleId, isV6, isBlock: true, slot: 0);
            var blockStatus = FwpmFilterDeleteByKey0(engine, ref blockKey);
            if (blockStatus != ErrorSuccess && blockStatus != FwpEFilterNotFound && firstError == ErrorSuccess)
            {
                firstError = blockStatus;
            }

            // Iterate ALL permit slots 0..MaxPermitSlotsPerRule-1 (never early-break on first NotFound,
            // which would leave higher-indexed permit filters orphaned if a lower slot was missing).
            for (var slot = 0; slot < MaxPermitSlotsPerRule; slot++)
            {
                var permitKey = DeriveFilterKey(managedRuleId, isV6, isBlock: false, slot: slot);
                var status = FwpmFilterDeleteByKey0(engine, ref permitKey);
                if (status != ErrorSuccess && status != FwpEFilterNotFound && firstError == ErrorSuccess)
                {
                    firstError = status;
                }
            }
        }

        return firstError;
    }

    private static bool FilterExists(IntPtr engine, Guid filterKey)
    {
        var key = filterKey;
        var status = FwpmFilterGetByKey0(engine, ref key, out var ptr);
        if (status == ErrorSuccess)
        {
            if (ptr != IntPtr.Zero)
            {
                FwpmFreeMemory0(ref ptr);
            }

            return true;
        }

        return false;
    }

    private static uint AddFilter(
        IntPtr engine,
        Guid filterKey,
        Guid layerKey,
        uint actionType,
        ulong weightValue,
        byte ipProtocol,
        ushort remotePort,
        IntPtr appIdBlobPtr,
        string displayName)
    {
        var conditionCount = appIdBlobPtr != IntPtr.Zero ? 3 : 2;
        var conditions = new FwpmFilterCondition0[conditionCount];

        conditions[0] = new FwpmFilterCondition0
        {
            fieldKey = ConditionIpProtocol,
            matchType = FwpMatchEqual,
            conditionValue = new FwpConditionValue0
            {
                type = FwpDataUint8,
                uint8 = ipProtocol,
            },
        };

        conditions[1] = new FwpmFilterCondition0
        {
            fieldKey = ConditionIpRemotePort,
            matchType = FwpMatchEqual,
            conditionValue = new FwpConditionValue0
            {
                type = FwpDataUint16,
                uint16 = remotePort,
            },
        };

        if (appIdBlobPtr != IntPtr.Zero)
        {
            conditions[2] = new FwpmFilterCondition0
            {
                fieldKey = ConditionAleAppId,
                matchType = FwpMatchEqual,
                conditionValue = new FwpConditionValue0
                {
                    type = FwpDataByteBlob,
                    ptr = appIdBlobPtr,
                },
            };
        }

        var weightPtr = Marshal.AllocHGlobal(sizeof(ulong));
        var condSize = Marshal.SizeOf<FwpmFilterCondition0>();
        var condPtr = Marshal.AllocHGlobal(condSize * conditionCount);
        try
        {
            Marshal.WriteInt64(weightPtr, unchecked((long)weightValue));
            for (var i = 0; i < conditionCount; i++)
            {
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);
            }

            var filter = new FwpmFilter0
            {
                filterKey = filterKey,
                displayData = new FwpmDisplayData0
                {
                    name = displayName,
                    description = "LockTier managed WFP port-853 filter.",
                },
                flags = 0,
                layerKey = layerKey,
                subLayerKey = SubLayerKey,
                weight = new FwpValue0
                {
                    type = FwpDataUint64,
                    ptr = weightPtr,
                },
                numFilterConditions = (uint)conditionCount,
                filterCondition = condPtr,
                action = new FwpmAction0
                {
                    type = actionType,
                },
            };

            return FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        }
        finally
        {
            Marshal.FreeHGlobal(weightPtr);
            Marshal.FreeHGlobal(condPtr);
        }
    }

    internal static Guid DeriveFilterKey(Guid managedRuleId, bool isV6, bool isBlock, int slot)
    {
        var bytes = managedRuleId.ToByteArray();
        bytes[12] = (byte)(isV6 ? 0x06 : 0x04);
        bytes[13] = (byte)(isBlock ? 0xB0 : 0xA0);
        bytes[14] = (byte)((slot >> 8) & 0xFF);
        bytes[15] = (byte)(slot & 0xFF);
        return new Guid(bytes);
    }

    private static RuleApplyResult Failed(Guid id, string code, string message) => new()
    {
        Success = false,
        ManagedRuleId = id,
        State = RuleState.Failed,
        ErrorCode = code,
        ErrorMessage = message,
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct FwpmDisplayData0
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? name;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid subLayerKey;
        public FwpmDisplayData0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FwpByteBlob providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FwpByteBlob
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct FwpValue0
    {
        [FieldOffset(0)]
        public int type;
        [FieldOffset(8)]
        public IntPtr ptr;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct FwpConditionValue0
    {
        [FieldOffset(0)]
        public int type;
        [FieldOffset(8)]
        public byte uint8;
        [FieldOffset(8)]
        public ushort uint16;
        [FieldOffset(8)]
        public IntPtr ptr;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FwpmFilterCondition0
    {
        public Guid fieldKey;
        public int matchType;
        public FwpConditionValue0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FwpmAction0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    internal struct FwpmFilterContext0
    {
        [FieldOffset(0)]
        public ulong rawContext;
        [FieldOffset(0)]
        public Guid providerContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FwpmFilter0
    {
        public Guid filterKey;
        public FwpmDisplayData0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FwpByteBlob providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FwpValue0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FwpmAction0 action;
        public FwpmFilterContext0 context;
        public IntPtr reserved;
        public ulong filterId;
        public FwpValue0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr subLayer);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr filter);
}
