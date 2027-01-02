// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Firewall;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// Serialises rule changes through validate -> pending -> apply -> read-back -> applied/failed and
/// writes an audit row for every step. It never deletes or edits a rule it does not own.
/// </summary>
public sealed partial class FirewallRuleCoordinator(
    IFirewallPolicyAdapter adapter,
    HistoryStore store,
    ILogger<FirewallRuleCoordinator> logger,
    Func<LockTier.Core.EnterpriseManagedPolicy>? loadManagedPolicy = null) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    private readonly Func<LockTier.Core.EnterpriseManagedPolicy> _loadManagedPolicy = loadManagedPolicy ??
        (() => LockTier.Core.EnterpriseManagedPolicy.Load(
            LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment()));

    public void Dispose() => _gate.Dispose();

    [LoggerMessage(EventId = 4001, Level = LogLevel.Warning, Message = "Firewall rule apply failed")]
    private static partial void LogApplyFailure(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4002, Level = LogLevel.Warning, Message = "Firewall rule removal failed")]
    private static partial void LogRemoveFailure(ILogger logger, Exception exception);

    public async Task<RuleApplyResult> ApplyAsync(
        RuleSpec spec,
        string actorSid,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        spec = spec with { CreatedBy = actorSid };

        var validation = RuleSpecValidator.Validate(spec);
        if (!validation.IsValid)
        {
            return Failed(
                spec.ManagedRuleId,
                "rule.invalid",
                string.Join("; ", validation.Errors.Select(error => $"{error.Code}: {error.Message}")));
        }

        if (spec.Direction == FirewallDirection.Outbound &&
            spec.Action == FirewallAction.Block &&
            ProtectedProcesses.IsCriticalSystemProcess(null, spec.AppPath) &&
            !IsInternalOsBoundaryCanary(spec))
        {
            return Failed(
                spec.ManagedRuleId,
                "rule.protected_process",
                ProtectedProcesses.BlockRefusal(null, spec.AppPath));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            var managedPolicy = _loadManagedPolicy();
            if (managedPolicy.IsEnforced && managedPolicy.LockProtectionOn)
            {
                var stored = (await store.ListFirewallRulesAsync(cancellationToken).ConfigureAwait(false))
                    .FirstOrDefault(rule => rule.ManagedRuleId == spec.ManagedRuleId);
                if (stored is not null)
                {
                    var isInternalRule = EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRuleId(spec.ManagedRuleId)
                        || IsInternalOsBoundaryCanary(stored.Spec)
                        || EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRule(stored.Spec);
                    if (!isInternalRule && IsWeakeningBlockRule(stored.Spec, spec))
                    {
                        return Failed(
                            spec.ManagedRuleId,
                            "rule.mdm_locked",
                            "Existing block firewall rules cannot be weakened or disabled while Enterprise Managed Policy (lockProtectionOn) is active.");
                    }
                }
            }

            var pending = new ManagedRule
            {
                ManagedRuleId = spec.ManagedRuleId,
                OsRuleName = OwnedRuleName.Create(spec.ManagedRuleId, spec.Direction),
                Spec = spec,
                State = RuleState.Pending,
            };

            await store.SaveFirewallRuleAsync(pending, actorSid, "rule.apply", "pending", null, cancellationToken)
                .ConfigureAwait(false);

            try
            {
                var result = await adapter.UpsertOwnedRuleAsync(spec, cancellationToken).ConfigureAwait(false);

                if (result.Success)
                {
                    // An adapter that publishes to a separate enforcement component (macOS filter)
                    // answers Pending until that component acknowledged the rule; the audit record
                    // must not say "applied" before it did. Windows applies synchronously and
                    // always returns Applied here.
                    var verified = result.State != RuleState.Pending;
                    var applied = pending with
                    {
                        State = verified ? RuleState.Applied : RuleState.Pending,
                        LastVerifiedUtc = verified ? result.VerifiedUtc ?? DateTimeOffset.UtcNow : null,
                    };

                    await store.SaveFirewallRuleAsync(
                            applied,
                            actorSid,
                            "rule.apply",
                            verified ? "applied" : "pending",
                            verified ? null : result.ErrorMessage,
                            cancellationToken)
                        .ConfigureAwait(false);
                    return result;
                }

                var failed = pending with
                {
                    State = RuleState.Failed,
                    LastErrorCode = result.ErrorCode,
                };

                await store.SaveFirewallRuleAsync(failed, actorSid, "rule.apply", "failed", result.ErrorMessage, cancellationToken)
                    .ConfigureAwait(false);
                return result;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                var canceled = pending with
                {
                    State = RuleState.Failed,
                    LastErrorCode = "rule.apply_canceled",
                };

                await store.SaveFirewallRuleAsync(
                        canceled,
                        actorSid,
                        "rule.apply",
                        "canceled",
                        "Rule apply was canceled.",
                        CancellationToken.None)
                    .ConfigureAwait(false);
                throw;
            }
#pragma warning disable CA1031 // The adapter boundary must turn any failure into an audited result.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogApplyFailure(logger, exception);

                var failed = pending with
                {
                    State = RuleState.Failed,
                    LastErrorCode = "rule.apply_exception",
                };

                await store.SaveFirewallRuleAsync(
                        failed,
                        actorSid,
                        "rule.apply",
                        "failed",
                        exception.Message,
                        CancellationToken.None)
                    .ConfigureAwait(false);
                return Failed(spec.ManagedRuleId, "rule.apply_exception", exception.Message);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<RuleApplyResult> RemoveAsync(
        Guid managedRuleId,
        string actorSid,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        if (managedRuleId == Guid.Empty)
        {
            return Failed(Guid.Empty, "rule.id.empty", "Managed rule id must not be empty.");
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            var managedPolicy = _loadManagedPolicy();
            if (managedPolicy.IsEnforced && managedPolicy.LockProtectionOn)
            {
                var stored = (await store.ListFirewallRulesAsync(cancellationToken).ConfigureAwait(false))
                    .FirstOrDefault(rule => rule.ManagedRuleId == managedRuleId);
                var isInternalRule = EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRuleId(managedRuleId)
                    || (stored is not null &&
                        (IsInternalOsBoundaryCanary(stored.Spec) ||
                         EncryptedDnsBypassPolicy.IsEncryptedDnsBypassRule(stored.Spec)));
                if (!isInternalRule)
                {
                    return Failed(
                        managedRuleId,
                        "rule.mdm_locked",
                        "Firewall rules cannot be removed while Enterprise Managed Policy (lockProtectionOn) is active.");
                }
            }

            try
            {
                var result = await adapter.RemoveOwnedRuleAsync(managedRuleId, cancellationToken).ConfigureAwait(false);
                if (result.Success)
                {
                    await store.DeleteFirewallRuleAsync(managedRuleId, actorSid, "removed", null, cancellationToken)
                        .ConfigureAwait(false);
                    return result;
                }

                await store.RecordFirewallRuleRemovalFailureAsync(
                    managedRuleId,
                    actorSid,
                    result.ErrorCode,
                    result.ErrorMessage,
                    cancellationToken).ConfigureAwait(false);
                return result;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await store.RecordFirewallRuleRemovalFailureAsync(
                    managedRuleId,
                    actorSid,
                    "rule.remove_canceled",
                    "Rule removal was canceled.",
                    CancellationToken.None).ConfigureAwait(false);
                throw;
            }
#pragma warning disable CA1031 // The adapter boundary must turn any failure into an audited result.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogRemoveFailure(logger, exception);
                await store.RecordFirewallRuleRemovalFailureAsync(
                    managedRuleId,
                    actorSid,
                    "rule.remove_exception",
                    exception.Message,
                    CancellationToken.None).ConfigureAwait(false);
                return Failed(managedRuleId, "rule.remove_exception", exception.Message);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<EffectiveRuleReport> VerifyAsync(Guid managedRuleId, CancellationToken cancellationToken)
    {
        if (managedRuleId == Guid.Empty)
        {
            return new EffectiveRuleReport
            {
                ManagedRuleId = Guid.Empty,
                PresentInOs = false,
                MatchesSpec = false,
                EffectiveAction = null,
                Notes = ["Managed rule id must not be empty."],
            };
        }

        var stored = (await store.ListFirewallRulesAsync(cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(rule => rule.ManagedRuleId == managedRuleId);
        if (stored is null)
        {
            return new EffectiveRuleReport
            {
                ManagedRuleId = managedRuleId,
                PresentInOs = false,
                MatchesSpec = false,
                EffectiveAction = null,
                Notes = ["No stored specification exists for this managed rule id."],
            };
        }

        return await adapter.VerifyAsync(stored.Spec, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies live OS presence directly against a caller-supplied <see cref="RuleSpec"/> without
    /// requiring a matching SQLite row, so orphaned OS filters (such as port-853 WFP filters after
    /// DB reset or crash) can still be detected and cleaned up.
    /// </summary>
    public async Task<EffectiveRuleReport> VerifySpecAsync(RuleSpec spec, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.ManagedRuleId == Guid.Empty)
        {
            return new EffectiveRuleReport
            {
                ManagedRuleId = Guid.Empty,
                PresentInOs = false,
                MatchesSpec = false,
                EffectiveAction = null,
                Notes = ["Managed rule id must not be empty."],
            };
        }

        return await adapter.VerifyAsync(spec, cancellationToken).ConfigureAwait(false);
    }

    public Task<IReadOnlyList<ManagedRule>> ListAsync(CancellationToken cancellationToken) =>
        store.ListFirewallRulesAsync(cancellationToken);

    private static bool IsWeakeningBlockRule(RuleSpec existing, RuleSpec proposed)
    {
        if (existing.Action != FirewallAction.Block || !existing.Enabled)
        {
            return false;
        }

        if (proposed.Action != FirewallAction.Block ||
            !proposed.Enabled ||
            proposed.Direction != existing.Direction ||
            !string.Equals(proposed.AppPath, existing.AppPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Narrowing profiles (dropping any previously blocked profile).
        if ((existing.Profiles & ~proposed.Profiles) != 0)
        {
            return true;
        }

        // Narrowing or switching protocol (only widening to Any or keeping the same protocol is allowed).
        if (proposed.Protocol != NetworkProtocol.Any && proposed.Protocol != existing.Protocol)
        {
            return true;
        }

        // Narrowing remote addresses (empty means "any").
        if (existing.RemoteAddresses.Count == 0)
        {
            if (proposed.RemoteAddresses.Count > 0)
            {
                return true;
            }
        }
        else if (proposed.RemoteAddresses.Count > 0)
        {
            var proposedAddresses = new HashSet<string>(
                proposed.RemoteAddresses.Select(static addr => addr.Trim()),
                StringComparer.OrdinalIgnoreCase);
            foreach (var addr in existing.RemoteAddresses)
            {
                if (!proposedAddresses.Contains(addr.Trim()))
                {
                    return true;
                }
            }
        }

        // Narrowing remote ports (null/whitespace means "any").
        if (string.IsNullOrWhiteSpace(existing.RemotePorts))
        {
            if (!string.IsNullOrWhiteSpace(proposed.RemotePorts))
            {
                return true;
            }
        }
        else if (!string.IsNullOrWhiteSpace(proposed.RemotePorts))
        {
            var proposedPorts = new HashSet<string>(
                proposed.RemotePorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.OrdinalIgnoreCase);
            foreach (var port in existing.RemotePorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!proposedPorts.Contains(port))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsInternalOsBoundaryCanary(RuleSpec spec)
    {
        var ownPath = Environment.ProcessPath;
        var isOwnServiceOrProcess =
            (!string.IsNullOrWhiteSpace(ownPath) &&
             string.Equals(spec.AppPath, ownPath, StringComparison.OrdinalIgnoreCase)) ||
            ProtectedProcesses.IsOwnLockTierBinary(spec.AppPath);
        return isOwnServiceOrProcess &&
               spec.Protocol == NetworkProtocol.Tcp &&
               spec.RemoteAddresses is [OsBoundaryCanary.CanaryRemoteAddress] &&
               string.Equals(
                   spec.RemotePorts,
                   OsBoundaryCanary.CanaryRemotePort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                   StringComparison.Ordinal);
    }

    private static RuleApplyResult Failed(Guid id, string code, string message) => new()
    {
        Success = false,
        ManagedRuleId = id,
        State = RuleState.Failed,
        ErrorCode = code,
        ErrorMessage = message,
    };
}
