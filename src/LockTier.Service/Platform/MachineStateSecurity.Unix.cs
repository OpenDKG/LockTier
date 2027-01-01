// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Service;

/// <summary>
/// Unix counterpart of the Windows <c>MachineStateSecurity</c> (ProgramData ACLs, protected
/// service image). Delegates symlink/reparse checks to the canonical
/// <see cref="LockTier.Contracts.PathSafety.IsReparsePointInPath"/> so dangling symlinks
/// fail closed and Linux merged-/usr symlinks are handled consistently across platforms.
/// </summary>
internal static class MachineStateSecurity
{
    /// <summary>True when the path or any parent is a symbolic link.</summary>
    public static bool IsReparsePointInPath(string? path) =>
        LockTier.Contracts.PathSafety.IsReparsePointInPath(path);
}
