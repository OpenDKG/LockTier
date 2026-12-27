// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Persistence;

/// <summary>
/// Rejects paths that traverse a junction or symbolic link. Legacy migration moves machine state
/// between directories, so following a link a standard user planted would import their files into
/// ProgramData with the user's ACL.
/// </summary>
internal static class PathSafety
{
    public static bool IsReparsePointInPath(string? path) =>
        LockTier.Contracts.PathSafety.IsReparsePointInPath(path);
}
