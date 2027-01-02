// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.AccessControl;
using System.Security.Principal;

namespace LockTier.Service;

/// <summary>
/// Owns the machine-wide paths the SYSTEM service depends on. The service image must live where a
/// medium-integrity process cannot replace it, and ProgramData must not be plantable before the
/// service creates it. Both are enforced here with explicit ACLs and reparse-point rejection.
/// </summary>
internal static class MachineStateSecurity
{
    public static string ProgramDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier");

    public static string ProgramFilesInstallDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "LockTier");

    public static string ServiceDirectory => Path.Combine(
        ProgramFilesInstallDirectory,
        "Service");

    public static string ServiceImagePath => Path.Combine(ServiceDirectory, "LockTier.Service.exe");

    /// <summary>
    /// True when <paramref name="directoryPath"/> is <c>%ProgramFiles%\LockTier</c> or a
    /// non-reparse subdirectory beneath it (such as <c>%ProgramFiles%\LockTier\Service</c>).
    /// Rejects user-writable locations like <c>%LOCALAPPDATA%\Programs\LockTier</c> so the
    /// LocalSystem service can never execute or load DLLs from a user-writable directory.
    /// </summary>
    internal static bool IsProtectedProgramFilesInstall(string? directoryPath) =>
        IsProtectedProgramFilesInstall(
            directoryPath,
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

    internal static bool IsProtectedProgramFilesInstall(string? directoryPath, string? programFilesRoot)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || string.IsNullOrWhiteSpace(programFilesRoot))
        {
            return false;
        }

        try
        {
            if (directoryPath.StartsWith(@"\\", StringComparison.Ordinal) ||
                directoryPath.StartsWith("//", StringComparison.Ordinal))
            {
                return false;
            }

            var fullDir = Path.GetFullPath(directoryPath)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var fullRoot = Path.GetFullPath(Path.Combine(programFilesRoot, "LockTier"))
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            var isUnderRoot = string.Equals(fullDir, fullRoot, StringComparison.OrdinalIgnoreCase) ||
                              fullDir.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
            if (!isUnderRoot)
            {
                return false;
            }

            return !IsReparsePointInPath(fullDir);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException)
        {
            return false;
        }
    }

    public static bool IsRunningAsSystem()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }

    /// <summary>True when the path or any parent is a junction/symlink (including dangling links).</summary>
    public static bool IsReparsePointInPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows())
        {
            return false;
        }

        return LockTier.Contracts.PathSafety.IsReparsePointInPath(path);
    }

    private static readonly string[] UserReadableProgramDataFiles =
    [
        "managed-policy.json",
        "license.key",
        "agent-guard-mode.txt",
    ];

    private static readonly HashSet<string> UserReadableProgramDataFileSet =
        new(UserReadableProgramDataFiles, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Creates or repairs %ProgramData%\LockTier as SYSTEM + Administrators only, recursively
    /// hardening subdirectories and files and failing closed if any reparse point is encountered.
    /// Grants standard Users read-only access (no write) solely to <c>managed-policy.json</c> and
    /// <c>license.key</c> (with non-inherited traverse/read-attributes on the root folder) so
    /// non-elevated UI/CLI/hooks can evaluate Enterprise Managed Policy without hitting
    /// UnauthorizedAccessException fail-closed lockouts.
    /// </summary>
    public static void HardenProgramData(bool deepAudit = true)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var directory = ProgramDataDirectory;
        if (IsReparsePointInPath(directory))
        {
            throw new IOException($"Refusing to harden '{directory}' because a junction or symbolic link was detected in its path.");
        }

        // On normal boot, skip redundant recursive per-file SetAccessControl rewrites when the root
        // directory already has the expected protected ACL and no reparse points in its top-level entries;
        // a deep recursive audit runs asynchronously after the service host starts.
        if (!deepAudit && IsProgramDataRootHardened(directory))
        {
            foreach (var fileName in UserReadableProgramDataFiles)
            {
                var filePath = Path.Combine(directory, fileName);
                try
                {
                    if (File.Exists(filePath))
                    {
                        if (IsReparsePointInPath(filePath))
                        {
                            throw new IOException($"Refusing to harden reparse point file '{filePath}' inside protected LockTier directory.");
                        }

                        EnsureFileReadOnlyForUsers(filePath);
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                }
            }

            return;
        }

        // Apply Users: Traverse | ReadAttributes atomically on the root folder and Users: Read
        // directly on UserReadableProgramDataFiles during the tree walk so live UI/CLI processes
        // never observe a transient ACL-strip window.
        EnsureDirectory(directory, usersMayRead: false, usersMayTraverseOnly: true);
        HardenDirectoryTree(directory, usersMayRead: false, UserReadableProgramDataFileSet);
    }

    internal static bool IsProgramDataRootHardened(string directory)
    {
        if (!OperatingSystem.IsWindows() || !Directory.Exists(directory) || IsReparsePointInPath(directory))
        {
            return false;
        }

        try
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            if (!security.AreAccessRulesProtected)
            {
                return false;
            }

            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            var systemSid = SystemSid();
            var adminsSid = AdministratorsSid();
            var usersSid = UsersSid();
            if (owner is null || (!owner.Equals(systemSid) && !owner.Equals(adminsSid)))
            {
                return false;
            }

            var hasSystemFull = false;
            var hasAdminsFull = false;
            var hasUsersTraverse = false;
            var allowedUsersRights = FileSystemRights.Traverse | FileSystemRights.ReadAttributes | FileSystemRights.Synchronize;
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
            foreach (AuthorizationRule rawRule in rules)
            {
                if (rawRule is not FileSystemAccessRule rule)
                {
                    continue;
                }

                if (rule.AccessControlType != AccessControlType.Allow)
                {
                    return false;
                }

                var sid = rule.IdentityReference as SecurityIdentifier;
                if (sid is null)
                {
                    return false;
                }

                if (sid.Equals(systemSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                    {
                        hasSystemFull = true;
                    }
                }
                else if (sid.Equals(adminsSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                    {
                        hasAdminsFull = true;
                    }
                }
                else if (sid.Equals(usersSid))
                {
                    if ((rule.FileSystemRights & ~allowedUsersRights) != 0 ||
                        rule.InheritanceFlags != InheritanceFlags.None)
                    {
                        return false;
                    }

                    if ((rule.FileSystemRights & (FileSystemRights.Traverse | FileSystemRights.ReadAttributes)) ==
                        (FileSystemRights.Traverse | FileSystemRights.ReadAttributes))
                    {
                        hasUsersTraverse = true;
                    }
                }
                else
                {
                    return false;
                }
            }

            if (!hasSystemFull || !hasAdminsFull || !hasUsersTraverse)
            {
                return false;
            }

            // Ensure no top-level entry is a reparse point before skipping the synchronous deep walk.
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.None,
                IgnoreInaccessible = false,
            };
            foreach (var entry in Directory.EnumerateFileSystemEntries(directory, "*", options))
            {
                try
                {
                    if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Transient .tmp files created/renamed by concurrent service writes may vanish mid-walk.
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            return false;
        }
    }

    public static void EnsureProtectedInstallDirectory(string directoryPath, bool deepAudit = true)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (!IsProtectedProgramFilesInstall(directoryPath))
        {
            throw new UnauthorizedAccessException(
                $"Refusing to register or harden '{directoryPath}' as a protected service directory: it is outside Program Files\\LockTier or contains a reparse point.");
        }

        if (!deepAudit && IsProtectedInstallRootHardened(directoryPath))
        {
            return;
        }

        EnsureDirectory(directoryPath, usersMayRead: true);
        HardenDirectoryTree(directoryPath, usersMayRead: true);
    }

    public static void EnsureServiceImage(bool deepAudit = true)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (IsReparsePointInPath(ServiceDirectory) || IsReparsePointInPath(ServiceImagePath))
        {
            throw new IOException($"Refusing to harden '{ServiceDirectory}' because a junction or symbolic link was detected in its path.");
        }

        if (!deepAudit && IsProtectedInstallRootHardened(ServiceDirectory))
        {
            return;
        }

        // Users get ReadAndExecute only (NO write) so non-elevated uninstall-locktier.ps1 can
        // inspect C:\Program Files\LockTier\Service\LockTier.Service.exe instead of falling back
        // to user-writable %LOCALAPPDATA%.
        EnsureDirectory(ServiceDirectory, usersMayRead: true);
        HardenDirectoryTree(ServiceDirectory, usersMayRead: true);
    }

    /// <summary>
    /// Fast synchronous boot check for a Program Files service/install root: verifies ACL
    /// protection, SYSTEM/Administrators ownership, non-writable Users rights (ReadAndExecute
    /// only), and zero top-level reparse points so the recursive ~300-file tree walk can be
    /// deferred to <see cref="ServicePlatform.ScheduleDeepMachineStateAudit"/>.
    /// </summary>
    internal static bool IsProtectedInstallRootHardened(string directory)
    {
        if (!OperatingSystem.IsWindows() || !Directory.Exists(directory) || IsReparsePointInPath(directory))
        {
            return false;
        }

        try
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            if (!security.AreAccessRulesProtected)
            {
                return false;
            }

            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            var systemSid = SystemSid();
            var adminsSid = AdministratorsSid();
            var usersSid = UsersSid();
            if (owner is null || (!owner.Equals(systemSid) && !owner.Equals(adminsSid)))
            {
                return false;
            }

            var hasSystemFull = false;
            var hasAdminsFull = false;
            var allowedUsersRights = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
            foreach (AuthorizationRule rawRule in rules)
            {
                if (rawRule is not FileSystemAccessRule rule)
                {
                    continue;
                }

                if (rule.AccessControlType != AccessControlType.Allow)
                {
                    return false;
                }

                var sid = rule.IdentityReference as SecurityIdentifier;
                if (sid is null)
                {
                    return false;
                }

                if (sid.Equals(systemSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                    {
                        hasSystemFull = true;
                    }
                }
                else if (sid.Equals(adminsSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                    {
                        hasAdminsFull = true;
                    }
                }
                else if (sid.Equals(usersSid))
                {
                    if ((rule.FileSystemRights & ~allowedUsersRights) != 0)
                    {
                        return false;
                    }
                }
                else
                {
                    return false;
                }
            }

            if (!hasSystemFull || !hasAdminsFull)
            {
                return false;
            }

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.None,
                IgnoreInaccessible = false,
            };
            foreach (var entry in Directory.EnumerateFileSystemEntries(directory, "*", options))
            {
                try
                {
                    if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            return false;
        }
    }

    private static void HardenDirectoryTree(
        string rootDirectory,
        bool usersMayRead,
        HashSet<string>? userReadOnlyTopLevelFiles = null)
    {
        var pending = new Stack<string>();
        pending.Push(rootDirectory);
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.None,
            IgnoreInaccessible = false,
        };

        while (pending.Count > 0)
        {
            var currentDir = pending.Pop();
            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(currentDir, "*", options).ToArray();
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                continue;
            }

            foreach (var subDir in subDirs)
            {
                try
                {
                    if (IsReparsePointInPath(subDir))
                    {
                        throw new IOException($"Refusing to traverse reparse point '{subDir}' inside protected LockTier directory.");
                    }

                    EnsureDirectory(subDir, usersMayRead);
                    pending.Push(subDir);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Transient temp directories may vanish during background audit.
                }
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(currentDir, "*", options).ToArray();
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                continue;
            }

            var isRoot = string.Equals(currentDir, rootDirectory, StringComparison.OrdinalIgnoreCase);
            foreach (var file in files)
            {
                try
                {
                    if (IsReparsePointInPath(file))
                    {
                        throw new IOException($"Refusing to harden reparse point file '{file}' inside protected LockTier directory.");
                    }

                    if (isRoot &&
                        userReadOnlyTopLevelFiles is not null &&
                        userReadOnlyTopLevelFiles.Contains(Path.GetFileName(file)))
                    {
                        EnsureFileReadOnlyForUsers(file);
                    }
                    else
                    {
                        EnsureFile(file, usersMayRead);
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Transient .tmp files written atomically by live service workers may vanish mid-audit.
                }
            }
        }
    }

    public static void EnsureDirectory(string path, bool usersMayRead, bool usersMayTraverseOnly = false)
    {
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to apply ACL to reparse point directory '{path}'.");
        }

        var security = new DirectorySecurity();
        security.SetOwner(IsRunningAsSystem() ? SystemSid() : AdministratorsSid());
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddFullControl(security, SystemSid(), InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        AddFullControl(security, AdministratorsSid(), InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        if (usersMayRead)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                UsersSid(),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }
        else if (usersMayTraverseOnly)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                UsersSid(),
                FileSystemRights.Traverse | FileSystemRights.ReadAttributes,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        var info = new DirectoryInfo(path);
        if (!info.Exists)
        {
            FileSystemAclExtensions.CreateDirectory(security, path);
            info.Refresh();
        }
        else
        {
            info.SetAccessControl(security);
        }
    }

    public static void EnsureFile(string path, bool usersMayRead)
    {
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to apply ACL to reparse point file '{path}'.");
        }

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            return;
        }

        var security = new FileSecurity();
        security.SetOwner(IsRunningAsSystem() ? SystemSid() : AdministratorsSid());
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddFullControl(security, SystemSid(), InheritanceFlags.None);
        AddFullControl(security, AdministratorsSid(), InheritanceFlags.None);
        if (usersMayRead)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                UsersSid(),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
        }

        try
        {
            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
        }
    }

    internal static void EnsureFileReadOnlyForUsers(string path)
    {
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to apply ACL to reparse point file '{path}'.");
        }

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            return;
        }

        var security = new FileSecurity();
        security.SetOwner(IsRunningAsSystem() ? SystemSid() : AdministratorsSid());
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddFullControl(security, SystemSid(), InheritanceFlags.None);
        AddFullControl(security, AdministratorsSid(), InheritanceFlags.None);
        security.AddAccessRule(new FileSystemAccessRule(
            UsersSid(),
            FileSystemRights.Read,
            AccessControlType.Allow));
        try
        {
            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
        }
    }

    private static void AddFullControl(
        FileSystemSecurity security,
        SecurityIdentifier sid,
        InheritanceFlags inheritance)
    {
        security.AddAccessRule(new FileSystemAccessRule(
            sid,
            FileSystemRights.FullControl,
            inheritance,
            PropagationFlags.None,
            AccessControlType.Allow));
    }

    private static SecurityIdentifier SystemSid() =>
        new(WellKnownSidType.LocalSystemSid, null);

    private static SecurityIdentifier AdministratorsSid() =>
        new(WellKnownSidType.BuiltinAdministratorsSid, null);

    private static SecurityIdentifier UsersSid() =>
        new(WellKnownSidType.BuiltinUsersSid, null);
}
