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

    public static string ServiceDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "LockTier",
        "Service");

    public static string ServiceImagePath => Path.Combine(ServiceDirectory, "LockTier.Service.exe");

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

        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                try
                {
                    var attributes = File.GetAttributes(current);
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Segment does not exist yet; continue inspecting parents.
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static readonly string[] UserReadableProgramDataFiles =
    [
        "managed-policy.json",
        "license.key",
    ];

    /// <summary>
    /// Creates or repairs %ProgramData%\LockTier as SYSTEM + Administrators only, recursively
    /// hardening subdirectories and files and failing closed if any reparse point is encountered.
    /// Grants standard Users read-only access (no write) solely to <c>managed-policy.json</c> and
    /// <c>license.key</c> (with non-inherited traverse/read-attributes on the root folder) so
    /// non-elevated UI/CLI/hooks can evaluate Enterprise Managed Policy without hitting
    /// UnauthorizedAccessException fail-closed lockouts.
    /// </summary>
    public static void HardenProgramData()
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

        EnsureDirectory(directory, usersMayRead: false);
        HardenDirectoryTree(directory, usersMayRead: false);
        AllowUsersTraverseOnly(directory);

        foreach (var fileName in UserReadableProgramDataFiles)
        {
            var filePath = Path.Combine(directory, fileName);
            if (File.Exists(filePath) && !IsReparsePointInPath(filePath))
            {
                EnsureFileReadOnlyForUsers(filePath);
            }
        }
    }

    public static void EnsureServiceImage()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (IsReparsePointInPath(ServiceDirectory) || IsReparsePointInPath(ServiceImagePath))
        {
            throw new IOException($"Refusing to harden '{ServiceDirectory}' because a junction or symbolic link was detected in its path.");
        }

        // Users get ReadAndExecute only (NO write) so non-elevated uninstall-locktier.ps1 can
        // inspect C:\Program Files\LockTier\Service\LockTier.Service.exe instead of falling back
        // to user-writable %LOCALAPPDATA%.
        EnsureDirectory(ServiceDirectory, usersMayRead: true);
        HardenDirectoryTree(ServiceDirectory, usersMayRead: true);
    }

    private static void HardenDirectoryTree(string rootDirectory, bool usersMayRead)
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
            foreach (var subDir in Directory.EnumerateDirectories(currentDir, "*", options))
            {
                if (IsReparsePointInPath(subDir))
                {
                    throw new IOException($"Refusing to traverse reparse point '{subDir}' inside protected LockTier directory.");
                }

                EnsureDirectory(subDir, usersMayRead);
                pending.Push(subDir);
            }

            foreach (var file in Directory.EnumerateFiles(currentDir, "*", options))
            {
                if (IsReparsePointInPath(file))
                {
                    throw new IOException($"Refusing to harden reparse point file '{file}' inside protected LockTier directory.");
                }

                EnsureFile(file, usersMayRead);
            }
        }
    }

    public static void EnsureDirectory(string path, bool usersMayRead)
    {
        if (IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to apply ACL to reparse point directory '{path}'.");
        }

        var info = new DirectoryInfo(path);
        if (!info.Exists)
        {
            info.Create();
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

        info.SetAccessControl(security);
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

        info.SetAccessControl(security);
    }

    private static void AllowUsersTraverseOnly(string directoryPath)
    {
        if (IsReparsePointInPath(directoryPath))
        {
            throw new IOException($"Refusing to apply traverse ACL to reparse point directory '{directoryPath}'.");
        }

        var info = new DirectoryInfo(directoryPath);
        if (!info.Exists)
        {
            return;
        }

        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(
            UsersSid(),
            FileSystemRights.Traverse | FileSystemRights.ReadAttributes,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(security);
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
        info.SetAccessControl(security);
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
