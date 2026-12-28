// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Service;

/// <summary>
/// Unix counterpart of the Windows <c>MachineStateSecurity</c> (ProgramData ACLs, protected
/// service image). On macOS the data root modes are enforced by
/// <c>UnixDataDirectoryPermissions</c> and the root-owned helper copy by
/// <c>LaunchdServiceInstaller</c>; this type only keeps the path check the shared
/// <see cref="NetworkRecoveryController"/> relies on.
/// </summary>
internal static class MachineStateSecurity
{
    /// <summary>True when the path or any parent is a symbolic link.</summary>
    public static bool IsReparsePointInPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var fullPath = Path.GetFullPath(path);
            var current = fullPath;
            while (!string.IsNullOrEmpty(current))
            {
                if (Directory.Exists(current) || File.Exists(current))
                {
                    var attributes = File.GetAttributes(current);
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        var isParent = !string.Equals(current, fullPath, StringComparison.Ordinal);
                        if (!isParent || !IsAllowedCanonicalOsSymlink(current))
                        {
                            return true;
                        }
                    }
                }

                current = Path.GetDirectoryName(current);
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static bool IsAllowedCanonicalOsSymlink(string path)
    {
        try
        {
            var linkTarget = new DirectoryInfo(path).LinkTarget;
            if (string.IsNullOrWhiteSpace(linkTarget))
            {
                return false;
            }

            if (OperatingSystem.IsMacOS())
            {
                if (string.Equals(path, "/etc", StringComparison.Ordinal) &&
                    (string.Equals(linkTarget, "private/etc", StringComparison.Ordinal) ||
                     string.Equals(linkTarget, "/private/etc", StringComparison.Ordinal)))
                {
                    return true;
                }

                if (string.Equals(path, "/var", StringComparison.Ordinal) &&
                    (string.Equals(linkTarget, "private/var", StringComparison.Ordinal) ||
                     string.Equals(linkTarget, "/private/var", StringComparison.Ordinal)))
                {
                    return true;
                }

                if (string.Equals(path, "/tmp", StringComparison.Ordinal) &&
                    (string.Equals(linkTarget, "private/tmp", StringComparison.Ordinal) ||
                     string.Equals(linkTarget, "/private/tmp", StringComparison.Ordinal)))
                {
                    return true;
                }
            }

            if (OperatingSystem.IsLinux() &&
                string.Equals(path, "/home", StringComparison.Ordinal) &&
                (string.Equals(linkTarget, "var/home", StringComparison.Ordinal) ||
                 string.Equals(linkTarget, "/var/home", StringComparison.Ordinal)))
            {
                return true;
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
