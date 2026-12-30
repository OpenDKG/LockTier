// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Service;

/// <summary>
/// Keeps the registered service image under Program Files. Both an Admin shared-runtime install
/// (<c>%ProgramFiles%\LockTier\LockTier.Service.exe</c>) and a per-user staged service image
/// (<c>%ProgramFiles%\LockTier\Service\LockTier.Service.exe</c>) are protected with
/// SYSTEM + Administrators FullControl and Users ReadAndExecute only. A LocalSystem service must
/// never run from or load DLLs from user-writable <c>%LOCALAPPDATA%</c>.
/// </summary>
internal static class ServiceImageProtection
{
    public static void EnsureProtectedImage(bool deepAudit = false)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var current = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(current))
        {
            return;
        }

        var currentDir = Path.GetDirectoryName(current);
        if (MachineStateSecurity.IsProtectedProgramFilesInstall(currentDir))
        {
            try
            {
                MachineStateSecurity.EnsureProtectedInstallDirectory(currentDir!, deepAudit);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }

            return;
        }

        // Running from outside Program Files (for example a legacy %LOCALAPPDATA% registration):
        // never blindly copy unverified DLLs into Program Files. Only migrate when a verified
        // payload-sha256.json manifest authenticates the service tree, or re-point to an existing
        // protected Program Files image.
        try
        {
            var target = MachineStateSecurity.ServiceImagePath;
            if (File.Exists(target) && MachineStateSecurity.IsProtectedProgramFilesInstall(MachineStateSecurity.ServiceDirectory))
            {
                MachineStateSecurity.EnsureServiceImage(deepAudit);
                _ = ServiceInstaller.RunSc($"config {ServiceInfo.ServiceName} binPath= \"\\\"{target}\\\"\"");
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
