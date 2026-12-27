// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Shared host diagnostics logger for desktop hosts. Appends timestamped lines to a log file
/// (rotating at 1 MB) and echoes to stderr. Creates missing log directories with 0700 mode on
/// Unix platforms (Linux and macOS).
/// </summary>
public static class DesktopStartupLog
{
    private static readonly object Gate = new();

    public static void Write(string logPath, string category, string message)
    {
        var line = string.Create(
            CultureInfo.InvariantCulture,
            $"{DateTimeOffset.UtcNow:O} [{category}] {message}");
        lock (Gate)
        {
            try
            {
                Console.Error.WriteLine(line);
                var directory = Path.GetDirectoryName(logPath)!;
                if (!Directory.Exists(directory))
                {
                    Directory.CreateDirectory(directory);
                    if (!OperatingSystem.IsWindows())
                    {
                        File.SetUnixFileMode(
                            directory,
                            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    }
                }

                var info = new FileInfo(logPath);
                if (info.Exists && info.Length > 1_000_000)
                {
                    File.Move(logPath, logPath + ".1", overwrite: true);
                }

                File.AppendAllText(logPath, line + Environment.NewLine);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    public static void Write(string logPath, string category, Exception exception) =>
        Write(logPath, category, exception.ToString());
}
