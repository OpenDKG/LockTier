// SPDX-License-Identifier: GPL-3.0-or-later
using System.Xml.Linq;
using Xunit;

namespace LockTier.Infrastructure.MacOS.Tests;

public sealed class MacOsAdHocEntitlementsTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Directory.Build.props")) &&
                Directory.Exists(Path.Combine(dir.FullName, "scripts", "macos")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate LockTier repository root.");
    }

    [Fact]
    public void AdHocEntitlements_ContainOnlyDotNetRuntimeKeys_AndNoRestrictedAppleKeys()
    {
        var path = Path.Combine(FindRepoRoot(), "scripts", "macos", "LockTier.adhoc.entitlements");
        Assert.True(File.Exists(path), $"Expected ad-hoc entitlements plist at {path}");

        var doc = XDocument.Load(path);
        var keys = doc.Descendants("key").Select(k => k.Value.Trim()).ToList();

        Assert.Contains("com.apple.security.cs.allow-jit", keys);
        Assert.Contains("com.apple.security.cs.allow-unsigned-executable-memory", keys);
        Assert.Contains("com.apple.security.cs.disable-library-validation", keys);
        Assert.DoesNotContain(keys, k => k.StartsWith("com.apple.developer.", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("com.apple.security.application-groups", keys);
    }

    [Fact]
    public void PackageAppScript_UsesAdHocEntitlementsUnlessSignedWithProvisioningProfile()
    {
        var scriptPath = Path.Combine(FindRepoRoot(), "scripts", "macos", "package-app.sh");
        var text = File.ReadAllText(scriptPath);

        Assert.Contains("LOCKTIER_APP_PROFILE", text);
        Assert.Contains("LockTier.adhoc.entitlements", text);
        Assert.Contains("LOCKTIERD_ENTITLEMENTS=\"$ROOT/scripts/macos/LockTier.adhoc.entitlements\"", text);
    }
}
