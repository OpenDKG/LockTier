// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class EnterpriseManagedPolicyHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-policy-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static LockTierLicenseInfo License(params string[] features) =>
        new(
            IsValid: true,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 25,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: features,
            StatusMessage: "Active",
            LicenseId: "LIC-R70-001",
            Modules: features);

    private string Probe(string name, string content, LockTierLicenseInfo? license = null)
    {
        var path = Path.Combine(_tempDir.FullName, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static void AssertFailClosed(EnterpriseManagedPolicy policy)
    {
        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.True(policy.LockProtectionOn);
        Assert.True(policy.LockPrivacyShieldOn);
        Assert.True(policy.ForceStrictOffline);
        Assert.True(policy.EnforceCircuitBreaker);
        Assert.Equal(1, policy.CircuitBreakerMaxDenials);
        Assert.True(policy.ForceOutboundPiiDlp);
        Assert.True(policy.ForceInboundPiiDlp);
        Assert.True(policy.RequireGatewayAuth);
        Assert.True(policy.EnforceApprovedMcpOnly);
        Assert.Empty(policy.ApprovedMcpServers);
        Assert.Empty(policy.ActiveDlpPacks);
        Assert.Null(policy.FleetEndpoint);
        Assert.Null(policy.FleetToken);
    }

    [Fact]
    public void Managed_policy_valid_file_is_enforced_with_parsed_values()
    {
        var path = Probe("valid.json", """
            {
              "lockProtectionOn": true,
              "lockPrivacyShieldOn": true,
              "forceStrictOffline": true,
              "enforceCircuitBreaker": true,
              "circuitBreakerMaxDenials": 7,
              "forceOutboundPiiDlp": true,
              "forceInboundPiiDlp": true,
              "requireGatewayAuth": true,
              "enforceApprovedMcpOnly": true,
              "approvedMcpServers": ["codegraph", " CodeGraph ", "filesystem"],
              "activeDlpPacks": ["engineering", "Engineering", "finance-pci"],
              "allowedRelayHost": "relay.corp.example",
              "fleetEndpoint": "https://fleet.corp.example:8443",
              "fleetToken": "abcdefghijklmnop123456"
            }
            """);

        var policy = EnterpriseManagedPolicy.Load(License("dlp", "managed-policy"), path);

        Assert.True(policy.IsEnforced);
        Assert.True(policy.ForceStrictOffline);
        Assert.Equal(7, policy.CircuitBreakerMaxDenials);
        Assert.True(policy.EnforceApprovedMcpOnly);
        Assert.Equal(["codegraph", "filesystem"], policy.ApprovedMcpServers);
        Assert.Equal(["engineering", "finance-pci"], policy.ActiveDlpPacks);
        Assert.Equal("relay.corp.example", policy.AllowedRelayHost);
        Assert.Equal("https://fleet.corp.example:8443", policy.FleetEndpoint);
        Assert.Equal("abcdefghijklmnop123456", policy.FleetToken);
    }

    [Theory]
    [InlineData("dup-exact.json", """{"forceStrictOffline":false,"forceStrictOffline":true}""")]
    [InlineData("dup-case.json", """{"ForceOutboundPiiDlp":false,"forceOutboundPiiDlp":true}""")]
    [InlineData("dup-array.json", """{"activeDlpPacks":["evil"],"activeDlpPacks":["engineering"]}""")]
    [InlineData("corrupt.json", "{\"forceStrictOffline\":true")]
    [InlineData("array.json", "[]")]
    [InlineData("empty.json", "")]
    [InlineData("garbage.json", "\u0000\u0001not json")]
    [InlineData("typed-bool.json", """{"enforceCircuitBreaker":"true","circuitBreakerMaxDenials":7}""")]
    [InlineData("range-low.json", """{"circuitBreakerMaxDenials":0}""")]
    [InlineData("range-high.json", """{"circuitBreakerMaxDenials":1000000}""")]
    [InlineData("bad-relay.json", """{"allowedRelayHost":"relay.corp.example/evil"}""")]
    [InlineData("bad-fleet.json", """{"fleetEndpoint":"http://fleet.corp.example"}""")]
    [InlineData("bad-token.json", """{"fleetToken":"abcdefghijklmnop\r\nX-Injected: 1"}""")]
    [InlineData("bad-array.json", """{"approvedMcpServers":["ok",123]}""")]
    [InlineData("bidi-array.json", """{"activeDlpPacks":["engineering\u202Eevil"]}""")]
    public void Managed_policy_tampered_corrupt_or_ambiguous_files_fail_closed(string name, string content)
    {
        var path = Probe(name, content);
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), path));
    }

    [Fact]
    public void Managed_policy_oversized_file_fails_closed()
    {
        var path = Probe("oversized.json", "{\"forceStrictOffline\":true,\"pad\":\"" + new string('A', 64 * 1024 + 128) + "\"}");
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), path));
    }

    [Fact]
    public void Managed_policy_directory_or_junction_path_fails_closed()
    {
        var dirPath = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "policy-dir.json")).FullName;
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), dirPath));

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var target = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "junction-target")).FullName;
        var junction = Path.Combine(_tempDir.FullName, "junction-policy.json");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{target}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!)
        {
            mklink.WaitForExit(15000);
            Assert.Equal(0, mklink.ExitCode);
        }

        try
        {
            AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), junction));
        }
        finally
        {
            using var rmdir = Process.Start(new ProcessStartInfo("cmd.exe", $"/c rmdir \"{junction}\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            })!;
            rmdir.WaitForExit(15000);
        }
    }

    [Fact]
    public void Managed_policy_deployed_without_feature_license_fails_closed_but_absent_is_inactive()
    {
        var path = Probe("valid-no-feature.json", """{"forceStrictOffline":false}""");
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("dlp"), path));

        var absent = EnterpriseManagedPolicy.Load(License("managed-policy"), Path.Combine(_tempDir.FullName, "absent.json"));
        Assert.False(absent.IsEnforced);
    }

    [Fact]
    public void Managed_policy_allows_loopback_http_fleet_endpoint()
    {
        var path = Probe("loopback.json", """{"fleetEndpoint":"http://127.0.0.1:8443"}""");
        var policy = EnterpriseManagedPolicy.Load(License("managed-policy"), path);
        Assert.True(policy.IsEnforced);
        Assert.Equal("http://127.0.0.1:8443", policy.FleetEndpoint);
    }

    [Fact]
    public void Managed_policy_prefers_sibling_secret_file_over_env_and_inline_fleet_token()
    {
        var subDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "secret-precedence"));
        var policyPath = Path.Combine(subDir.FullName, "managed-policy.json");
        var secretPath = Path.Combine(subDir.FullName, "fleet-token.secret");
        File.WriteAllText(policyPath, """{"fleetEndpoint":"https://fleet.corp.example","fleetToken":"inline-token-1234567890"}""");
        File.WriteAllText(secretPath, "secret-file-token-9876543210\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_FLEET_TOKEN");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_FLEET_TOKEN", "env-var-token-abcdefghijkl");
            var policy = EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath);
            Assert.True(policy.IsEnforced);
            Assert.Equal("secret-file-token-9876543210", policy.FleetToken);

            // Without sibling secret file, inline fleetToken takes precedence over LOCKTIER_FLEET_TOKEN (lowest priority).
            File.Delete(secretPath);
            var inlinePolicy = EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath);
            Assert.True(inlinePolicy.IsEnforced);
            Assert.Equal("inline-token-1234567890", inlinePolicy.FleetToken);

            // When both sibling secret file and inline fleetToken are absent, LOCKTIER_FLEET_TOKEN is used.
            File.WriteAllText(policyPath, """{"fleetEndpoint":"https://fleet.corp.example"}""");
            var envPolicy = EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath);
            Assert.True(envPolicy.IsEnforced);
            Assert.Equal("env-var-token-abcdefghijkl", envPolicy.FleetToken);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_FLEET_TOKEN", prevEnv);
        }
    }

    [Fact]
    public void Managed_policy_fails_closed_on_invalid_sibling_secret_file()
    {
        var subDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "bad-secret"));
        var policyPath = Path.Combine(subDir.FullName, "managed-policy.json");
        var secretPath = Path.Combine(subDir.FullName, "fleet-token.secret");
        File.WriteAllText(policyPath, """{"fleetEndpoint":"https://fleet.corp.example"}""");
        File.WriteAllText(secretPath, "short");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath));
    }

    [Fact]
    public void Managed_policy_fails_closed_on_world_readable_sibling_secret_file()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var subDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "world-readable-secret"));
        var policyPath = Path.Combine(subDir.FullName, "managed-policy.json");
        var secretPath = Path.Combine(subDir.FullName, "fleet-token.secret");
        File.WriteAllText(policyPath, """{"fleetEndpoint":"https://fleet.corp.example"}""");
        File.WriteAllText(secretPath, "secret-file-token-9876543210\n");
        File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath));
    }
}
