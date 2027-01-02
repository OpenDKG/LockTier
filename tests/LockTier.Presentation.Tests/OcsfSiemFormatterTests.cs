// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class OcsfSiemFormatterTests : IDisposable
{
    private const string PemPrivateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";
    private const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    private const string OpenAiKey = "sk-live-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    private static readonly string StripeKey = string.Concat("sk_", "live_", "51HrAbCdEfGhIjKlMnOpQrStUvWxYz");
    private static readonly string GitHubToken = string.Concat("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");

    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-ocsf-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch
        {
        }
    }

    private static JsonDocument Parse(string json) => JsonDocument.Parse(json);

    private static void AssertDetectionFindingSchema(JsonElement root, string expectedVersion)
    {
        Assert.Equal(2004, root.GetProperty("class_uid").GetInt32());
        Assert.Equal("Detection Finding", root.GetProperty("class_name").GetString());
        Assert.Equal(2, root.GetProperty("category_uid").GetInt32());
        Assert.Equal("Findings", root.GetProperty("category_name").GetString());
        Assert.Equal(1, root.GetProperty("activity_id").GetInt32());
        Assert.Equal("Create", root.GetProperty("activity_name").GetString());
        Assert.Equal(200401, root.GetProperty("type_uid").GetInt64());
        Assert.Equal(
            200401L,
            root.GetProperty("class_uid").GetInt64() * 100 + root.GetProperty("activity_id").GetInt64());

        var severityId = root.GetProperty("severity_id").GetInt32();
        Assert.InRange(severityId, 0, 6);
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("severity").GetString()));

        Assert.True(root.GetProperty("action_id").TryGetInt32(out var actionId));
        Assert.InRange(actionId, 0, 99);
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("action").GetString()));

        Assert.True(root.TryGetProperty("time", out var timeEl) && timeEl.TryGetInt64(out _));

        var metadata = root.GetProperty("metadata");
        Assert.Equal(expectedVersion, metadata.GetProperty("version").GetString());
        var product = metadata.GetProperty("product");
        Assert.Equal(OcsfSiemFormatter.VendorName, product.GetProperty("vendor_name").GetString());
        Assert.Equal(OcsfSiemFormatter.ProductName, product.GetProperty("name").GetString());
        Assert.Equal(OcsfSiemFormatter.ProductVersion, product.GetProperty("version").GetString());

        var findingInfo = root.GetProperty("finding_info");
        Assert.False(string.IsNullOrWhiteSpace(findingInfo.GetProperty("uid").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(findingInfo.GetProperty("title").GetString()));
        Assert.Equal(JsonValueKind.Array, findingInfo.GetProperty("types").ValueKind);
        Assert.True(findingInfo.GetProperty("types").GetArrayLength() >= 1);
        foreach (var item in findingInfo.GetProperty("types").EnumerateArray())
        {
            Assert.Equal(JsonValueKind.String, item.ValueKind);
            Assert.False(string.IsNullOrWhiteSpace(item.GetString()));
        }

        var actorProcessName = root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString();
        Assert.False(string.IsNullOrWhiteSpace(actorProcessName));
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("message").GetString()));
    }

    [Fact]
    public void FormatDetection_DefaultsToOcsfV110BackwardCompatibleSchema()
    {
        var json = OcsfSiemFormatter.FormatDetection(
            signatureId: "LT-NEURAL-CREDENTIAL_THEFT",
            name: "LockTier Neural credential_theft",
            severity: 8,
            action: "blocked",
            category: "credential_theft",
            appName: "cursor",
            detail: "credential_target | hidden_powershell",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        using var doc = Parse(json);
        var root = doc.RootElement;
        AssertDetectionFindingSchema(root, "1.1.0");
        Assert.Equal(1766620800000L, root.GetProperty("time").GetInt64());
        Assert.Equal(4, root.GetProperty("severity_id").GetInt32());
        Assert.Equal(2, root.GetProperty("action_id").GetInt32());
        Assert.Equal("cursor", root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString());
        Assert.Equal("credential_theft", root.GetProperty("finding_info").GetProperty("types")[0].GetString());

        var explicitV11 = OcsfSiemFormatter.FormatDetection(
            "LT-1", "Name", 5, "observed", schemaVersion: OcsfSchemaVersion.V1_1);
        using var docV11 = Parse(explicitV11);
        Assert.Equal("1.1.0", docV11.RootElement.GetProperty("metadata").GetProperty("version").GetString());
        Assert.Equal(OcsfSchemaVersion.V1_1, OcsfSiemFormatter.ResolveSchemaVersion("ocsf"));
        Assert.Equal(OcsfSchemaVersion.V1_1, OcsfSiemFormatter.ResolveSchemaVersion(null));
        Assert.Equal(OcsfSchemaVersion.V1_1, OcsfSiemFormatter.ResolveSchemaVersion("cef"));
        Assert.Equal("1.1.0", OcsfSchemaVersion.V1_1.ToVersionString());
    }

    [Fact]
    public void FormatDetection_EmitsOcsfV180AndV190DevSchemas()
    {
        var timestamp = DateTimeOffset.FromUnixTimeMilliseconds(1766620800000);

        var v18 = OcsfSiemFormatter.FormatDetection(
            "LT-NEURAL-C2_BEACON_DGA",
            "LockTier Neural c2_beacon_dga",
            9,
            "blocked",
            "network_flow",
            "powershell",
            "c2_beacon | outbound",
            timestamp,
            OcsfSchemaVersion.V1_8);
        using (var doc18 = Parse(v18))
        {
            AssertDetectionFindingSchema(doc18.RootElement, "1.8.0");
            Assert.Equal(5, doc18.RootElement.GetProperty("severity_id").GetInt32());
            Assert.Equal(2, doc18.RootElement.GetProperty("action_id").GetInt32());
        }

        var v19 = OcsfSiemFormatter.FormatDetection(
            signatureId: "LT-RANSOMWARE-STAGING",
            name: "LockTier Neural ransomware_staging",
            severity: 10,
            action: "quarantined",
            category: "ransomware_staging",
            appName: "node",
            detail: "mass_file_staging | staging_drop",
            timestampUtc: timestamp,
            schemaVersion: OcsfSchemaVersion.V1_9);
        using (var doc19 = Parse(v19))
        {
            var root = doc19.RootElement;
            AssertDetectionFindingSchema(root, "1.9.0-dev");
            Assert.Equal(6, root.GetProperty("severity_id").GetInt32());
            Assert.Equal(3, root.GetProperty("action_id").GetInt32());
            Assert.Equal("ransomware_staging", root.GetProperty("finding_info").GetProperty("types")[0].GetString());
            Assert.Equal("node", root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString());
            Assert.Contains("mass_file_staging", root.GetProperty("message").GetString(), StringComparison.Ordinal);
        }

        Assert.Equal(OcsfSchemaVersion.V1_8, OcsfSiemFormatter.ResolveSchemaVersion("ocsf-1.8"));
        Assert.Equal(OcsfSchemaVersion.V1_9, OcsfSiemFormatter.ResolveSchemaVersion("OCSF-1.9"));
        Assert.Equal("1.8.0", OcsfSchemaVersion.V1_8.ToVersionString());
        Assert.Equal("1.9.0-dev", OcsfSchemaVersion.V1_9.ToVersionString());
        Assert.Equal("1.9.0-dev", OcsfSiemFormatter.GetVersionString(OcsfSchemaVersion.V1_9));
    }

    [Fact]
    public void FormatDetection_MapsSeverityToBoundedOcsfIdsAndHandlesNullInputs()
    {
        foreach (var severity in new[] { -50, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 25, int.MaxValue, int.MinValue })
        {
            var json = OcsfSiemFormatter.FormatDetection("LT-1", "Name", severity, "observed");
            using var doc = Parse(json);
            var id = doc.RootElement.GetProperty("severity_id").GetInt32();
            Assert.InRange(id, 0, 6);
        }

        var defaults = OcsfSiemFormatter.FormatDetection(null, null, -25, null, timestampUtc: DateTimeOffset.UnixEpoch);
        using var docDefaults = Parse(defaults);
        var root = docDefaults.RootElement;
        AssertDetectionFindingSchema(root, "1.1.0");
        Assert.Equal(0, root.GetProperty("severity_id").GetInt32());
        Assert.Equal("LT-EVENT", root.GetProperty("finding_info").GetProperty("uid").GetString());
        Assert.Equal("LockTier Detection", root.GetProperty("finding_info").GetProperty("title").GetString());
        Assert.Equal("unknown", root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString());
        Assert.Equal(0, root.GetProperty("action_id").GetInt32());
        Assert.Equal(0L, root.GetProperty("time").GetInt64());
    }

    [Fact]
    public void FormatDetection_RedactsSecretsPathsAndCredentialsAcrossAllFields()
    {
        var json = OcsfSiemFormatter.FormatDetection(
            signatureId: $"LT|{PemPrivateKey}|{OpenAiKey}",
            name: $"Leak {Jwt} {OpenAiKey} {StripeKey} {GitHubToken} password is prosePass99",
            severity: 9,
            action: $"blocked-{OpenAiKey}",
            category: $"password=catSecret123 {Jwt}",
            appName: @"C:\Users\alice\AppData\Local\Temp\cursor.exe",
            detail: $"password=hunter2 Authorization: Bearer abcdef1234567890 https://alice:s3cr3tPass@example.com/x " +
                    $"https://onlyuser@example.org/path OPENAI_API_KEY={OpenAiKey} " +
                    $"C:/Users/carol/AppData/Roaming/mcp.json /home/bob/.config/mcp.json " +
                    $"alice@example.com 192.168.10.20 api_key=plainApiKeyValue123 " +
                    $"-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEF -----END PRIVATE KEY-----",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        foreach (var forbidden in new[]
        {
            "BEGIN PRIVATE KEY", "MIIEvQIBADANBgkqhkiG9w0BAQEF", Jwt, "eyJhbGciOiJIUzI1NiJ9", OpenAiKey,
            "sk-live-", StripeKey, "sk_live_", GitHubToken, "prosePass99", "catSecret123", "hunter2",
            "abcdef1234567890", "s3cr3tPass", "onlyuser", "plainApiKeyValue123", "alice", "carol", "bob",
            "alice@example.com", "192.168.10.20", "AppData", ".config",
        })
        {
            Assert.DoesNotContain(forbidden, json, StringComparison.OrdinalIgnoreCase);
        }

        using var doc = Parse(json);
        var root = doc.RootElement;
        AssertDetectionFindingSchema(root, "1.1.0");
        Assert.Equal(2, root.GetProperty("action_id").GetInt32());

        var fields = new[]
        {
            root.GetProperty("finding_info").GetProperty("uid").GetString()!,
            root.GetProperty("finding_info").GetProperty("title").GetString()!,
            root.GetProperty("finding_info").GetProperty("types")[0].GetString()!,
            root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString()!,
            root.GetProperty("message").GetString()!,
        };
        foreach (var field in fields)
        {
            Assert.DoesNotContain(OpenAiKey, field, StringComparison.Ordinal);
            Assert.DoesNotContain("alice", field, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("bob", field, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal("<PATH>", root.GetProperty("actor").GetProperty("process").GetProperty("name").GetString());
    }

    [Fact]
    public void FormatDetection_StripsBidiZeroWidthAndUnicodeSeparatorsFromAllFields()
    {
        var json = OcsfSiemFormatter.FormatDetection(
            signatureId: "LT\u2066-1\u202E",
            name: "Evil\u202Egnp.exe\u200B\uFEFF",
            severity: 7,
            action: "blocked\u2028forged",
            category: "cat\u200D\u2029egory\u00AD",
            appName: "app\u2060\u200Ename\u200F",
            detail: "detail\u2028line\u2029para\u2067\u2069\u200C",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000),
            schemaVersion: OcsfSchemaVersion.V1_9);

        foreach (var forbidden in new[] { '\u202E', '\u2028', '\u2029', '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u2060', '\u2066', '\u2067', '\u2069', '\uFEFF', '\u00AD' })
        {
            Assert.DoesNotContain(forbidden, json);
        }

        Assert.DoesNotContain('\r', json);
        Assert.DoesNotContain('\n', json);

        using var doc = Parse(json);
        AssertDetectionFindingSchema(doc.RootElement, "1.9.0-dev");
    }

    [Fact]
    public void FormatDetection_BoundsOversizedFieldsAndHandlesSurrogateEdgeCasesWithValidJson()
    {
        var huge = new string('A', 100_000);
        var json = OcsfSiemFormatter.FormatDetection(
            huge, huge, 5, huge, huge, huge, huge,
            DateTimeOffset.FromUnixTimeMilliseconds(1766620800000),
            OcsfSchemaVersion.V1_9);

        Assert.True(json.Length <= 4096, $"OCSF JSON was not bounded (length {json.Length}).");
        Assert.DoesNotContain('\r', json);
        Assert.DoesNotContain('\n', json);
        using (var doc = Parse(json))
        {
            AssertDetectionFindingSchema(doc.RootElement, "1.9.0-dev");
        }

        var edge = OcsfSiemFormatter.FormatDetection(
            "LT-\uD800-1",
            "Name\uDC00End",
            5,
            "blocked",
            "cat\uD83D",
            "app\uDE00",
            "detail\uD83D\uDE00ok",
            DateTimeOffset.MaxValue,
            OcsfSchemaVersion.V1_8);
        using (var docEdge = Parse(edge))
        {
            Assert.Contains("detail\U0001F600ok", docEdge.RootElement.GetProperty("message").GetString(), StringComparison.Ordinal);
            AssertDetectionFindingSchema(docEdge.RootElement, "1.8.0");
        }

        var minTs = OcsfSiemFormatter.FormatDetection("LT-1", "Name", 5, "observed", timestampUtc: DateTimeOffset.MinValue);
        using var docMin = Parse(minTs);
        Assert.Equal(DateTimeOffset.MinValue.ToUnixTimeMilliseconds(), docMin.RootElement.GetProperty("time").GetInt64());
    }

    [Fact]
    public void FormatDetection_FuzzCorpusNeverCrashesOrViolatesOcsfInvariants()
    {
        var pieces = new[]
        {
            "a", "Z", "0", "severe", "|", "\\", "=", "\r", "\n", "\t", "\0", "\u0001", "\u007F", "\u0085",
            "\u2028", "\u2029", "\u202E", "\u2066", "\u2069", "\u200B", "\u200C", "\u200D", "\uFEFF", "\u00AD",
            "\uD800", "\uDC00", "\U0001F600", "password=hunter2", "password is prose77",
            "sk-live-ABCDEFGHIJKLMNOPQRST", "sk_live_51AbCdEfGhIjKlMnOpQr", "Bearer token12345",
            "-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEF", "-----END PRIVATE KEY-----",
            "https://user:pass@example.com/a", @"C:\Users\alice\file.txt", "C:/Users/carol/x", "/home/bob/y",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        };
        var rng = new Random(5181);
        string Generate()
        {
            var sb = new StringBuilder();
            var count = rng.Next(0, 14);
            for (var i = 0; i < count; i++)
            {
                sb.Append(pieces[rng.Next(pieces.Length)]);
            }

            if (rng.Next(6) == 0)
            {
                sb.Append(new string('X', 1500));
            }

            return sb.ToString();
        }

        var schemas = new[] { OcsfSchemaVersion.V1_1, OcsfSchemaVersion.V1_8, OcsfSchemaVersion.V1_9 };
        var expectedVersions = new[] { "1.1.0", "1.8.0", "1.9.0-dev" };
        for (var iteration = 0; iteration < 180; iteration++)
        {
            var severity = rng.Next(-50, 60);
            var schemaIndex = rng.Next(schemas.Length);
            var json = OcsfSiemFormatter.FormatDetection(
                Generate(),
                Generate(),
                severity,
                Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                DateTimeOffset.FromUnixTimeMilliseconds(rng.NextInt64(-62_135_596_800_000L, 253_402_300_799_000L)),
                schemas[schemaIndex]);

            Assert.True(json.Length <= 4096, $"Iteration {iteration}: OCSF JSON length {json.Length} exceeded bound.");
            Assert.DoesNotContain('\r', json);
            Assert.DoesNotContain('\n', json);
            foreach (var forbidden in new[] { '\u202E', '\u2028', '\u2029', '\u200B', '\u200D', '\u2066', '\uFEFF', '\u00AD', '\u0085' })
            {
                Assert.DoesNotContain(forbidden, json);
            }

            using var doc = Parse(json);
            AssertDetectionFindingSchema(doc.RootElement, expectedVersions[schemaIndex]);
            Assert.InRange(doc.RootElement.GetProperty("severity_id").GetInt32(), 0, 6);
        }
    }

    [Theory]
    [InlineData("cef", "cef")]
    [InlineData("ocsf", "ocsf")]
    [InlineData("ocsf-1.8", "ocsf-1.8")]
    [InlineData("ocsf-1.9", "ocsf-1.9")]
    [InlineData("OCSF-1.8", "ocsf-1.8")]
    [InlineData(" ocsf-1.9 ", "ocsf-1.9")]
    [InlineData("unknown-format", "ocsf")]
    [InlineData("", "ocsf")]
    public void NeuralGuardSettingsStore_RoundTripsNormalizedSiemFormat(string input, string expected)
    {
        Assert.Equal(expected, NeuralSiemFormat.Normalize(input));

        var root = Path.Combine(_tempDir.FullName, "store-" + Guid.NewGuid().ToString("N"));
        var store = new NeuralGuardSettingsStore(root);
        Assert.True(store.Save(new NeuralGuardSettings(SiemFormat: input)));

        var raw = File.ReadAllText(store.SettingsPath);
        Assert.Contains($"\"siemFormat\": \"{expected}\"", raw, StringComparison.Ordinal);

        Assert.True(store.TryLoadRaw(out var rawLoaded));
        Assert.Equal(expected, rawLoaded.SiemFormat);
        Assert.Equal(expected, store.Load().SiemFormat);
    }

    [Fact]
    public void NeuralGuardSettings_DefaultSiemFormatIsOcsfV11()
    {
        var defaults = new NeuralGuardSettings();
        Assert.Equal("ocsf", defaults.SiemFormat);
        Assert.Equal(OcsfSchemaVersion.V1_1, OcsfSiemFormatter.ResolveSchemaVersion(defaults.SiemFormat));
    }
}
