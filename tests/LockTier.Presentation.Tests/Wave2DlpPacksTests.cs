// SPDX-License-Identifier: GPL-3.0-or-later
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave2DlpPacksTests
{
    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private static string EncodeBase58Check(byte[] payload)
    {
        var hash1 = SHA256.HashData(payload);
        var hash2 = SHA256.HashData(hash1);
        var full = new byte[payload.Length + 4];
        Buffer.BlockCopy(payload, 0, full, 0, payload.Length);
        Buffer.BlockCopy(hash2, 0, full, payload.Length, 4);

        var value = new BigInteger(full, isUnsigned: true, isBigEndian: true);
        var chars = new Stack<char>();
        while (value > 0)
        {
            value = BigInteger.DivRem(value, 58, out var rem);
            chars.Push(Base58Alphabet[(int)rem]);
        }

        return new string(chars.ToArray());
    }

    private static string CreateValidWif(bool compressed, byte seedByte)
    {
        var payload = compressed ? new byte[34] : new byte[33];
        payload[0] = 0x80;
        for (var i = 1; i <= 32; i++)
        {
            payload[i] = (byte)((seedByte + i * 7) & 0xFF);
        }

        if (compressed)
        {
            payload[33] = 0x01;
        }

        return EncodeBase58Check(payload);
    }

    // -------------------------------------------------------------------------
    // 1. HIPAA_US_SSN: Zero-FP + TP-Retention
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("412 55 8291")]
    [InlineData("123 45 6789")]
    [InlineData("412-55 8291")]
    [InlineData("412-55\u20138291")]
    [InlineData("412.55.8291")]
    [InlineData("000-45-6789")]
    [InlineData("666-45-6789")]
    [InlineData("900-45-6789")]
    [InlineData("999-45-6789")]
    [InlineData("123-45-6789")]
    [InlineData("111-11-1111")]
    [InlineData("SSN 123 45 6789")]
    public void HipaaUsSsn_rejects_bare_spaced_mismatched_separators_and_dummy_ssns(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["healthcare-hipaa"]);
        Assert.DoesNotContain(hits, h => h.RuleName == "HIPAA_US_SSN");
    }

    [Theory]
    [InlineData("412-55-8291")]
    [InlineData("412\u201355\u20138291")]
    [InlineData("412\u201455\u20148291")]
    [InlineData("SSN: 412 55 8291")]
    [InlineData("Social Security Number: 412 55 8291")]
    public void HipaaUsSsn_retains_valid_matching_separators_and_labeled_spaced_ssns(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["healthcare-hipaa"]);
        Assert.Contains(hits, h => h.RuleName == "HIPAA_US_SSN");
    }

    // -------------------------------------------------------------------------
    // 2. FIN_SWIFT_BIC: Zero-FP + TP-Retention
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("Swift PAYMENTS")]
    [InlineData("BIC STANDARD")]
    [InlineData("SWIFT: DEUTZZFF")]
    [InlineData("BIC: CHASXX33XXX")]
    public void FinSwiftBic_rejects_unlabeled_prose_and_invalid_iso3166_country(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["finance-pci"]);
        Assert.DoesNotContain(hits, h => h.RuleName == "FIN_SWIFT_BIC");
    }

    [Theory]
    [InlineData("SWIFT: DEUTDEFF")]
    [InlineData("BIC: CHASUS33XXX")]
    [InlineData("SWIFT/BIC: BNPAFRPP")]
    [InlineData("SWIFT CODE: NWBKGB2L")]
    [InlineData("bic=COBADEFFXXX")]
    public void FinSwiftBic_retains_valid_iso3166_with_explicit_label_context(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["finance-pci"]);
        Assert.Contains(hits, h => h.RuleName == "FIN_SWIFT_BIC");
    }

    // -------------------------------------------------------------------------
    // 3. HIPAA_MRN_TAG: Zero-FP + TP-Retention
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("MRN: UNKNOWN")]
    [InlineData("PATIENT_ID: REDACTED")]
    [InlineData("MED_REC: PENDING")]
    [InlineData("MRN: EXAMPLE123")]
    public void HipaaMrnTag_rejects_digitless_and_placeholder_values(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["healthcare-hipaa"]);
        Assert.DoesNotContain(hits, h => h.RuleName == "HIPAA_MRN_TAG");
    }

    [Theory]
    [InlineData("MRN: A123456")]
    [InlineData("patient_id: P9081726")]
    [InlineData("MED_REC-7748291")]
    public void HipaaMrnTag_retains_values_with_at_least_one_digit(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["healthcare-hipaa"]);
        Assert.Contains(hits, h => h.RuleName == "HIPAA_MRN_TAG");
    }

    // -------------------------------------------------------------------------
    // 4. WEB3_WIF_PRIVKEY & WEB3_MNEMONIC_LABEL: Zero-FP + TP-Retention
    // -------------------------------------------------------------------------

    [Fact]
    public void Web3WifPrivkey_validates_base58check_sha256d_checksum()
    {
        var validUncompressed = CreateValidWif(compressed: false, seedByte: 0x2A);
        var validCompressed = CreateValidWif(compressed: true, seedByte: 0x5C);

        // Corrupt last char to break SHA-256d checksum
        var corruptedChar = validCompressed[^1] == '1' ? '2' : '1';
        var invalidChecksum = validCompressed[..^1] + corruptedChar;
        var randomBase58 = "5" + new string('A', 50);

        Assert.True(EnterpriseDlpPacks.PassesBase58CheckWif(validUncompressed));
        Assert.True(EnterpriseDlpPacks.PassesBase58CheckWif(validCompressed));
        Assert.False(EnterpriseDlpPacks.PassesBase58CheckWif(invalidChecksum));
        Assert.False(EnterpriseDlpPacks.PassesBase58CheckWif(randomBase58));

        Assert.Contains(
            EnterpriseDlpPacks.EvaluatePackRules($"wif={validUncompressed}", ["web3-treasury"]),
            h => h.RuleName == "WEB3_WIF_PRIVKEY");
        Assert.Contains(
            EnterpriseDlpPacks.EvaluatePackRules($"wif={validCompressed}", ["web3-treasury"]),
            h => h.RuleName == "WEB3_WIF_PRIVKEY");
        Assert.DoesNotContain(
            EnterpriseDlpPacks.EvaluatePackRules($"wif={invalidChecksum} {randomBase58}", ["web3-treasury"]),
            h => h.RuleName == "WEB3_WIF_PRIVKEY");
    }

    [Theory]
    [InlineData("recovery_phrase: please never share your recovery phrase words with anyone online backup store")]
    [InlineData("seed_phrase: abandon abandon abandon abandon ability able about above absent absorb abstract absurd")]
    [InlineData("mnemonic: abandon ability able about above absent absorb abstract absurd abuse access accident extra")]
    [InlineData("mnemonic: Abandon Ability Able About Above Absent Absorb Abstract Absurd Abuse Access Accident")]
    [InlineData("seed_phrase: administrator ability able about above absent absorb abstract absurd abuse access accident")]
    public void Web3MnemonicLabel_rejects_prose_stopwords_duplicates_wrong_count_or_case(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["web3-treasury"]);
        Assert.DoesNotContain(hits, h => h.RuleName == "WEB3_MNEMONIC_LABEL");
    }

    [Theory]
    [InlineData("seed_phrase=\"abandon ability able about above absent absorb abstract absurd abuse access accident\"")]
    [InlineData("mnemonic: legal winner thank year wave sausage worth useful legal winner yellow ribbon")]
    [InlineData("recovery_phrase=\"abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual\"")]
    public void Web3MnemonicLabel_retains_structurally_valid_bip39_phrases(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["web3-treasury"]);
        Assert.Contains(hits, h => h.RuleName == "WEB3_MNEMONIC_LABEL");
    }

    // -------------------------------------------------------------------------
    // 5. WEB3_EVM_PRIVKEY_LABEL: Zero-FP + TP-Retention (bare 64-hex)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("PRIVATE_KEY=0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("PRIVATE_KEY=0x0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("PRIVATE_KEY=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")]
    [InlineData("PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")]
    [InlineData("sha256=4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d")]
    public void Web3EvmPrivkey_excludes_zeros_hardhat0_and_non_privkey_hashes(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["web3-treasury"]);
        Assert.DoesNotContain(hits, h => h.RuleName == "WEB3_EVM_PRIVKEY_LABEL");
    }

    [Theory]
    [InlineData("PRIVATE_KEY=4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d")]
    [InlineData("privateKey: \"0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d\"")]
    public void Web3EvmPrivkey_retains_bare_and_prefixed_64hex_in_privkey_context(string input)
    {
        var hits = EnterpriseDlpPacks.EvaluatePackRules(input, ["web3-treasury"]);
        Assert.Contains(hits, h => h.RuleName == "WEB3_EVM_PRIVKEY_LABEL");
    }

    // -------------------------------------------------------------------------
    // 6. ENG_DB_CONN_URI, ENG_GITHUB_TOKEN, IBAN, ABA Mod-10, BuildRulesJson
    // -------------------------------------------------------------------------

    [Fact]
    public void EngDbConnUri_stops_at_json_delimiters_exempts_local_and_placeholders_and_catches_new_schemes()
    {
        // Local dev inside JSON should stop cleanly at '"' so localhost exemption works
        var localJson = "{\"db\":\"postgres://dev:pass1234@localhost:5432/app\",\"cache\":\"rediss://u:p1234@localhost\"}";
        Assert.Empty(EnterpriseDlpPacks.EvaluatePackRules(localJson, ["engineering"]));

        // Placeholder password should be exempt
        var placeholder = "postgres://admin:${DB_PASS}@prod.db.example.org/app postgres://admin:changeme@prod.db.example.org/app";
        Assert.Empty(EnterpriseDlpPacks.EvaluatePackRules(placeholder, ["engineering"]));

        // Prod URIs inside JSON must stop at '"' and cover mongodb://, rediss://, amqp://, mssql://
        string[] prodUris =
        [
            "mongodb://svc:S3cr3tPass99@mongo.prod.internal:27017/app",
            "rediss://default:S3cr3tPass99@redis.prod.internal:6380/0",
            "amqp://broker:S3cr3tPass99@mq.prod.internal:5672/vhost",
            "mssql://sa:S3cr3tPass99@sql.prod.internal:1433/prod",
        ];

        foreach (var uri in prodUris)
        {
            var json = $"{{\"conn\":\"{uri}\",\"ok\":true}}";
            var hits = EnterpriseDlpPacks.EvaluatePackRules(json, ["engineering"]);
            var hit = Assert.Single(hits, h => h.RuleName == "ENG_DB_CONN_URI");
            Assert.Equal(uri, hit.Match);
        }
    }

    [Fact]
    public void EngGithubToken_retains_github_pat_and_exempts_placeholders()
    {
        var realPat = "github_pat_11AAABBB22233344455566_778899AABBCCDDEEFF0011223344556677";
        var fakePat = "github_pat_placeholder_example_test_00000000000000000000";

        Assert.Contains(
            EnterpriseDlpPacks.EvaluatePackRules($"token={realPat}", ["engineering"]),
            h => h.RuleName == "ENG_GITHUB_TOKEN");
        Assert.DoesNotContain(
            EnterpriseDlpPacks.EvaluatePackRules($"token={fakePat}", ["engineering"]),
            h => h.RuleName == "ENG_GITHUB_TOKEN");
    }

    [Fact]
    public void FinIban_enforces_per_country_length_and_retains_lowercase_and_hyphenated_ibans()
    {
        // Valid lowercase and hyphenated DE IBANs (length 22)
        Assert.True(EnterpriseDlpPacks.PassesIbanMod97Check("de89370400440532013000"));
        Assert.True(EnterpriseDlpPacks.PassesIbanMod97Check("DE89-3704-0044-0532-0130-00"));
        Assert.True(EnterpriseDlpPacks.PassesIbanMod97Check("de89-3704-0044-0532-0130-00"));

        // Wrong per-country length (DE must be 22, not 20) even if Mod-97 happens to be 1
        Assert.False(EnterpriseDlpPacks.PassesIbanMod97Check("DE543704004405320130"));

        var hits = EnterpriseDlpPacks.EvaluatePackRules(
            "pay de89-3704-0044-0532-0130-00 and de89370400440532013000",
            ["finance-pci"]);
        Assert.Equal(2, hits.Count(h => h.RuleName == "FIN_IBAN_CANDIDATE"));
    }

    [Fact]
    public void FinRoutingAccount_enforces_aba_mod10_and_case_insensitive_label()
    {
        Assert.True(EnterpriseDlpPacks.PassesAbaRoutingMod10Check("021000021"));
        Assert.True(EnterpriseDlpPacks.PassesAbaRoutingMod10Check("121000248"));
        Assert.False(EnterpriseDlpPacks.PassesAbaRoutingMod10Check("123456789"));
        Assert.False(EnterpriseDlpPacks.PassesAbaRoutingMod10Check("000000000"));
        Assert.False(EnterpriseDlpPacks.PassesAbaRoutingMod10Check("990000002"));

        Assert.Contains(
            EnterpriseDlpPacks.EvaluatePackRules("ROUTING: 021000021", ["finance-pci"]),
            h => h.RuleName == "FIN_ROUTING_ACCOUNT");
        Assert.Contains(
            EnterpriseDlpPacks.EvaluatePackRules("ABA: 121000248", ["finance-pci"]),
            h => h.RuleName == "FIN_ROUTING_ACCOUNT");
        Assert.DoesNotContain(
            EnterpriseDlpPacks.EvaluatePackRules("ROUTING: 123456789 ABA: 000000000", ["finance-pci"]),
            h => h.RuleName == "FIN_ROUTING_ACCOUNT");
    }

    [Fact]
    public void BuildRulesJson_serializes_validator_ids_and_parses_in_engine()
    {
        var json = EnterpriseDlpPacks.BuildRulesJson(["engineering", "finance-pci", "healthcare-hipaa", "web3-treasury"]);
        using var doc = JsonDocument.Parse(json);
        var rules = doc.RootElement.GetProperty("rules").EnumerateArray().ToList();

        var validators = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var rule in rules)
        {
            var name = rule.GetProperty("name").GetString()!;
            if (rule.TryGetProperty("validator", out var valProp) && valProp.ValueKind == JsonValueKind.String)
            {
                validators[name] = valProp.GetString()!;
            }
        }

        Assert.Equal("db_conn_uri", validators["ENG_DB_CONN_URI"]);
        Assert.Equal("iban_mod97", validators["FIN_IBAN_CANDIDATE"]);
        Assert.Equal("swift_bic_iso3166", validators["FIN_SWIFT_BIC"]);
        Assert.Equal("aba_routing_mod10", validators["FIN_ROUTING_ACCOUNT"]);
        Assert.Equal("us_ssn", validators["HIPAA_US_SSN"]);
        Assert.Equal("hipaa_mrn", validators["HIPAA_MRN_TAG"]);
        Assert.Equal("web3_evm_privkey", validators["WEB3_EVM_PRIVKEY_LABEL"]);
        Assert.Equal("web3_wif_base58check", validators["WEB3_WIF_PRIVKEY"]);
        Assert.Equal("web3_bip39_mnemonic", validators["WEB3_MNEMONIC_LABEL"]);

        var parsed = EnterpriseDlpEngine.ParseCustomRulesJson(json, out var error);
        Assert.Null(error);
        Assert.Equal(rules.Count, parsed.Count);
    }

    // -------------------------------------------------------------------------
    // 7. LocalDataProtectionGuard: sk- UUID/kebab, VaultAlias {0,62}, placeholders
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("id = sk-550e8400-e29b-41d4-a716-446655440000")]
    [InlineData("id = sk-proj-550e8400-e29b-41d4-a716-446655440000")]
    [InlineData("slug = sk-user-profile-settings-panel")]
    public void LocalDataProtectionGuard_exempts_sk_uuids_and_kebab_slugs(string text)
    {
        var findings = LocalDataProtectionGuard.ScanText(text, "app.ts");
        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("key = sk-AbCdEfGhIjKlMnOpQrStUvWxYz123456")]
    [InlineData("key = sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456")]
    [InlineData("key = sk-9f8e7d6c5b4a3210fedcba9876543210")]
    public void LocalDataProtectionGuard_retains_real_sk_api_keys(string text)
    {
        var findings = LocalDataProtectionGuard.ScanText(text, "app.ts");
        Assert.Contains(findings, f => f.SecretType == "OpenAI / Anthropic API Key");
    }

    [Fact]
    public void LocalDataProtectionGuard_vault_alias_regex_enforces_max_64_chars_after_prefix()
    {
        var valid64 = "lt_vault_a" + new string('b', 62) + "z"; // 64 chars after lt_vault_
        var tooLong65 = "lt_vault_a" + new string('b', 63) + "z"; // 65 chars after lt_vault_

        Assert.True(LocalDataProtectionGuard.IsVaultOrTemplatePlaceholder(valid64));
        Assert.False(LocalDataProtectionGuard.IsVaultOrTemplatePlaceholder(tooLong65));
    }

    [Theory]
    [InlineData("API_SECRET = \"${{ secrets.API_SECRET }}\"")]
    [InlineData("API_SECRET = os.getenv(\"API_SECRET\")")]
    [InlineData("API_SECRET = os.getenv('API_SECRET', '')")]
    [InlineData("API_SECRET = os.environ[\"API_SECRET\"]")]
    [InlineData("API_SECRET = os.environ.get(\"API_SECRET\", None)")]
    [InlineData("API_SECRET = Environment.GetEnvironmentVariable(\"API_SECRET\")")]
    [InlineData("API_SECRET = import.meta.env.VITE_API_SECRET")]
    public void LocalDataProtectionGuard_exempts_expanded_env_and_template_placeholders(string line)
    {
        var findings = LocalDataProtectionGuard.ScanText(line, "config.py");
        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("API_SECRET = os.getenv(\"A\") + \"R3alPr0dSecretValue99\"")]
    [InlineData("API_SECRET = \"R3alPr0dSecretValue99\"")]
    public void LocalDataProtectionGuard_retains_real_and_concatenated_secrets(string line)
    {
        var findings = LocalDataProtectionGuard.ScanText(line, "config.py");
        Assert.Contains(findings, f => f.SecretType == "Hardcoded Password / Secret");
    }
}
