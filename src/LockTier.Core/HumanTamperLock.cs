// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts;

namespace LockTier.Core;

/// <summary>
/// Persisted Human-in-the-Loop Tamper Lock state.
/// Stores only salted PBKDF2-SHA256 PIN hashes and salted SHA-256 hashes of
/// single-use 60-second override codes — plaintext PINs and override codes are
/// never persisted to disk, so an agent reading local files cannot extract them.
/// </summary>
public sealed class HumanTamperLockStore
{
    private const int Pbkdf2Iterations = 100_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    public static readonly TimeSpan DefaultOverrideTtl = TimeSpan.FromSeconds(60);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _filePath;
    private readonly Func<DateTimeOffset> _utcNow;

    public HumanTamperLockStore(string? directory = null, Func<DateTimeOffset>? utcNow = null)
    {
        var dir = string.IsNullOrWhiteSpace(directory)
            ? LockTierPaths.UserDataDirectory
            : directory;
        _filePath = Path.Combine(dir, "human-tamper-lock.json");
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public string FilePath => _filePath;

    public HumanTamperLockState Load()
    {
        try
        {
            if (!File.Exists(_filePath))
            {
                return new HumanTamperLockState();
            }

            var json = File.ReadAllText(_filePath);
            var parsed = JsonSerializer.Deserialize<HumanTamperLockState>(json, JsonOptions);
            if (parsed is null)
            {
                // Fail-closed: an existing but corrupt lock file must never silently unlock.
                return new HumanTamperLockState { Enabled = true, PinHashBase64 = "CORRUPT_FAIL_CLOSED" };
            }

            return parsed;
        }
        catch
        {
            if (File.Exists(_filePath))
            {
                return new HumanTamperLockState { Enabled = true, PinHashBase64 = "CORRUPT_FAIL_CLOSED" };
            }

            return new HumanTamperLockState();
        }
    }

    public bool IsEnabled()
    {
        var state = Load();
        return state.Enabled && !string.IsNullOrWhiteSpace(state.PinHashBase64);
    }

    public void EnableWithPin(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin) || pin.Trim().Length < 4)
        {
            throw new ArgumentException("Tamper PIN must be at least 4 characters.", nameof(pin));
        }

        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = HashPin(pin.Trim(), salt);
        var state = new HumanTamperLockState
        {
            Enabled = true,
            PinSaltBase64 = Convert.ToBase64String(salt),
            PinHashBase64 = Convert.ToBase64String(hash),
            UpdatedUtc = _utcNow(),
        };
        Save(state);
    }

    public bool VerifyPin(string? pin)
    {
        if (string.IsNullOrWhiteSpace(pin))
        {
            return false;
        }

        var state = Load();
        if (!state.Enabled ||
            string.IsNullOrWhiteSpace(state.PinSaltBase64) ||
            string.IsNullOrWhiteSpace(state.PinHashBase64))
        {
            return false;
        }

        try
        {
            var salt = Convert.FromBase64String(state.PinSaltBase64);
            var expected = Convert.FromBase64String(state.PinHashBase64);
            var actual = HashPin(pin.Trim(), salt);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public bool DisableWithPin(string? pin)
    {
        if (!VerifyPin(pin))
        {
            return false;
        }

        var state = Load();
        state.Enabled = false;
        state.OverrideSaltBase64 = null;
        state.OverrideHashBase64 = null;
        state.OverrideExpiresUtc = null;
        state.UpdatedUtc = _utcNow();
        Save(state);
        return true;
    }

    /// <summary>
    /// Issues a single-use 6-digit numeric human override code valid for <paramref name="ttl"/>
    /// (default 60 seconds). Only the salted SHA-256 hash is stored on disk.
    /// </summary>
    public HumanOverrideCodeReceipt IssueOverrideCode(TimeSpan? ttl = null)
    {
        var effectiveTtl = ttl is { TotalSeconds: >= 5 and <= 300 } ? ttl.Value : DefaultOverrideTtl;
        var codeInt = RandomNumberGenerator.GetInt32(100_000, 1_000_000);
        var code = codeInt.ToString("D6", CultureInfo.InvariantCulture);
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = HashOverrideCode(code, salt);
        var expiresUtc = _utcNow().Add(effectiveTtl);

        var state = Load();
        state.OverrideSaltBase64 = Convert.ToBase64String(salt);
        state.OverrideHashBase64 = Convert.ToBase64String(hash);
        state.OverrideExpiresUtc = expiresUtc;
        state.UpdatedUtc = _utcNow();
        Save(state);

        return new HumanOverrideCodeReceipt(code, expiresUtc);
    }

    /// <summary>
    /// Validates and atomically consumes a single-use 6-digit override code.
    /// Returns true if the code matched and was not expired; false otherwise.
    /// </summary>
    public bool TryConsumeOverrideCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        var state = Load();
        if (string.IsNullOrWhiteSpace(state.OverrideSaltBase64) ||
            string.IsNullOrWhiteSpace(state.OverrideHashBase64) ||
            state.OverrideExpiresUtc is null)
        {
            return false;
        }

        var now = _utcNow();
        if (now > state.OverrideExpiresUtc.Value)
        {
            ClearOverride(state);
            return false;
        }

        try
        {
            var salt = Convert.FromBase64String(state.OverrideSaltBase64);
            var expected = Convert.FromBase64String(state.OverrideHashBase64);
            var actual = HashOverrideCode(code.Trim(), salt);
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
            {
                return false;
            }

            ClearOverride(state);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Checks whether a guard-disable / protection-off action is authorized:
    /// always allowed when Tamper Lock is disabled; when enabled, requires either
    /// a valid PIN or a valid single-use 60s override code.
    /// </summary>
    public bool AuthorizeSensitiveAction(string? pinOrOverrideCode)
    {
        if (!IsEnabled())
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(pinOrOverrideCode))
        {
            return false;
        }

        return TryConsumeOverrideCode(pinOrOverrideCode) || VerifyPin(pinOrOverrideCode);
    }

    private void ClearOverride(HumanTamperLockState state)
    {
        state.OverrideSaltBase64 = null;
        state.OverrideHashBase64 = null;
        state.OverrideExpiresUtc = null;
        state.UpdatedUtc = _utcNow();
        Save(state);
    }

    private void Save(HumanTamperLockState state)
    {
        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(state, JsonOptions);
        var tmp = _filePath + $".{Guid.NewGuid():N}.tmp";
        File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, _filePath, overwrite: true);
    }

    private static byte[] HashPin(string pin, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(pin),
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            HashBytes);

    private static byte[] HashOverrideCode(string code, byte[] salt)
    {
        var codeBytes = Encoding.UTF8.GetBytes(code);
        var combined = new byte[salt.Length + codeBytes.Length];
        Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
        Buffer.BlockCopy(codeBytes, 0, combined, salt.Length, codeBytes.Length);
        return SHA256.HashData(combined);
    }
}

public sealed class HumanTamperLockState
{
    public bool Enabled { get; set; }
    public string? PinSaltBase64 { get; set; }
    public string? PinHashBase64 { get; set; }
    public string? OverrideSaltBase64 { get; set; }
    public string? OverrideHashBase64 { get; set; }
    public DateTimeOffset? OverrideExpiresUtc { get; set; }
    public DateTimeOffset UpdatedUtc { get; set; }
}

public sealed record HumanOverrideCodeReceipt(string Code, DateTimeOffset ExpiresUtc);
