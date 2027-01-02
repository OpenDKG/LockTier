// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;

namespace LockTier.Core;

/// <summary>
/// Persisted Human-in-the-Loop Tamper Lock state.
/// Stores only salted PBKDF2-SHA256 PIN hashes, an unforgeable unlock-proof commitment
/// (anchored in Admin/SYSTEM-owned MachineDataDirectory by LockTier.Service), and salted
/// PBKDF2-SHA256 hashes of single-use 60-second 8-character alphanumeric override codes.
/// Plaintext PINs and override codes are never persisted to disk.
/// </summary>
public sealed class HumanTamperLockStore
{
    private const int Pbkdf2Iterations = 100_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int OverrideCodeLength = 8;
    private const string OverrideAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 unambiguous chars (~40 bits)
    public static readonly TimeSpan DefaultOverrideTtl = TimeSpan.FromSeconds(60);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _filePath;
    private readonly bool _isDefaultUserStore;
    private readonly Func<DateTimeOffset> _utcNow;

    public HumanTamperLockStore(string? directory = null, Func<DateTimeOffset>? utcNow = null)
    {
        _isDefaultUserStore = string.IsNullOrWhiteSpace(directory);
        var dir = _isDefaultUserStore
            ? LockTierPaths.UserDataDirectory
            : directory!;
        _filePath = Path.Combine(dir, "human-tamper-lock.json");
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public string FilePath => _filePath;

    private const int MaxLockFileBytes = 64 * 1024;

    public HumanTamperLockState Load()
    {
        try
        {
            if (LockTier.Contracts.PathSafety.IsReparsePointInPath(_filePath))
            {
                return new HumanTamperLockState { Enabled = true, PinHashBase64 = "CORRUPT_FAIL_CLOSED" };
            }

            if (!File.Exists(_filePath))
            {
                return new HumanTamperLockState();
            }

            string json;
            try
            {
                json = ReadBoundedUtf8(_filePath, MaxLockFileBytes);
            }
            catch (IOException)
            {
                Thread.Sleep(15);
                if (LockTier.Contracts.PathSafety.IsReparsePointInPath(_filePath))
                {
                    return new HumanTamperLockState { Enabled = true, PinHashBase64 = "CORRUPT_FAIL_CLOSED" };
                }

                json = ReadBoundedUtf8(_filePath, MaxLockFileBytes);
            }

            var parsed = JsonSerializer.Deserialize<HumanTamperLockState>(json, JsonOptions);
            if (parsed is null)
            {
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

    private static string ReadBoundedUtf8(string path, int maxBytes)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (fs.CanSeek && fs.Length > maxBytes)
        {
            throw new IOException("Human tamper lock file exceeds maximum allowed size.");
        }

        using var ms = new MemoryStream();
        var buffer = new byte[4096];
        var total = 0;
        int read;
        while ((read = fs.Read(buffer, 0, Math.Min(buffer.Length, (maxBytes + 1) - total))) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                throw new IOException("Human tamper lock file exceeds maximum allowed size.");
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public bool IsEnabled()
    {
        var state = Load();
        if (state.Enabled && !string.IsNullOrWhiteSpace(state.PinHashBase64))
        {
            return true;
        }

        // If the user-writable lock file was overwritten with {"enabled":false} without a valid PIN
        // proof, the SYSTEM/root-owned machine mirror remains "block" — fail closed for CLI actions.
        return _isDefaultUserStore && IsMachineMirrorLocked();
    }

    private static bool IsMachineMirrorLocked()
    {
        var machineModePath = Path.Combine(LockTierPaths.MachineDataDirectory, "agent-guard-mode.txt");
        try
        {
            if (!File.Exists(machineModePath))
            {
                return false;
            }

            if (LockTier.Contracts.PathSafety.IsReparsePointInPath(machineModePath))
            {
                return true;
            }

            var raw = ReadBoundedUtf8(machineModePath, 256).Trim();
            return string.Equals(raw, "block", StringComparison.OrdinalIgnoreCase);
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch
        {
            return true;
        }
    }

    public void EnableWithPin(string pin, string? currentPin = null)
    {
        if (string.IsNullOrWhiteSpace(pin) || pin.Trim().Length < 4)
        {
            throw new ArgumentException("Tamper PIN must be at least 4 characters.", nameof(pin));
        }

        var existing = Load();
        if (existing.Enabled && !string.IsNullOrWhiteSpace(existing.PinHashBase64))
        {
            if (string.Equals(existing.PinHashBase64, "CORRUPT_FAIL_CLOSED", StringComparison.Ordinal) ||
                !VerifyPin(currentPin))
            {
                throw new InvalidOperationException("Human Tamper Lock is already enabled; verify the current PIN before changing it.");
            }
        }

        var trimmed = pin.Trim();
        var pinSalt = RandomNumberGenerator.GetBytes(SaltBytes);
        var pinHash = HashSecret(trimmed, pinSalt);

        // Derive an independent unlock proof secret whose SHA-256 commitment is anchored by
        // LockTier.Service in Admin/SYSTEM-only MachineDataDirectory. Overwriting this user file
        // with {"enabled":false} without the real PIN cannot produce a valid UnlockProofBase64.
        var unlockSalt = RandomNumberGenerator.GetBytes(SaltBytes);
        var unlockSecret = HashSecret("unlock:" + trimmed, unlockSalt);
        var unlockCommitment = SHA256.HashData(unlockSecret);

        var state = new HumanTamperLockState
        {
            Enabled = true,
            PinSaltBase64 = Convert.ToBase64String(pinSalt),
            PinHashBase64 = Convert.ToBase64String(pinHash),
            UnlockSaltBase64 = Convert.ToBase64String(unlockSalt),
            UnlockCommitmentBase64 = Convert.ToBase64String(unlockCommitment),
            UnlockProofBase64 = null,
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
            var actual = HashSecret(pin.Trim(), salt);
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
        string? unlockProof = null;
        if (!string.IsNullOrWhiteSpace(state.UnlockSaltBase64))
        {
            try
            {
                var unlockSalt = Convert.FromBase64String(state.UnlockSaltBase64);
                var secret = HashSecret("unlock:" + pin!.Trim(), unlockSalt);
                unlockProof = Convert.ToBase64String(secret);
            }
            catch
            {
            }
        }

        state.Enabled = false;
        state.UnlockProofBase64 = unlockProof;
        state.OverrideSaltBase64 = null;
        state.OverrideHashBase64 = null;
        state.OverrideExpiresUtc = null;
        state.UpdatedUtc = _utcNow();
        Save(state);
        return true;
    }

    /// <summary>
    /// Verifies that <paramref name="unlockProofBase64"/> matches <paramref name="expectedCommitmentBase64"/>
    /// (i.e. <c>SHA256(proof) == commitment</c>). Used by <c>LockTier.Service</c> so an unprivileged
    /// overwrite of <c>human-tamper-lock.json</c> with <c>{"enabled":false}</c> cannot clear the
    /// machine-wide lock file.
    /// </summary>
    public static bool VerifyUnlockProof(string? unlockProofBase64, string? expectedCommitmentBase64)
    {
        if (string.IsNullOrWhiteSpace(unlockProofBase64) || string.IsNullOrWhiteSpace(expectedCommitmentBase64))
        {
            return false;
        }

        try
        {
            var proof = Convert.FromBase64String(unlockProofBase64);
            var expected = Convert.FromBase64String(expectedCommitmentBase64);
            var actual = SHA256.HashData(proof);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Issues a single-use 8-character alphanumeric human override code (~40 bits entropy)
    /// hashed with PBKDF2-SHA256 (100k iterations) and valid for <paramref name="ttl"/> (default 60s).
    /// </summary>
    public HumanOverrideCodeReceipt IssueOverrideCode(TimeSpan? ttl = null)
    {
        var effectiveTtl = ttl is { TotalSeconds: >= 5 and <= 300 } ? ttl.Value : DefaultOverrideTtl;
        var chars = new char[OverrideCodeLength];
        for (var i = 0; i < OverrideCodeLength; i++)
        {
            chars[i] = OverrideAlphabet[RandomNumberGenerator.GetInt32(OverrideAlphabet.Length)];
        }

        var code = new string(chars);
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = HashSecret(code, salt);
        var expiresUtc = _utcNow().Add(effectiveTtl);

        WithCrossProcessLock(() =>
        {
            var state = Load();
            state.OverrideSaltBase64 = Convert.ToBase64String(salt);
            state.OverrideHashBase64 = Convert.ToBase64String(hash);
            state.OverrideExpiresUtc = expiresUtc;
            state.UpdatedUtc = _utcNow();
            Save(state);
        });

        return new HumanOverrideCodeReceipt(code, expiresUtc);
    }

    /// <summary>
    /// Validates and atomically consumes a single-use override code under a cross-process lock
    /// (preventing parallel TOCTOU double-consumption).
    /// </summary>
    public bool TryConsumeOverrideCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        var normalized = code.Trim().ToUpperInvariant();
        var consumed = false;
        WithCrossProcessLock(() =>
        {
            var state = Load();
            if (string.IsNullOrWhiteSpace(state.OverrideSaltBase64) ||
                string.IsNullOrWhiteSpace(state.OverrideHashBase64) ||
                state.OverrideExpiresUtc is null)
            {
                return;
            }

            var now = _utcNow();
            if (now > state.OverrideExpiresUtc.Value)
            {
                ClearOverride(state);
                return;
            }

            try
            {
                var salt = Convert.FromBase64String(state.OverrideSaltBase64);
                var expected = Convert.FromBase64String(state.OverrideHashBase64);
                var actual = HashSecret(normalized, salt);
                if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                {
                    return;
                }

                ClearOverride(state);
                consumed = true;
            }
            catch
            {
            }
        });

        return consumed;
    }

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

    private void WithCrossProcessLock(Action action)
    {
        var lockPath = _filePath + ".lock";
        var dir = Path.GetDirectoryName(lockPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        for (var attempt = 0; attempt < 25; attempt++)
        {
            try
            {
                using var fs = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                action();
                return;
            }
            catch (IOException) when (attempt < 24)
            {
                Thread.Sleep(20);
            }
        }

        throw new IOException($"Could not acquire lock on {lockPath}");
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
        if (PathSafety.IsReparsePointInPath(_filePath))
        {
            throw new IOException("Refused to write Human Tamper Lock file through a symlink or reparse point.");
        }

        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(state, JsonOptions);
        var tmp = _filePath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(tmp, _filePath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tmp))
                {
                    File.Delete(tmp);
                }
            }
            catch
            {
            }

            throw;
        }
    }

    private static byte[] HashSecret(string secret, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(secret),
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            HashBytes);
}

public sealed class HumanTamperLockState
{
    public bool Enabled { get; set; }
    public string? PinSaltBase64 { get; set; }
    public string? PinHashBase64 { get; set; }
    public string? UnlockSaltBase64 { get; set; }
    public string? UnlockCommitmentBase64 { get; set; }
    public string? UnlockProofBase64 { get; set; }
    public string? OverrideSaltBase64 { get; set; }
    public string? OverrideHashBase64 { get; set; }
    public DateTimeOffset? OverrideExpiresUtc { get; set; }
    public DateTimeOffset UpdatedUtc { get; set; }
}

public sealed record HumanOverrideCodeReceipt(string Code, DateTimeOffset ExpiresUtc);
