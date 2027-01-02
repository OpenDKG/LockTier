// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Privacy;

namespace LockTier.Service;

/// <summary>
/// Stores the compiled, validated source rules atomically using transparent GZip compression
/// (~90% smaller on disk than raw JSON while remaining backward-compatible with legacy
/// uncompressed <c>privacy-shield-rules.json</c> files). The previous file is retained as a
/// rollback copy; malformed files are ignored rather than partially applied.
/// </summary>
public sealed class PrivacyShieldRuleStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _path;

    public PrivacyShieldRuleStore(string? path = null)
    {
        _path = path ?? PrivacyShieldPaths.Resolve("privacy-shield-rules.json");
    }

    public string RulesPath => _path;

    public string PreviousPath => _path + ".previous";

    public IReadOnlyList<PrivacyShieldStoredRule> Load()
    {
        var primary = TryLoadFromPath(_path);
        if (primary.Count > 0)
        {
            return primary;
        }

        // H6: Fall back to the previous verified ruleset snapshot if the primary file is missing
        // or corrupted on restart so Privacy Shield never drops into a 0-rule fail-open state.
        return TryLoadFromPath(PreviousPath);
    }

    private const long MaxCompressedBytes = 32L * 1024 * 1024;
    private const long MaxDecompressedBytes = 128L * 1024 * 1024;
    private const int MaxRules = 2_000_000;

    private static List<PrivacyShieldStoredRule> TryLoadFromPath(string path)
    {
        if (!File.Exists(path) || LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
        {
            return [];
        }

        try
        {
            // Stream the ruleset directly (auto-detecting GZip 0x1F 0x8B vs legacy plain JSON)
            // instead of allocating a ~90 MB string on the Large Object Heap, with a hard
            // decompressed byte cap to prevent GZip-bomb OOM in the privileged service.
            using var fileStream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 64 * 1024,
                FileOptions.SequentialScan);
            if (fileStream.Length == 0 || fileStream.Length > MaxCompressedBytes)
            {
                return [];
            }

            var b0 = fileStream.ReadByte();
            var b1 = fileStream.ReadByte();
            fileStream.Position = 0;
            var isGzip = b0 == 0x1F && b1 == 0x8B;

            List<PrivacyShieldStoredRule>? loaded;
            if (isGzip)
            {
                using var gzip = new GZipStream(fileStream, CompressionMode.Decompress, leaveOpen: true);
                using var bounded = new BoundedReadStream(gzip, MaxDecompressedBytes);
                loaded = JsonSerializer.Deserialize<List<PrivacyShieldStoredRule>>(bounded, JsonOptions);
            }
            else
            {
                using var bounded = new BoundedReadStream(fileStream, MaxDecompressedBytes);
                loaded = JsonSerializer.Deserialize<List<PrivacyShieldStoredRule>>(bounded, JsonOptions);
            }

            if (loaded is null || loaded.Count == 0 || loaded.Count > MaxRules)
            {
                return [];
            }

            var sourcePool = new Dictionary<string, string>(StringComparer.Ordinal);
            for (var i = 0; i < loaded.Count; i++)
            {
                var item = loaded[i];
                if (!sourcePool.TryGetValue(item.SourceId, out var pooledSource))
                {
                    pooledSource = item.SourceId;
                    sourcePool[pooledSource] = pooledSource;
                }
                else if (!ReferenceEquals(item.SourceId, pooledSource))
                {
                    loaded[i] = item with { SourceId = pooledSource };
                }
            }

            return loaded;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return [];
        }
    }

    public bool Save(IReadOnlyList<PrivacyShieldStoredRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        try
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new InvalidOperationException("Privacy Shield rules path has no directory.");
            Directory.CreateDirectory(directory);

            var temporary = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 64 * 1024,
            };
            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var fileStream = new FileStream(temporary, streamOptions))
            using (var gzip = new GZipStream(fileStream, CompressionLevel.Fastest, leaveOpen: false))
            {
                JsonSerializer.Serialize(gzip, rules, JsonOptions);
            }

            ServiceFiles.SetOwnerOnly(temporary);

            // Only rotate _path into PreviousPath when _path is a non-reparse, verified non-empty
            // ruleset so a corrupted primary file never overwrites a known-good .previous backup.
            if (File.Exists(_path) &&
                !LockTier.Contracts.PathSafety.IsReparsePointInPath(_path) &&
                !LockTier.Contracts.PathSafety.IsReparsePointInPath(PreviousPath) &&
                HasAtLeastOneValidRule(_path))
            {
                var prevTemp = PreviousPath + ".tmp-" + Guid.NewGuid().ToString("N");
                var prevOptions = new FileStreamOptions
                {
                    Mode = FileMode.Create,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    BufferSize = 64 * 1024,
                };
                if (!OperatingSystem.IsWindows())
                {
                    prevOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using (var src = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var dst = new FileStream(prevTemp, prevOptions))
                {
                    src.CopyTo(dst);
                }

                ServiceFiles.SetOwnerOnly(prevTemp);
                File.Move(prevTemp, PreviousPath, overwrite: true);
            }

            File.Move(temporary, _path, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private static bool HasAtLeastOneValidRule(string path)
    {
        try
        {
            using var fileStream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fileStream.Length < 2)
            {
                return false;
            }

            var b0 = fileStream.ReadByte();
            var b1 = fileStream.ReadByte();
            fileStream.Position = 0;
            var isGzip = b0 == 0x1F && b1 == 0x8B;

            using Stream dataStream = isGzip
                ? new GZipStream(fileStream, CompressionMode.Decompress, leaveOpen: false)
                : fileStream;

            var buffer = new byte[16 * 1024];
            var totalRead = 0;
            while (totalRead < buffer.Length)
            {
                var n = dataStream.Read(buffer, totalRead, buffer.Length - totalRead);
                if (n <= 0)
                {
                    break;
                }

                totalRead += n;
            }

            if (totalRead < 2)
            {
                return false;
            }

            // Skip optional UTF-8 BOM (0xEF 0xBB 0xBF) on uncompressed JSON files.
            var startOffset = totalRead >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF ? 3 : 0;
            var reader = new Utf8JsonReader(buffer.AsSpan(startOffset, totalRead - startOffset), isFinalBlock: totalRead < buffer.Length, state: default);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartArray)
            {
                return false;
            }

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            var hasValidDomain = false;
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.PropertyName &&
                    reader.ValueTextEquals("domain"u8))
                {
                    hasValidDomain = reader.Read() &&
                                     reader.TokenType == JsonTokenType.String &&
                                     !string.IsNullOrWhiteSpace(reader.GetString());
                    break;
                }

                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    break;
                }
            }

            if (!hasValidDomain)
            {
                return false;
            }

            // For GZip archives, drain the stream in a tiny 16 KB buffer to EOF so GZip CRC32/ISIZE
            // trailer verification catches truncated/corrupt files without allocating the rule list.
            if (isGzip)
            {
                var drain = new byte[16 * 1024];
                while (dataStream.Read(drain, 0, drain.Length) > 0)
                {
                }
            }

            return true;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return false;
        }
    }

    private sealed class BoundedReadStream(Stream inner, long maxBytes) : Stream
    {
        private long _totalRead;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _totalRead; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = inner.Read(buffer, offset, count);
            _totalRead += read;
            if (_totalRead > maxBytes)
            {
                throw new InvalidDataException($"Ruleset stream exceeded maximum allowed size of {maxBytes} bytes.");
            }

            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            var read = inner.Read(buffer);
            _totalRead += read;
            if (_totalRead > maxBytes)
            {
                throw new InvalidDataException($"Ruleset stream exceeded maximum allowed size of {maxBytes} bytes.");
            }

            return read;
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
