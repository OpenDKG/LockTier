// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Text;

namespace LockTier.Contracts.Http;

/// <summary>
/// Reads HTTP response payloads with a strict upper byte bound so untrusted or misbehaving
/// remote/loopback endpoints cannot exhaust process memory before signature or JSON validation.
/// </summary>
public static class BoundedHttpContentReader
{
    public const int DefaultJsonMaxBytes = 512 * 1024;
    public const int LargeJsonMaxBytes = 2 * 1024 * 1024;
    public const int BloomFilterMaxBytes = 32 * 1024 * 1024;

    public static async Task<byte[]> ReadBytesBoundedAsync(
        HttpResponseMessage response,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        if (response.Content.Headers.ContentLength is long contentLength && contentLength > maxBytes)
        {
            throw new InvalidDataException(
                $"HTTP response Content-Length ({contentLength} bytes) exceeds limit ({maxBytes} bytes).");
        }

        await using var stream = await response.Content
            .ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);
        using var ms = new MemoryStream(
            response.Content.Headers.ContentLength is long hint and > 0 and <= 4 * 1024 * 1024
                ? (int)hint
                : Math.Min(maxBytes, 16 * 1024));

        var buffer = new byte[16 * 1024];
        long total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException(
                    $"HTTP response body exceeded maximum allowed size ({maxBytes} bytes).");
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    public static async Task<string> ReadStringBoundedAsync(
        HttpResponseMessage response,
        int maxBytes = DefaultJsonMaxBytes,
        CancellationToken cancellationToken = default)
    {
        var bytes = await ReadBytesBoundedAsync(response, maxBytes, cancellationToken).ConfigureAwait(false);
        return Encoding.UTF8.GetString(bytes);
    }
}
