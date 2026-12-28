// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Text;

namespace LockTier.Service.Hosting.Dns;

internal sealed record DnsQueryInfo(string Domain, int QuestionEnd);

internal static class DnsProtocol
{
    public const int HeaderLength = 12;

    public const int MaxQueryBytes = 4096;

    public static bool TryParseQuery(ReadOnlySpan<byte> buffer, out DnsQueryInfo? query)
    {
        query = null;
        if (buffer.Length < HeaderLength)
        {
            return false;
        }

        var questionCount = BinaryPrimitives.ReadUInt16BigEndian(buffer[4..6]);
        if (questionCount != 1)
        {
            return false;
        }

        var offset = HeaderLength;
        var labels = new List<string>(4);
        var totalLength = 0;

        while (true)
        {
            if (offset >= buffer.Length)
            {
                return false;
            }

            var labelLength = buffer[offset++];
            if (labelLength == 0)
            {
                break;
            }

            if ((labelLength & 0xC0) != 0 || labelLength > 63 || offset + labelLength > buffer.Length)
            {
                return false;
            }

            totalLength += labelLength + 1;
            if (totalLength > 254)
            {
                return false;
            }

            var labelBytes = buffer.Slice(offset, labelLength);
            // RFC 1035 / RFC 6763 (DNS-SD): allow printable ASCII including space (0x20) for
            // AirPrint/Bonjour service instance names, while rejecting control/non-ASCII bytes
            // and literal '.' (0x2E) inside a wire label so attackers cannot smuggle dot-padded
            // label injections past suffix matching.
            foreach (var b in labelBytes)
            {
                if (b is < 32 or > 126 or (byte)'.')
                {
                    return false;
                }
            }

            var label = Encoding.ASCII.GetString(labelBytes);

            labels.Add(label);
            offset += labelLength;
        }

        if (offset + 4 > buffer.Length)
        {
            return false;
        }

        // Root zone query (single 0x00 label) is represented as "." so PrivacyShieldPolicy can
        // classify it as a passthrough query instead of failing with FORMERR.
        var domain = labels.Count == 0
            ? "."
            : string.Join('.', labels).ToLowerInvariant();
        query = new DnsQueryInfo(domain, offset + 4);
        return true;
    }

    public static byte[] BuildResponse(ReadOnlySpan<byte> query, int questionEnd, byte responseCode)
    {
        var length = Math.Clamp(questionEnd, HeaderLength, query.Length);
        var response = new byte[length];
        query[..length].CopyTo(response);

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
        // Keep RD, set QR and RA, clear the reserved bits and replace the response code.
        flags = (ushort)((flags & 0x0100) | 0x8080 | (responseCode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), flags);

        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(10, 2), 0);
        return response;
    }

    public static byte[] BuildError(ReadOnlySpan<byte> query, byte responseCode)
    {
        if (query.Length < HeaderLength)
        {
            return [];
        }

        var response = new byte[HeaderLength];
        query[..HeaderLength].CopyTo(response);

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
        flags = (ushort)((flags & 0x0100) | 0x8080 | (responseCode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), flags);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(4, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(10, 2), 0);
        return response;
    }

    public static ushort ReadId(ReadOnlySpan<byte> query) =>
        BinaryPrimitives.ReadUInt16BigEndian(query[..2]);

    /// <summary>
    /// True when an upstream reply carries the same transaction id and question as the query.
    /// Without this check a delayed or mismatched datagram from a compromised upstream is relayed
    /// to the client.
    /// </summary>
    public static bool IsMatchingResponse(ReadOnlySpan<byte> query, int questionEnd, ReadOnlySpan<byte> response)
    {
        if (query.Length < HeaderLength ||
            questionEnd <= HeaderLength ||
            questionEnd > query.Length ||
            response.Length < questionEnd)
        {
            return false;
        }

        return (response[2] & 0x80) != 0 &&
               BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2)) == 1 &&
               response[0] == query[0] &&
               response[1] == query[1] &&
               QuestionsMatch(query[12..questionEnd], response[12..questionEnd]);
    }

    private static bool QuestionsMatch(ReadOnlySpan<byte> queryQuestion, ReadOnlySpan<byte> responseQuestion)
    {
        if (queryQuestion.Length != responseQuestion.Length || queryQuestion.Length < 5)
        {
            return false;
        }

        var qnameLength = queryQuestion.Length - 4;
        var offset = 0;
        while (offset < qnameLength)
        {
            var labelLength = queryQuestion[offset];
            if (responseQuestion[offset] != labelLength)
            {
                return false;
            }

            offset++;
            if (labelLength == 0)
            {
                break;
            }

            if ((labelLength & 0xC0) != 0 || offset + labelLength > qnameLength)
            {
                return false;
            }

            for (var i = 0; i < labelLength; i++)
            {
                if (ToLowerAscii(queryQuestion[offset + i]) != ToLowerAscii(responseQuestion[offset + i]))
                {
                    return false;
                }
            }

            offset += labelLength;
        }

        return offset == qnameLength &&
               queryQuestion[qnameLength..].SequenceEqual(responseQuestion[qnameLength..]);
    }

    private static byte ToLowerAscii(byte value) =>
        value is >= (byte)'A' and <= (byte)'Z' ? (byte)(value + 32) : value;
}
