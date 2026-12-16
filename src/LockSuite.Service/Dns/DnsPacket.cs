using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LockSuite.Service.Dns;

public sealed class DnsRecord
{
    public string Name { get; set; } = "";
    public ushort Type { get; set; }
    public ushort Class { get; set; }
    public uint Ttl { get; set; }
    public IPAddress? IpAddress { get; set; }
    public string CName { get; set; } = "";
}

public sealed class DnsPacket
{
    public ushort TransactionId { get; set; }
    public ushort Flags { get; set; }
    public ushort QdCount { get; set; }
    public string QuestionName { get; set; } = "";
    public ushort QuestionType { get; set; }
    public ushort QuestionClass { get; set; }
    public List<DnsRecord> Answers { get; } = new();

    public bool IsQuery => (Flags & 0x8000) == 0;
    public bool RecursionDesired => (Flags & 0x0100) != 0;
    public bool IsTruncated => (Flags & 0x0200) != 0;

    public const ushort TypeA = 1;
    public const ushort TypeCNAME = 5;
    public const ushort TypeAAAA = 28;
    public const ushort TypeSVCB = 64;
    public const ushort TypeHTTPS = 65;

    public static DnsPacket? Parse(byte[] buffer, int length)
    {
        if (buffer == null || length < 12) return null;

        try
        {
            var packet = new DnsPacket();
            packet.TransactionId = (ushort)((buffer[0] << 8) | buffer[1]);
            packet.Flags = (ushort)((buffer[2] << 8) | buffer[3]);
            ushort qdCount = (ushort)((buffer[4] << 8) | buffer[5]);
            ushort anCount = (ushort)((buffer[6] << 8) | buffer[7]);
            packet.QdCount = qdCount;

            int offset = 12;
            for (int q = 0; q < qdCount; q++)
            {
                if (!TryReadDomainName(buffer, ref offset, length, out string qName))
                    return null;
                if (offset + 4 > length)
                    return null;

                ushort qType = (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
                ushort qClass = (ushort)((buffer[offset + 2] << 8) | buffer[offset + 3]);
                offset += 4;

                if (q == 0)
                {
                    packet.QuestionName = qName;
                    packet.QuestionType = qType;
                    packet.QuestionClass = qClass;
                }
            }

            for (int i = 0; i < anCount; i++)
            {
                if (offset >= length) return null;
                if (!TryReadDomainName(buffer, ref offset, length, out string answerName))
                {
                    return null;
                }
                if (offset + 10 > length) return null;

                ushort type = (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
                ushort cls = (ushort)((buffer[offset + 2] << 8) | buffer[offset + 3]);
                uint ttl = ((uint)buffer[offset + 4] << 24) |
                           ((uint)buffer[offset + 5] << 16) |
                           ((uint)buffer[offset + 6] << 8) |
                           buffer[offset + 7];
                ushort rdLength = (ushort)((buffer[offset + 8] << 8) | buffer[offset + 9]);
                offset += 10;

                if (offset + rdLength > length) return null;

                IPAddress? ip = null;
                string cname = "";
                if (type == TypeA && rdLength == 4)
                {
                    byte[] ipBytes = new byte[4];
                    Buffer.BlockCopy(buffer, offset, ipBytes, 0, 4);
                    ip = new IPAddress(ipBytes);
                }
                else if (type == TypeAAAA && rdLength == 16)
                {
                    byte[] ipBytes = new byte[16];
                    Buffer.BlockCopy(buffer, offset, ipBytes, 0, 16);
                    ip = new IPAddress(ipBytes);
                }
                else if (type == TypeCNAME && rdLength > 0)
                {
                    int cnameOffset = offset;
                    if (!TryReadDomainName(buffer, ref cnameOffset, length, out cname))
                    {
                        return null;
                    }
                }

                offset += rdLength;

                packet.Answers.Add(new DnsRecord
                {
                    Name = answerName,
                    Type = type,
                    Class = cls,
                    Ttl = ttl,
                    IpAddress = ip,
                    CName = cname
                });
            }

            return packet;
        }
        catch
        {
            return null;
        }
    }

    public static byte[] CreateNxDomainResponse(byte[] queryBuffer, int queryLength)
        => CreateErrorResponse(queryBuffer, queryLength, 3);

    public static byte[] CreateServFailResponse(byte[] queryBuffer, int queryLength)
        => CreateErrorResponse(queryBuffer, queryLength, 2);

    public static byte[] CreateFormErrResponse(byte[] queryBuffer, int queryLength)
        => CreateErrorResponse(queryBuffer, queryLength, 1);

    public static byte[] CreateNoDataResponse(byte[] queryBuffer, int queryLength)
        => CreateErrorResponse(queryBuffer, queryLength, 0);

    public static byte[] CreateErrorResponse(byte[] queryBuffer, int queryLength, byte rcode)
    {
        if (queryBuffer == null || queryLength < 12)
        {
            return Array.Empty<byte>();
        }

        ushort qdCount = (ushort)((queryBuffer[4] << 8) | queryBuffer[5]);
        int copyLength;
        byte qdHigh;
        byte qdLow;

        if (qdCount == 0 || queryLength <= 12)
        {
            copyLength = 12;
            qdHigh = 0;
            qdLow = 0;
        }
        else
        {
            copyLength = FindQuestionEnd(queryBuffer, queryLength);
            qdHigh = 0;
            qdLow = 1;
        }

        byte[] response = new byte[copyLength];
        Buffer.BlockCopy(queryBuffer, 0, response, 0, copyLength);

        // Transaction ID queda intacto (bytes 0 y 1)
        // Flags: QR=1, RD=preservado, RA=1, RCODE=(rcode & 0x0F)
        byte origRd = (byte)(queryBuffer[2] & 0x01);
        response[2] = (byte)(0x80 | origRd);
        response[3] = (byte)(0x80 | (rcode & 0x0F));

        // Contadores
        response[4] = qdHigh; response[5] = qdLow;
        response[6] = 0; response[7] = 0;   // ANCount = 0
        response[8] = 0; response[9] = 0;   // NSCount = 0
        response[10] = 0; response[11] = 0; // ARCount = 0

        return response;
    }

    public static byte[] CreateSyntheticAResponse(byte[] queryBuffer, int queryLength, IPAddress ipv4, uint ttl = 60)
    {
        if (ipv4 == null || ipv4.AddressFamily != AddressFamily.InterNetwork)
        {
            return Array.Empty<byte>();
        }

        return CreateSyntheticIpResponses(queryBuffer, queryLength, new[] { (ipv4, ttl) }, TypeA);
    }

    /// <summary>
    /// Construye una respuesta DNS A limpia conteniendo únicamente las IPs IPv4 públicas válidas
    /// indicadas (descartando privadas/especiales o IPv6). Devuelve vacío si no queda ninguna IP válida.
    /// </summary>
    public static byte[] BuildSyntheticAResponse(
        byte[] queryBuffer,
        int queryLength,
        IEnumerable<(IPAddress Ip, uint Ttl)> records)
    {
        if (records == null) return Array.Empty<byte>();
        var filtered = new List<(IPAddress Ip, uint Ttl)>();
        foreach (var (rawIp, ttl) in records)
        {
            if (rawIp == null) continue;
            var ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
            if (ip.AddressFamily != AddressFamily.InterNetwork) continue;
            if (DnsResolver.IsPrivateOrSpecialIp(ip)) continue;
            filtered.Add((ip, ttl));
        }

        return filtered.Count > 0
            ? CreateSyntheticIpResponses(queryBuffer, queryLength, filtered, TypeA)
            : Array.Empty<byte>();
    }

    /// <summary>
    /// Construye una respuesta DNS AAAA limpia conteniendo únicamente las IPs IPv6 públicas válidas
    /// indicadas. Devuelve vacío si no queda ninguna IP válida.
    /// </summary>
    public static byte[] BuildSyntheticAAAAResponse(
        byte[] queryBuffer,
        int queryLength,
        IEnumerable<(IPAddress Ip, uint Ttl)> records)
    {
        if (records == null) return Array.Empty<byte>();
        var filtered = new List<(IPAddress Ip, uint Ttl)>();
        foreach (var (ip, ttl) in records)
        {
            if (ip == null || ip.IsIPv4MappedToIPv6 || ip.AddressFamily != AddressFamily.InterNetworkV6) continue;
            if (DnsResolver.IsPrivateOrSpecialIp(ip)) continue;
            filtered.Add((ip, ttl));
        }

        return filtered.Count > 0
            ? CreateSyntheticIpResponses(queryBuffer, queryLength, filtered, TypeAAAA)
            : Array.Empty<byte>();
    }

    private static byte[] CreateSyntheticIpResponses(
        byte[] queryBuffer,
        int queryLength,
        IReadOnlyList<(IPAddress Ip, uint Ttl)> records,
        ushort rrType)
    {
        if (queryBuffer == null || queryLength <= 12 || records.Count == 0)
        {
            return Array.Empty<byte>();
        }

        ushort qdCount = (ushort)((queryBuffer[4] << 8) | queryBuffer[5]);
        if (qdCount == 0)
        {
            return Array.Empty<byte>();
        }

        int questionEnd = FindQuestionEnd(queryBuffer, queryLength);
        if (questionEnd <= 12)
        {
            return Array.Empty<byte>();
        }

        int expectedIpLen = rrType == TypeAAAA ? 16 : 4;
        int recordSize = 12 + expectedIpLen; // 2B ptr + 2B type + 2B class + 4B ttl + 2B rdlen + IP
        byte[] response = new byte[questionEnd + records.Count * recordSize];
        Buffer.BlockCopy(queryBuffer, 0, response, 0, questionEnd);

        byte origRd = (byte)(queryBuffer[2] & 0x01);
        response[2] = (byte)(0x80 | origRd); // QR=1, RD=preservado
        response[3] = 0x80;                  // RA=1, RCODE=0 (NOERROR)

        response[4] = 0; response[5] = 1;    // QDCount = 1
        response[6] = (byte)(records.Count >> 8);
        response[7] = (byte)records.Count;   // ANCount
        response[8] = 0; response[9] = 0;    // NSCount = 0
        response[10] = 0; response[11] = 0;  // ARCount = 0

        int p = questionEnd;
        foreach (var (ip, ttl) in records)
        {
            byte[] ipBytes = ip.GetAddressBytes();
            if (ipBytes.Length != expectedIpLen)
            {
                return Array.Empty<byte>();
            }

            response[p++] = 0xC0; response[p++] = 0x0C; // Puntero al QNAME en offset 12
            response[p++] = (byte)(rrType >> 8); response[p++] = (byte)rrType;
            response[p++] = 0x00; response[p++] = 0x01; // CLASS = IN (1)
            response[p++] = (byte)(ttl >> 24);
            response[p++] = (byte)(ttl >> 16);
            response[p++] = (byte)(ttl >> 8);
            response[p++] = (byte)ttl;
            response[p++] = (byte)(expectedIpLen >> 8);
            response[p++] = (byte)expectedIpLen;
            Buffer.BlockCopy(ipBytes, 0, response, p, expectedIpLen);
            p += expectedIpLen;
        }

        return response;
    }

    public const ushort TypeOPT = 41;

    /// <summary>
    /// Obtiene el tamaño máximo de payload UDP anunciado por el cliente vía EDNS0 (OPT RR),
    /// o 512 bytes (RFC 1035) si la consulta no incluye EDNS0 válido.
    /// </summary>
    public static int GetClientUdpPayloadSize(byte[] queryBuffer, int queryLength)
    {
        if (queryBuffer == null || queryLength < 12) return 512;

        ushort qdCount = (ushort)((queryBuffer[4] << 8) | queryBuffer[5]);
        ushort anCount = (ushort)((queryBuffer[6] << 8) | queryBuffer[7]);
        ushort nsCount = (ushort)((queryBuffer[8] << 8) | queryBuffer[9]);
        ushort arCount = (ushort)((queryBuffer[10] << 8) | queryBuffer[11]);

        if (arCount == 0) return 512;

        int offset = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TryReadDomainName(queryBuffer, ref offset, queryLength, out _)) return 512;
            if (offset + 4 > queryLength) return 512;
            offset += 4;
        }

        int nonOptRrs = anCount + nsCount;
        for (int i = 0; i < nonOptRrs; i++)
        {
            if (!TryReadDomainName(queryBuffer, ref offset, queryLength, out _)) return 512;
            if (offset + 10 > queryLength) return 512;
            ushort rdLen = (ushort)((queryBuffer[offset + 8] << 8) | queryBuffer[offset + 9]);
            offset += 10;
            if (offset + rdLen > queryLength) return 512;
            offset += rdLen;
        }

        for (int i = 0; i < arCount; i++)
        {
            if (!TryReadDomainName(queryBuffer, ref offset, queryLength, out _)) return 512;
            if (offset + 10 > queryLength) return 512;
            ushort rrType = (ushort)((queryBuffer[offset] << 8) | queryBuffer[offset + 1]);
            ushort rrClass = (ushort)((queryBuffer[offset + 2] << 8) | queryBuffer[offset + 3]);
            ushort rdLen = (ushort)((queryBuffer[offset + 8] << 8) | queryBuffer[offset + 9]);
            offset += 10;
            if (offset + rdLen > queryLength) return 512;
            offset += rdLen;

            if (rrType == TypeOPT)
            {
                return Math.Max(512, (int)rrClass);
            }
        }

        return 512;
    }

    /// <summary>
    /// Si una respuesta UDP excede el límite permitido (512B o el tamaño EDNS0 de la consulta),
    /// devuelve una respuesta truncada (TC=1, AN/NS/AR=0) para que el cliente reintente por TCP/53.
    /// </summary>
    public static byte[] TruncateForUdpIfNeeded(byte[] queryBuffer, int queryLength, byte[] response)
    {
        if (response == null || response.Length < 12) return response ?? Array.Empty<byte>();
        int maxUdpBytes = GetClientUdpPayloadSize(queryBuffer, queryLength);
        if (response.Length <= maxUdpBytes) return response;

        ushort qdCount = (ushort)((response[4] << 8) | response[5]);
        int copyLen = 12;
        byte qdHigh = 0;
        byte qdLow = 0;

        if (qdCount > 0 && response.Length > 12)
        {
            int qEnd = FindQuestionEnd(response, response.Length);
            if (qEnd > 12 && qEnd <= maxUdpBytes)
            {
                copyLen = qEnd;
                qdHigh = 0;
                qdLow = 1;
            }
        }

        byte[] truncated = new byte[copyLen];
        Buffer.BlockCopy(response, 0, truncated, 0, copyLen);
        truncated[2] = (byte)(truncated[2] | 0x02); // TC = 1
        truncated[4] = qdHigh; truncated[5] = qdLow;
        truncated[6] = 0; truncated[7] = 0; // ANCOUNT = 0
        truncated[8] = 0; truncated[9] = 0; // NSCOUNT = 0
        truncated[10] = 0; truncated[11] = 0; // ARCOUNT = 0
        return truncated;
    }

    public static byte[] BuildStandardQuery(string hostname, ushort qtype, ushort txId)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            throw new ArgumentException("Hostname inválido.", nameof(hostname));
        }

        string clean = hostname.Trim().TrimEnd('.');
        if (clean.Length == 0)
        {
            throw new ArgumentException("Hostname inválido.", nameof(hostname));
        }

        using var ms = new MemoryStream(64);
        // Header (12 bytes)
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)txId);
        ms.WriteByte(0x01); // RD = 1
        ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT = 1
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT = 0
        ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT = 0
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ARCOUNT = 0

        // QNAME
        string[] labels = clean.Split('.');
        foreach (string label in labels)
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            if (labelBytes.Length == 0 || labelBytes.Length > 63)
            {
                throw new ArgumentException($"Label DNS inválido en '{hostname}'.", nameof(hostname));
            }
            ms.WriteByte((byte)labelBytes.Length);
            ms.Write(labelBytes, 0, labelBytes.Length);
        }
        ms.WriteByte(0x00); // Terminador de QNAME

        // QTYPE y QCLASS = IN (1)
        ms.WriteByte((byte)(qtype >> 8));
        ms.WriteByte((byte)qtype);
        ms.WriteByte(0x00);
        ms.WriteByte(0x01);

        return ms.ToArray();
    }

    private static int FindQuestionEnd(byte[] queryBuffer, int queryLength)
    {
        int offset = 12;
        while (offset < queryLength)
        {
            byte len = queryBuffer[offset];
            if (len == 0)
            {
                offset += 5; // byte nulo + QType (2B) + QClass (2B)
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                offset += 6; // Puntero de compresión (2B) + QType (2B) + QClass (2B)
                break;
            }
            if ((len & 0xC0) != 0)
            {
                offset = queryLength;
                break;
            }
            offset += 1 + len;
        }

        return Math.Min(offset, queryLength);
    }

    private static bool TryReadDomainName(byte[] buffer, ref int offset, int length, out string name)
    {
        name = string.Empty;
        if (offset < 0 || offset >= length) return false;

        var sb = new StringBuilder();
        int currentOffset = offset;
        bool jumped = false;
        bool terminated = false;
        int maxJumps = 16;

        while (currentOffset < length)
        {
            byte len = buffer[currentOffset];
            if (len == 0)
            {
                currentOffset++;
                if (!jumped) offset = currentOffset;
                terminated = true;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                // Puntero de compresión (14 bits)
                if (currentOffset + 1 >= length) return false;
                int pointer = ((len & 0x3F) << 8) | buffer[currentOffset + 1];
                if (pointer >= length) return false;
                if (!jumped) offset = currentOffset + 2;
                jumped = true;
                currentOffset = pointer;
                if (--maxJumps < 0) return false; // Prevenir loops
                continue;
            }

            if ((len & 0xC0) != 0)
            {
                // Etiqueta inválida (0x40..0xBF: > 63 bytes o bits reservados 01/10)
                return false;
            }

            currentOffset++;
            if (currentOffset + len > length) return false;

            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(buffer, currentOffset, len));
            currentOffset += len;

            if (!jumped) offset = currentOffset;
        }

        if (!terminated)
        {
            return false;
        }

        name = sb.ToString();
        return true;
    }
}
