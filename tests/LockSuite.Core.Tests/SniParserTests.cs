using System;
using System.Collections.Generic;
using System.Text;
using LockSuite.Core;
using Xunit;

namespace LockSuite.Core.Tests;

public class SniParserTests
{
    // Construye una extension SNI (0x0000).
    private static byte[] BuildSniExtension(string hostname)
    {
        var host = Encoding.ASCII.GetBytes(hostname);
        var entry = new List<byte> { 0x00, (byte)(host.Length >> 8), (byte)(host.Length & 0xff) };
        entry.AddRange(host);

        var list = new List<byte> { (byte)(entry.Count >> 8), (byte)(entry.Count & 0xff) };
        list.AddRange(entry);

        var ext = new List<byte> { 0x00, 0x00, (byte)(list.Count >> 8), (byte)(list.Count & 0xff) };
        ext.AddRange(list);
        return ext.ToArray();
    }

    private static byte[] BuildExtension(ushort type, byte[] data)
    {
        var ext = new List<byte>
        {
            (byte)(type >> 8), (byte)(type & 0xff),
            (byte)(data.Length >> 8), (byte)(data.Length & 0xff)
        };
        ext.AddRange(data);
        return ext.ToArray();
    }

    // Construye un Handshake ClientHello (sin record header) con una lista de extensiones.
    private static byte[] BuildHandshake(params byte[][] extensions)
    {
        var extBytes = new List<byte>();
        foreach (var ext in extensions)
            extBytes.AddRange(ext);

        var body = new List<byte>();
        body.AddRange(new byte[] { 0x03, 0x03 });        // client_version
        body.AddRange(new byte[32]);                     // random
        body.Add(0x00);                                  // session_id_len = 0
        body.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // cipher_suites (len 2)
        body.AddRange(new byte[] { 0x01, 0x00 });        // compression (len 1, null)
        body.Add((byte)(extBytes.Count >> 8)); body.Add((byte)(extBytes.Count & 0xff)); // extensions_len
        body.AddRange(extBytes);

        var hs = new List<byte> { 0x01,
            (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)(body.Count & 0xff) };
        hs.AddRange(body);
        return hs.ToArray();
    }

    private static byte[] WrapInTlsRecord(byte[] handshake)
    {
        var rec = new List<byte> { 0x16, 0x03, 0x01,
            (byte)(handshake.Length >> 8), (byte)(handshake.Length & 0xff) };
        rec.AddRange(handshake);
        return rec.ToArray();
    }

    // Construye un ClientHello minimo con una extension SNI para el host dado.
    private static byte[] BuildClientHello(string hostname)
        => WrapInTlsRecord(BuildHandshake(BuildSniExtension(hostname)));

    [Theory]
    [InlineData("mitmachim.top")]
    [InlineData("www.google.com")]
    [InlineData("prog.co.il")]
    [InlineData("mail.google.com")]
    public void ExtractsSni(string host)
        => Assert.Equal(host, SniParser.TryParse(BuildClientHello(host)));

    [Theory]
    [InlineData("WWW.Google.COM", "www.google.com")]
    [InlineData("Mail.Google.COM.", "mail.google.com")]
    public void NormalizesHostNameToLowercase(string rawHost, string expected)
        => Assert.Equal(expected, SniParser.TryParse(BuildClientHello(rawHost)));

    [Theory]
    [InlineData("bad host.com")]
    [InlineData("evil\0.com")]
    [InlineData("host/path")]
    [InlineData("host:443")]
    [InlineData(".")]
    public void RejectsInvalidCharactersInHostName(string invalidHost)
    {
        var pkt = BuildClientHello(invalidHost);
        Assert.Null(SniParser.TryParse(pkt));
        var detailed = SniParser.TryParseDetailed(pkt);
        Assert.True(detailed.IsClientHello);
        Assert.Null(detailed.HostName);
        Assert.False(detailed.HasEch);
    }

    [Fact]
    public void RejectsHostNameOver253Chars()
    {
        var tooLong = new string('a', 254);
        var pkt = BuildClientHello(tooLong);
        Assert.Null(SniParser.TryParse(pkt));
        Assert.Null(SniParser.TryParseDetailed(pkt).HostName);
    }

    [Fact]
    public void DetectsEchAfterSni_AndTryParseReturnsNull()
    {
        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildExtension(0x0017, Array.Empty<byte>()),           // extended_master_secret
            BuildSniExtension("public-outer.example.com"),
            BuildExtension(0xFE0D, new byte[] { 0x00, 0x01 })      // encrypted_client_hello
        ));

        Assert.Null(SniParser.TryParse(pkt));
        var detailed = SniParser.TryParseDetailed(pkt);
        Assert.True(detailed.IsClientHello);
        Assert.True(detailed.HasEch);
        Assert.Equal("public-outer.example.com", detailed.HostName);
    }

    [Fact]
    public void DetectsEsniDraftBeforeSni()
    {
        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildExtension(0xFF0E, new byte[] { 0x01, 0x02 }),
            BuildSniExtension("outer.example.com")
        ));

        Assert.Null(SniParser.TryParse(pkt));
        var detailed = SniParser.TryParseDetailed(pkt);
        Assert.True(detailed.IsClientHello);
        Assert.True(detailed.HasEch);
        Assert.Equal("outer.example.com", detailed.HostName);
    }

    [Fact]
    public void MultipleExtensionsBeforeAndAfterSni_AreParsedCorrectly()
    {
        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildExtension(0x000A, new byte[] { 0x00, 0x02, 0x00, 0x1D }), // supported_groups
            BuildExtension(0x000D, new byte[] { 0x00, 0x02, 0x04, 0x03 }), // signature_algorithms
            BuildSniExtension("Docs.Google.COM"),
            BuildExtension(0x0010, new byte[] { 0x00, 0x03, 0x02, 0x68, 0x32 }), // ALPN
            BuildExtension(0x002B, new byte[] { 0x02, 0x03, 0x04 })        // supported_versions
        ));

        Assert.Equal("docs.google.com", SniParser.TryParse(pkt));
        var detailed = SniParser.TryParseDetailed(pkt);
        Assert.True(detailed.IsClientHello);
        Assert.False(detailed.HasEch);
        Assert.Equal("docs.google.com", detailed.HostName);
    }

    [Fact]
    public void TryParseFromHandshake_ParsesReassembledClientHello()
    {
        var hs = BuildHandshake(
            BuildExtension(0x0017, Array.Empty<byte>()),
            BuildSniExtension("drive.google.com"),
            BuildExtension(0x002B, new byte[] { 0x02, 0x03, 0x04 })
        );

        var res = SniParser.TryParseFromHandshake(hs);
        Assert.True(res.IsClientHello);
        Assert.False(res.HasEch);
        Assert.Equal("drive.google.com", res.HostName);
    }

    [Fact]
    public void Truncated_ReturnsNull()
        => Assert.Null(SniParser.TryParse(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x01, 0x01 }));

    [Fact]
    public void Empty_ReturnsNull()
        => Assert.Null(SniParser.TryParse(Array.Empty<byte>()));

    [Fact]
    public void NotHandshake_ReturnsNull()
        => Assert.Null(SniParser.TryParse(new byte[] { 0x17, 0, 0, 0, 0, 0 }));

    [Fact]
    public void ValidOuterGreaseEch_SetsHasEchTrue_AndHasBlockedEchFalse()
    {
        var greasePayload = new List<byte>
        {
            0x00,                   // type: outer(0)
            0x00, 0x01, 0x00, 0x01, // cipher_suite: HKDF-SHA256 / AES-128-GCM
            0xB6,                   // config_id
            0x00, 0x20              // enc_len = 32
        };
        greasePayload.AddRange(new byte[32]); // enc
        greasePayload.Add(0x00); greasePayload.Add(0x90); // payload_len = 144
        greasePayload.AddRange(new byte[144]);

        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildSniExtension("mail.google.com"),
            BuildExtension(0xFE0D, greasePayload.ToArray())
        ));

        var detailed = SniParser.TryParseDetailed(pkt);
        Assert.True(detailed.IsClientHello);
        Assert.Equal("mail.google.com", detailed.HostName);
        Assert.True(detailed.HasEch);
        Assert.False(detailed.HasBlockedEch);
    }

    [Fact]
    public void InnerEchOrMalformedEch_SetsHasBlockedEchTrue()
    {
        var innerPkt = WrapInTlsRecord(BuildHandshake(
            BuildSniExtension("mail.google.com"),
            BuildExtension(0xFE0D, new byte[] { 0x01 })
        ));
        var innerRes = SniParser.TryParseDetailed(innerPkt);
        Assert.True(innerRes.HasEch);
        Assert.True(innerRes.HasBlockedEch);

        var malformedPkt = WrapInTlsRecord(BuildHandshake(
            BuildSniExtension("mail.google.com"),
            BuildExtension(0xFE0D, new byte[] { 0x00, 0x01, 0x02, 0x03 })
        ));
        var malformedRes = SniParser.TryParseDetailed(malformedPkt);
        Assert.True(malformedRes.HasEch);
        Assert.True(malformedRes.HasBlockedEch);
    }

    [Fact]
    public void RejectsDuplicateServerNameExtensions()
    {
        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildSniExtension("mail.google.com"),
            BuildSniExtension("www.google.com")
        ));

        Assert.Null(SniParser.TryParse(pkt));
        Assert.Null(SniParser.TryParseDetailed(pkt).HostName);
    }

    [Fact]
    public void RejectsTruncatedExtensionLength_ExceedingRemainingBytes()
    {
        // Extension 0x0000 valid followed by a trailing extension whose elen exceeds remaining bytes
        var truncatedExt = new byte[] { 0x12, 0x34, 0x00, 0x50, 0x01, 0x02 };
        var pkt = WrapInTlsRecord(BuildHandshake(
            BuildSniExtension("mail.google.com"),
            truncatedExt
        ));

        Assert.Null(SniParser.TryParse(pkt));
        Assert.Null(SniParser.TryParseDetailed(pkt).HostName);

        // Single 0x0000 extension whose declared elen exceeds remaining bytes
        var badSniExt = new byte[] { 0x00, 0x00, 0x00, 0x40, 0x00, 0x08, 0x00, 0x00, 0x05, (byte)'a', (byte)'.', (byte)'c', (byte)'o', (byte)'m' };
        var pkt2 = WrapInTlsRecord(BuildHandshake(badSniExt));
        Assert.Null(SniParser.TryParse(pkt2));
        Assert.Null(SniParser.TryParseDetailed(pkt2).HostName);
    }

    [Fact]
    public void RejectsServerNameExtension_WithLengthMismatchOrMultipleHostNames()
    {
        // 2 + listLen != extData.Length (trailing byte inside extension)
        var host = Encoding.ASCII.GetBytes("mail.google.com");
        var entry = new List<byte> { 0x00, (byte)(host.Length >> 8), (byte)(host.Length & 0xff) };
        entry.AddRange(host);
        var listWithTrailing = new List<byte> { (byte)(entry.Count >> 8), (byte)(entry.Count & 0xff) };
        listWithTrailing.AddRange(entry);
        listWithTrailing.Add(0x99); // extra byte outside declared listLen

        var pktMismatch = WrapInTlsRecord(BuildHandshake(BuildExtension(0x0000, listWithTrailing.ToArray())));
        Assert.Null(SniParser.TryParse(pktMismatch));
        Assert.Null(SniParser.TryParseDetailed(pktMismatch).HostName);

        // Two host_name (0x00) entries in one ServerNameList
        var host2 = Encoding.ASCII.GetBytes("www.google.com");
        var twoEntries = new List<byte>();
        twoEntries.AddRange(entry);
        twoEntries.Add(0x00);
        twoEntries.Add((byte)(host2.Length >> 8));
        twoEntries.Add((byte)(host2.Length & 0xff));
        twoEntries.AddRange(host2);

        var twoList = new List<byte> { (byte)(twoEntries.Count >> 8), (byte)(twoEntries.Count & 0xff) };
        twoList.AddRange(twoEntries);

        var pktMultiple = WrapInTlsRecord(BuildHandshake(BuildExtension(0x0000, twoList.ToArray())));
        Assert.Null(SniParser.TryParse(pktMultiple));
        Assert.Null(SniParser.TryParseDetailed(pktMultiple).HostName);
    }

    [Theory]
    [InlineData("foo_bar.com")]
    [InlineData("a..b.com")]
    [InlineData(".example.com")]
    [InlineData("example.com..")]
    [InlineData("-bad.com")]
    [InlineData("bad-.com")]
    public void RejectsInvalidDnsLabelsInHostName(string invalidHost)
    {
        var pkt = BuildClientHello(invalidHost);
        Assert.Null(SniParser.TryParse(pkt));
        Assert.Null(SniParser.TryParseDetailed(pkt).HostName);
    }

    [Fact]
    public void RejectsHostNameLabelOver63Bytes_AndAccepts63Bytes()
    {
        string ok63 = new string('a', 63) + ".com";
        Assert.Equal(ok63, SniParser.TryParse(BuildClientHello(ok63)));

        string bad64 = new string('a', 64) + ".com";
        Assert.Null(SniParser.TryParse(BuildClientHello(bad64)));
    }
}
