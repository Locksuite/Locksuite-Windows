using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Learning;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class DnsResolverTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ConfigManager _configManager;
    private readonly WfpManager _wfpManager;
    private readonly LearningManager _learningManager;
    private readonly DnsResolver _resolver;

    public DnsResolverTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locksuite_dnstests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _configManager = new ConfigManager(NullLogger<ConfigManager>.Instance, Path.Combine(_tempDir, "whitelist.json"));
        _wfpManager = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
        _wfpManager.Initialize(failClosed: false);
        _learningManager = new LearningManager(NullLogger<LearningManager>.Instance, Path.Combine(_tempDir, "blocked.json"));
        _resolver = new DnsResolver(
            NullLogger<DnsResolver>.Instance,
            _configManager,
            _wfpManager,
            _learningManager,
            listenPort: 0);
    }

    public void Dispose()
    {
        _resolver.Dispose();
        _learningManager.Dispose();
        _wfpManager.Dispose();
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private static byte[] BuildAResponse(byte[] query, IPAddress answerIp, uint ttl = 120)
    {
        // Copia header + question y agrega respuesta A apuntando a offset 0xC00C
        byte[] ipBytes = answerIp.GetAddressBytes();
        byte[] resp = new byte[query.Length + 16];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, NOERROR
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1

        int pos = query.Length;
        resp[pos++] = 0xC0;
        resp[pos++] = 0x0C;
        resp[pos++] = 0x00;
        resp[pos++] = 0x01; // TYPE=A
        resp[pos++] = 0x00;
        resp[pos++] = 0x01; // CLASS=IN
        resp[pos++] = (byte)(ttl >> 24);
        resp[pos++] = (byte)(ttl >> 16);
        resp[pos++] = (byte)(ttl >> 8);
        resp[pos++] = (byte)ttl;
        resp[pos++] = 0x00;
        resp[pos++] = 0x04;
        Buffer.BlockCopy(ipBytes, 0, resp, pos, 4);
        return resp;
    }

    private static async Task<byte[]> SendDnsQueryAsync(int port, string domain, ushort txId)
    {
        byte[] query = DnsPacket.BuildStandardQuery(domain, DnsPacket.TypeA, txId);
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        await client.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port));
        await client.SendAsync(query, SocketFlags.None);

        byte[] buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int read = await client.ReceiveAsync(buf, SocketFlags.None, cts.Token);
        byte[] res = new byte[read];
        Buffer.BlockCopy(buf, 0, res, 0, read);
        return res;
    }

    [Fact]
    public async Task Query_WhenPrimaryTimesOutAndFallbackResponds_PromotesFallbackAndResetsOnDemand()
    {
        using var silentPrimary = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silentPrimary.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var primaryEp = (IPEndPoint)silentPrimary.LocalEndPoint!;

        using var fallbackServer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        fallbackServer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var fallbackEp = (IPEndPoint)fallbackServer.LocalEndPoint!;

        int primaryHits = 0;
        int fallbackHits = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var primaryTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    await silentPrimary.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    Interlocked.Increment(ref primaryHits);
                }
                catch { break; }
            }
        });

        var fallbackTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await fallbackServer.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    Interlocked.Increment(ref fallbackHits);
                    byte[] query = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, query, 0, res.ReceivedBytes);
                    byte[] reply = BuildAResponse(query, IPAddress.Parse("93.184.216.34"));
                    await fallbackServer.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.ConfigureUpstreamsForTests(
            new[] { primaryEp },
            fallbackUpstreams: new[] { fallbackEp },
            primaryWithFallbackTimeoutMs: 120,
            upstreamTimeoutMs: 500);
        _resolver.Start();
        Assert.True(_resolver.IsListening);

        // 1ra consulta: primario agota timeout, fallback responde y queda priorizado temporalmente
        byte[] resp1 = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x1001);
        var parsed1 = DnsPacket.Parse(resp1, resp1.Length);
        Assert.NotNull(parsed1);
        Assert.Single(parsed1!.Answers);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), parsed1.Answers[0].IpAddress);
        Assert.Equal(1, Volatile.Read(ref primaryHits));
        Assert.Equal(1, Volatile.Read(ref fallbackHits));
        Assert.Equal(1, _wfpManager.ActiveDynamicRulesCount);

        // 2da consulta: va directo al fallback sin volver a esperar timeout del primario
        byte[] resp2 = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftncsi.com", 0x1002);
        var parsed2 = DnsPacket.Parse(resp2, resp2.Length);
        Assert.NotNull(parsed2);
        Assert.Single(parsed2!.Answers);
        Assert.Equal(1, Volatile.Read(ref primaryHits));
        Assert.Equal(2, Volatile.Read(ref fallbackHits));

        // Al restablecer preferencia (cambio de red / fin portal cautivo), vuelve a probar el primario primero
        _resolver.ResetUpstreamPreference();
        byte[] resp3 = await SendDnsQueryAsync(_resolver.BoundPort, "time.windows.com", 0x1003);
        var parsed3 = DnsPacket.Parse(resp3, resp3.Length);
        Assert.NotNull(parsed3);
        Assert.Single(parsed3!.Answers);
        Assert.Equal(2, Volatile.Read(ref primaryHits));
        Assert.Equal(3, Volatile.Read(ref fallbackHits));

        cts.Cancel();
        silentPrimary.Close();
        fallbackServer.Close();
        await Task.WhenAll(primaryTask, fallbackTask);
    }

    [Fact]
    public async Task Query_ViaFallback_StillBlocksDisallowedDomainAndPrivateIp()
    {
        using var fallbackServer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        fallbackServer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var fallbackEp = (IPEndPoint)fallbackServer.LocalEndPoint!;

        int fallbackHits = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var fallbackTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await fallbackServer.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    Interlocked.Increment(ref fallbackHits);
                    byte[] query = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, query, 0, res.ReceivedBytes);
                    // Simula DNS spoofing devolviendo IP privada (192.168.1.50)
                    byte[] reply = BuildAResponse(query, IPAddress.Parse("192.168.1.50"));
                    await fallbackServer.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.ConfigureUpstreamsForTests(
            Array.Empty<IPEndPoint>(),
            fallbackUpstreams: new[] { fallbackEp },
            primaryWithFallbackTimeoutMs: 120,
            upstreamTimeoutMs: 500);
        _resolver.Start();

        // Dominio no permitido ni siquiera consulta al fallback (NXDOMAIN RCODE=3)
        byte[] blockedResp = await SendDnsQueryAsync(_resolver.BoundPort, "not-allowed-site.example", 0x2001);
        Assert.Equal(0x83, blockedResp[3]);
        Assert.Equal(0, Volatile.Read(ref fallbackHits));

        // Dominio permitido al que el fallback responde con IP privada NO abre regla en WFP
        byte[] privateResp = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x2002);
        Assert.Equal(1, Volatile.Read(ref fallbackHits));
        Assert.Equal(0, _wfpManager.ActiveDynamicRulesCount);
        var parsedPrivate = DnsPacket.Parse(privateResp, privateResp.Length);
        Assert.NotNull(parsedPrivate);
        Assert.Empty(parsedPrivate!.Answers);

        cts.Cancel();
        fallbackServer.Close();
        await fallbackTask;
    }

    private static byte[] BuildAAAAResponse(byte[] query, IPAddress ipv6, uint ttl = 120)
    {
        byte[] ipBytes = ipv6.GetAddressBytes();
        byte[] resp = new byte[query.Length + 28];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1

        int pos = query.Length;
        resp[pos++] = 0xC0; resp[pos++] = 0x0C;
        resp[pos++] = 0x00; resp[pos++] = 0x1C; // TYPE=AAAA (28)
        resp[pos++] = 0x00; resp[pos++] = 0x01; // CLASS=IN
        resp[pos++] = (byte)(ttl >> 24);
        resp[pos++] = (byte)(ttl >> 16);
        resp[pos++] = (byte)(ttl >> 8);
        resp[pos++] = (byte)ttl;
        resp[pos++] = 0x00; resp[pos++] = 0x10; // RDLENGTH=16
        Buffer.BlockCopy(ipBytes, 0, resp, pos, 16);
        return resp;
    }

    private static byte[] BuildMultiAResponse(byte[] query, params (IPAddress Ip, uint Ttl)[] records)
    {
        byte[] resp = new byte[query.Length + records.Length * 16];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = (byte)(records.Length >> 8);
        resp[7] = (byte)records.Length;

        int pos = query.Length;
        foreach (var (ip, ttl) in records)
        {
            byte[] ipBytes = ip.GetAddressBytes();
            resp[pos++] = 0xC0; resp[pos++] = 0x0C;
            resp[pos++] = 0x00; resp[pos++] = 0x01; // TYPE=A
            resp[pos++] = 0x00; resp[pos++] = 0x01; // CLASS=IN
            resp[pos++] = (byte)(ttl >> 24);
            resp[pos++] = (byte)(ttl >> 16);
            resp[pos++] = (byte)(ttl >> 8);
            resp[pos++] = (byte)ttl;
            resp[pos++] = 0x00; resp[pos++] = 0x04;
            Buffer.BlockCopy(ipBytes, 0, resp, pos, 4);
            pos += 4;
        }
        return resp;
    }

    private static async Task<byte[]> SendDnsQueryTcpAsync(int port, string domain, ushort txId)
    {
        byte[] query = DnsPacket.BuildStandardQuery(domain, DnsPacket.TypeA, txId);
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var stream = tcp.GetStream();

        byte[] framed = new byte[2 + query.Length];
        framed[0] = (byte)(query.Length >> 8);
        framed[1] = (byte)query.Length;
        Buffer.BlockCopy(query, 0, framed, 2, query.Length);
        await stream.WriteAsync(framed);
        await stream.FlushAsync();

        byte[] lenBuf = new byte[2];
        await stream.ReadExactlyAsync(lenBuf);
        int respLen = (lenBuf[0] << 8) | lenBuf[1];
        byte[] resp = new byte[respLen];
        await stream.ReadExactlyAsync(resp);
        return resp;
    }

    [Fact]
    public async Task Query_UseSniProxy_Ipv6OnlyDomain_QueriesAAAA_ReturnsLoopbackAndCachesIpv6()
    {
        using var upstream = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        upstream.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)upstream.LocalEndPoint!;

        var expectedIpv6 = IPAddress.Parse("2607:f8b0:4005:80b::200e");
        int seenA = 0;
        int seenAAAA = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var serverTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await upstream.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    var parsedQ = DnsPacket.Parse(q, q.Length)!;
                    byte[] reply;
                    if (parsedQ.QuestionType == DnsPacket.TypeA)
                    {
                        Interlocked.Increment(ref seenA);
                        reply = DnsPacket.CreateNoDataResponse(q, q.Length);
                    }
                    else
                    {
                        Interlocked.Increment(ref seenAAAA);
                        reply = BuildAAAAResponse(q, expectedIpv6, 180);
                    }
                    await upstream.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.SetSniProxyActiveProvider(() => true);
        _resolver.ConfigureUpstreamsForTests(new[] { upstreamEp }, upstreamTimeoutMs: 500);
        _resolver.Start();

        byte[] resp = await SendDnsQueryAsync(_resolver.BoundPort, "mail.google.com", 0x3001);
        var parsed = DnsPacket.Parse(resp, resp.Length);
        Assert.NotNull(parsed);
        Assert.Single(parsed!.Answers);
        Assert.Equal(IPAddress.Loopback, parsed.Answers[0].IpAddress);
        Assert.Equal(1, Volatile.Read(ref seenA));
        Assert.Equal(1, Volatile.Read(ref seenAAAA));

        var cachedIps = await _resolver.ResolveUpstreamIpsAsync("mail.google.com", CancellationToken.None);
        Assert.Single(cachedIps);
        Assert.Equal(expectedIpv6, cachedIps[0]);

        cts.Cancel();
        upstream.Close();
        await serverTask;
    }

    [Fact]
    public async Task Query_UseSniProxy_NxDomainOnA_DoesNotQueryAAAA()
    {
        using var upstream = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        upstream.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)upstream.LocalEndPoint!;

        int seenAAAA = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await upstream.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    var parsedQ = DnsPacket.Parse(q, q.Length)!;
                    if (parsedQ.QuestionType == DnsPacket.TypeAAAA) Interlocked.Increment(ref seenAAAA);
                    byte[] reply = DnsPacket.CreateNxDomainResponse(q, q.Length);
                    await upstream.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.SetSniProxyActiveProvider(() => true);
        _resolver.ConfigureUpstreamsForTests(new[] { upstreamEp }, upstreamTimeoutMs: 500);
        _resolver.Start();

        byte[] resp = await SendDnsQueryAsync(_resolver.BoundPort, "mail.google.com", 0x3002);
        Assert.Equal(3, resp[3] & 0x0F); // NXDOMAIN
        Assert.Equal(0, Volatile.Read(ref seenAAAA));

        cts.Cancel();
        upstream.Close();
        await serverTask;
    }

    [Fact]
    public async Task Query_DirectMode_MixedPrivateAndPublicIps_SynthesizesCleanResponseWithoutPrivateIp()
    {
        using var upstream = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        upstream.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)upstream.LocalEndPoint!;

        var privateIp = IPAddress.Parse("192.168.1.50");
        var publicIp = IPAddress.Parse("93.184.216.34");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var serverTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await upstream.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    byte[] reply = BuildMultiAResponse(q, (privateIp, 120u), (publicIp, 240u));
                    await upstream.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.ConfigureUpstreamsForTests(new[] { upstreamEp }, upstreamTimeoutMs: 500);
        _resolver.Start();

        byte[] resp = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x4001);
        var parsed = DnsPacket.Parse(resp, resp.Length);
        Assert.NotNull(parsed);
        Assert.Single(parsed!.Answers);
        Assert.Equal(publicIp, parsed.Answers[0].IpAddress);
        Assert.Equal(1, _wfpManager.ActiveDynamicRulesCount);

        cts.Cancel();
        upstream.Close();
        await serverTask;
    }

    [Theory]
    [InlineData(2)] // SERVFAIL
    [InlineData(5)] // REFUSED
    public async Task Query_WhenPrimaryReturnsServFailOrRefused_TriesFallbackAndPromotesIt(byte errorRcode)
    {
        using var primary = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        primary.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var primaryEp = (IPEndPoint)primary.LocalEndPoint!;

        using var fallback = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        fallback.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var fallbackEp = (IPEndPoint)fallback.LocalEndPoint!;

        int primaryHits = 0;
        int fallbackHits = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var primaryTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await primary.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    Interlocked.Increment(ref primaryHits);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    byte[] err = DnsPacket.CreateErrorResponse(q, q.Length, errorRcode);
                    await primary.SendToAsync(err, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        var fallbackTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await fallback.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    Interlocked.Increment(ref fallbackHits);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    byte[] reply = BuildAResponse(q, IPAddress.Parse("93.184.216.34"));
                    await fallback.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.ConfigureUpstreamsForTests(
            new[] { primaryEp },
            fallbackUpstreams: new[] { fallbackEp },
            primaryWithFallbackTimeoutMs: 250,
            upstreamTimeoutMs: 500);
        _resolver.Start();

        byte[] resp1 = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x5001);
        var parsed1 = DnsPacket.Parse(resp1, resp1.Length);
        Assert.NotNull(parsed1);
        Assert.Single(parsed1!.Answers);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), parsed1.Answers[0].IpAddress);
        Assert.Equal(1, Volatile.Read(ref primaryHits));
        Assert.Equal(1, Volatile.Read(ref fallbackHits));

        // La 2da consulta va directo al fallback promovido
        byte[] resp2 = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftncsi.com", 0x5002);
        var parsed2 = DnsPacket.Parse(resp2, resp2.Length);
        Assert.NotNull(parsed2);
        Assert.Single(parsed2!.Answers);
        Assert.Equal(1, Volatile.Read(ref primaryHits));
        Assert.Equal(2, Volatile.Read(ref fallbackHits));

        cts.Cancel();
        primary.Close();
        fallback.Close();
        await Task.WhenAll(primaryTask, fallbackTask);
    }

    [Fact]
    public async Task Query_OverUdpExceeding512Bytes_SetsTcFlagAndTcpRetryReturnsFullAnswers()
    {
        using var upstreamUdp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        upstreamUdp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)upstreamUdp.LocalEndPoint!;

        var manyIps = new (IPAddress Ip, uint Ttl)[32];
        for (int i = 0; i < manyIps.Length; i++)
        {
            manyIps[i] = (new IPAddress(new byte[] { 93, 184, 216, (byte)(i + 1) }), 240u);
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            byte[] buf = new byte[2048];
            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await upstreamUdp.ReceiveFromAsync(buf, SocketFlags.None, ep, cts.Token);
                    byte[] q = new byte[res.ReceivedBytes];
                    Buffer.BlockCopy(buf, 0, q, 0, res.ReceivedBytes);
                    byte[] reply = BuildMultiAResponse(q, manyIps);
                    await upstreamUdp.SendToAsync(reply, SocketFlags.None, res.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        _resolver.ConfigureUpstreamsForTests(new[] { upstreamEp }, upstreamTimeoutMs: 500);
        _resolver.Start();

        // UDP sin EDNS recibe TC=1 y ANCOUNT=0
        byte[] udpResp = await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x6001);
        Assert.NotEqual(0, udpResp[2] & 0x02);
        Assert.Equal(0, (udpResp[6] << 8) | udpResp[7]);

        // Reintento TCP recibe los 32 registros completos
        byte[] tcpResp = await SendDnsQueryTcpAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x6002);
        var parsedTcp = DnsPacket.Parse(tcpResp, tcpResp.Length);
        Assert.NotNull(parsedTcp);
        Assert.Equal(32, parsedTcp!.Answers.Count);

        cts.Cancel();
        upstreamUdp.Close();
        await serverTask;
    }

    [Fact]
    public async Task Dispose_ConcurrentlyWithActiveQueries_DoesNotThrowOrDeadlock()
    {
        using var silentUpstream = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silentUpstream.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)silentUpstream.LocalEndPoint!;

        _resolver.ConfigureUpstreamsForTests(new[] { upstreamEp }, upstreamTimeoutMs: 2000);
        _resolver.Start();

        // Disparar consultas en vuelo sin respuesta inmediata
        var queryTasks = new List<Task>();
        for (int i = 0; i < 6; i++)
        {
            ushort id = (ushort)(0x7000 + i);
            queryTasks.Add(Task.Run(async () =>
            {
                try { await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", id); } catch { }
            }));
        }

        await Task.Delay(30);

        var disposeTasks = new List<Task>();
        for (int i = 0; i < 8; i++)
        {
            disposeTasks.Add(Task.Run(() => _resolver.Dispose()));
        }

        await Task.WhenAll(disposeTasks).WaitAsync(TimeSpan.FromSeconds(3));
        silentUpstream.Close();
        await Task.WhenAll(queryTasks).WaitAsync(TimeSpan.FromSeconds(6));
    }

    [Fact]
    public void DnsConfigurator_SelectDnsServers_IgnoresVirtualAdaptersAndPrioritizesPhysicalWithGateway()
    {
        var wslDns = IPAddress.Parse("172.25.160.1");
        var dockerDns = IPAddress.Parse("172.17.0.1");
        var staleStaticDns = IPAddress.Parse("10.99.99.99");
        var wifiDns = IPAddress.Parse("192.168.1.1");

        var candidates = new[]
        {
            new DnsConfigurator.InterfaceDnsCandidate("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet, true, false, new[] { wslDns }),
            new DnsConfigurator.InterfaceDnsCandidate("DockerNAT", "Docker Desktop Adapter", NetworkInterfaceType.Ethernet, true, true, new[] { dockerDns }),
            new DnsConfigurator.InterfaceDnsCandidate("Ethernet 2", "Realtek PCIe GbE Family Controller", NetworkInterfaceType.Ethernet, true, false, new[] { staleStaticDns }),
            new DnsConfigurator.InterfaceDnsCandidate("Wi-Fi", "Intel(R) Wi-Fi 6 AX201", NetworkInterfaceType.Wireless80211, true, true, new[] { wifiDns })
        };

        var selected = DnsConfigurator.SelectDnsServers(candidates);
        Assert.Single(selected);
        Assert.Equal(wifiDns, selected[0]);

        // En VM Hyper-V huésped sin adaptador físico, usa el NIC virtual con gateway (pero nunca WSL/Docker)
        var vmCandidates = new[]
        {
            new DnsConfigurator.InterfaceDnsCandidate("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet, true, false, new[] { wslDns }),
            new DnsConfigurator.InterfaceDnsCandidate("Ethernet", "Microsoft Hyper-V Network Adapter", NetworkInterfaceType.Ethernet, true, true, new[] { wifiDns })
        };

        var vmSelected = DnsConfigurator.SelectDnsServers(vmCandidates);
        Assert.Single(vmSelected);
        Assert.Equal(wifiDns, vmSelected[0]);
    }
}
