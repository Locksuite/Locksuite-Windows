using System;
using System.IO;
using System.Net;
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
        await SendDnsQueryAsync(_resolver.BoundPort, "www.msftconnecttest.com", 0x2002);
        Assert.Equal(1, Volatile.Read(ref fallbackHits));
        Assert.Equal(0, _wfpManager.ActiveDynamicRulesCount);

        cts.Cancel();
        fallbackServer.Close();
        await fallbackTask;
    }
}
