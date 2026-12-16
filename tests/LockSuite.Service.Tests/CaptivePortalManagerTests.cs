using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Service.CaptivePortal;
using LockSuite.Service.Dns;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class CaptivePortalManagerTests
{
    private sealed class MockWfpManager : IWfpManager
    {
        private ulong _nextId = 100;

        public bool IsActive => true;
        public bool IsSimulationMode => true;
        public bool IsDynamicSessionActive => false;
        public int ActiveDynamicRulesCount { get; private set; }
        public bool AllowLocalNetwork { get; private set; }

        public List<IPAddress> AllowedIps { get; } = new();
        public List<(IPAddress Ip, ushort Port, byte Protocol)> AllowedIpPorts { get; } = new();
        public List<ulong> RemovedFilterIds { get; } = new();

        public void Initialize(bool failClosed) { }
        public void Initialize(bool failClosed, bool allowLocalNetwork) { AllowLocalNetwork = allowLocalNetwork; }
        public void SetAllowLocalNetwork(bool enabled) { AllowLocalNetwork = enabled; }

        public ulong AllowIpTemporary(IPAddress ip, TimeSpan duration)
        {
            AllowedIps.Add(ip);
            ActiveDynamicRulesCount++;
            return _nextId++;
        }

        public ulong AllowIpPortTemporary(IPAddress ip, ushort remotePort, byte protocol, TimeSpan duration)
        {
            AllowedIpPorts.Add((ip, remotePort, protocol));
            ActiveDynamicRulesCount++;
            return _nextId++;
        }

        public void RemoveDynamicRule(ulong filterId)
        {
            RemovedFilterIds.Add(filterId);
        }

        public void RemoveDynamicRules(IEnumerable<ulong> filterIds)
        {
            foreach (var id in filterIds)
            {
                RemovedFilterIds.Add(id);
                if (ActiveDynamicRulesCount > 0) ActiveDynamicRulesCount--;
            }
        }

        public void RemoveAllDynamicRules() { ActiveDynamicRulesCount = 0; }
        public void Rollback() { }
        public string RunHealthCheck() => "MockWfpManager OK";
        public void StartAutoRollback(TimeSpan timeout, Action? onRollback = null) { }
        public void CancelAutoRollback() { }
        public void Dispose() { }
    }

    [Fact]
    public void Start_WhenNoLocalAddresses_ReturnsZeroAndDoesNotActivate()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => Array.Empty<IPAddress>());

        int opened = manager.Start(5);

        Assert.Equal(0, opened);
        Assert.False(manager.IsActive);
        Assert.Equal(0, manager.RemainingSeconds);
        Assert.Empty(wfp.AllowedIps);
        Assert.Empty(wfp.RemovedFilterIds);
    }

    [Fact]
    public void Start_OpensTwoRules_AndEndInvokesRemoveDynamicRulesWithThoseIds()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var locals = new[]
        {
            IPAddress.Parse("192.168.1.1"),
            IPAddress.Parse("192.168.1.2")
        };

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => locals);

        int opened = manager.Start(5);

        Assert.Equal(2, opened);
        Assert.True(manager.IsActive);
        Assert.Equal(locals, wfp.AllowedIps);
        Assert.Empty(wfp.RemovedFilterIds);

        manager.End();

        Assert.False(manager.IsActive);
        Assert.Equal(new ulong[] { 100, 101 }, wfp.RemovedFilterIds);
    }

    [Fact]
    public void Dispose_CleansTimerAndRevokesRulesWithoutThrowing()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var locals = new[]
        {
            IPAddress.Parse("10.0.0.1"),
            IPAddress.Parse("10.0.0.2")
        };

        var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => locals);

        Assert.Equal(2, manager.Start(10));
        Assert.True(manager.IsActive);

        manager.Dispose();
        manager.Dispose(); // idempotente

        Assert.False(manager.IsActive);
        Assert.Equal(new ulong[] { 100, 101 }, wfp.RemovedFilterIds);
    }

    [Fact]
    public void Start_WithPublicDnsOnly_OpensPort53UdpAndTcp_AndRevokesOnEnd()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var publicDns = IPAddress.Parse("200.115.192.29");

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => Array.Empty<IPAddress>(),
            publicDnsProvider: () => new[] { publicDns });

        int opened = manager.Start(5);

        Assert.Equal(1, opened);
        Assert.True(manager.IsActive);
        Assert.Empty(wfp.AllowedIps);
        Assert.Contains((publicDns, (ushort)53, WfpConstants.IPPROTO_UDP), wfp.AllowedIpPorts);
        Assert.Contains((publicDns, (ushort)53, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);

        manager.End();

        Assert.False(manager.IsActive);
        Assert.Equal(new ulong[] { 100, 101 }, wfp.RemovedFilterIds);
    }

    [Fact]
    public void Start_WithLocalGatewayAndPublicDns_OpensBothAppropriately()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var gw = IPAddress.Parse("10.10.0.1");
        var publicDns = IPAddress.Parse("200.115.192.30");

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => new[] { gw },
            publicDnsProvider: () => new[] { publicDns });

        int opened = manager.Start(5);

        Assert.Equal(2, opened);
        Assert.Equal(new[] { gw }, wfp.AllowedIps);
        Assert.Equal(2, wfp.AllowedIpPorts.Count);
        Assert.All(wfp.AllowedIpPorts, r =>
        {
            Assert.Equal(publicDns, r.Ip);
            Assert.Equal((ushort)53, r.Port);
        });
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_responder(request));
    }

    [Fact]
    public async Task ProbePortalChainAsync_When302RedirectsToTelecentroPortal_Opens80And443ForPortalAndAllowedResources()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var portalIp = IPAddress.Parse("200.115.195.10");
        var staticPortalIp = IPAddress.Parse("200.115.195.11");
        var turnstileIp = IPAddress.Parse("104.16.1.1");
        var blockedSearchIp = IPAddress.Parse("142.250.190.4");
        var externalFacebookIp = IPAddress.Parse("157.240.1.1");

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => new[] { IPAddress.Parse("10.0.0.1") },
            isHostAllowed: host => host == "challenges.cloudflare.com",
            isHostHardBlocked: host => host == "www.google.com");

        manager.Start(5);

        var handler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.Host == "www.msftconnecttest.com")
            {
                var r = new HttpResponseMessage(HttpStatusCode.Found);
                r.Headers.Location = new Uri("https://accesowifi.telecentro.net.ar/login?id=1");
                return r;
            }
            if (req.RequestUri.Host == "accesowifi.telecentro.net.ar")
            {
                string html = """
                    <html><head>
                    <script src="https://static.telecentro.net.ar/app.js"></script>
                    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
                    <a href="https://www.google.com/">Google</a>
                    <a href="https://facebook.com/telecentro">FB</a>
                    </head><body><form action="/auth" method="post"></form></body></html>
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(html, Encoding.UTF8, "text/html")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var http = new HttpClient(handler);
        var outcome = await manager.ProbePortalChainAsync(
            http,
            "http://www.msftconnecttest.com/connecttest.txt",
            (host, _) => Task.FromResult(host switch
            {
                "accesowifi.telecentro.net.ar" => new[] { portalIp },
                "static.telecentro.net.ar" => new[] { staticPortalIp },
                "challenges.cloudflare.com" => new[] { turnstileIp },
                "www.google.com" => new[] { blockedSearchIp },
                "facebook.com" => new[] { externalFacebookIp },
                _ => Array.Empty<IPAddress>()
            }),
            CancellationToken.None);

        Assert.Equal(CaptivePortalManager.PortalProbeOutcome.DetectedPortalRedirect, outcome);
        Assert.Contains((portalIp, (ushort)80, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        Assert.Contains((portalIp, (ushort)443, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        Assert.Contains((staticPortalIp, (ushort)443, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        Assert.Contains((turnstileIp, (ushort)443, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        Assert.DoesNotContain(wfp.AllowedIpPorts, x => x.Ip.Equals(blockedSearchIp));
        Assert.DoesNotContain(wfp.AllowedIpPorts, x => x.Ip.Equals(externalFacebookIp));

        manager.End();
        Assert.Equal(7, wfp.RemovedFilterIds.Count); // 1 local + 6 portal 80/443 rules
    }

    [Fact]
    public async Task ProbePortalChainAsync_WhenCleanInternet_DoesNotOpenExtraHosts()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => new[] { IPAddress.Parse("192.168.1.1") });

        manager.Start(5);
        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("Microsoft Connect Test", Encoding.UTF8, "text/plain")
        });

        using var http = new HttpClient(handler);
        var outcome = await manager.ProbePortalChainAsync(
            http,
            "http://www.msftconnecttest.com/connecttest.txt",
            (_, _) => Task.FromResult(Array.Empty<IPAddress>()),
            CancellationToken.None);

        Assert.Equal(CaptivePortalManager.PortalProbeOutcome.CleanInternet, outcome);
        Assert.Empty(wfp.AllowedIpPorts);
    }

    [Fact]
    public async Task ProbePortalChainAsync_WhenMetaRefreshHtmlRedirect_FollowsAndOpensPortalHost()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var portalIp = IPAddress.Parse("181.30.10.20");

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => new[] { IPAddress.Parse("10.0.0.1") });

        manager.Start(5);
        var handler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.Host == "www.msftconnecttest.com")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        "<html><head><meta http-equiv=\"refresh\" content=\"0; url=https://accesowifi.telecentro.net.ar/welcome\"></head></html>",
                        Encoding.UTF8,
                        "text/html")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("<html><body>Login</body></html>", Encoding.UTF8, "text/html")
            };
        });

        using var http = new HttpClient(handler);
        var outcome = await manager.ProbePortalChainAsync(
            http,
            "http://www.msftconnecttest.com/connecttest.txt",
            (host, _) => Task.FromResult(host == "accesowifi.telecentro.net.ar" ? new[] { portalIp } : Array.Empty<IPAddress>()),
            CancellationToken.None);

        Assert.Equal(CaptivePortalManager.PortalProbeOutcome.DetectedPortalRedirect, outcome);
        Assert.Contains((portalIp, (ushort)80, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        Assert.Contains((portalIp, (ushort)443, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
    }

    [Theory]
    [InlineData("accesowifi.telecentro.net.ar", "static.telecentro.net.ar", true)]
    [InlineData("accesowifi.telecentro.net.ar", "evil.net.ar", false)]
    [InlineData("portal.hotel.com", "auth.hotel.com", true)]
    [InlineData("portal.hotel.com", "evil.com", false)]
    public void SharePortalParentDomain_HandlesMultiPartPublicSuffixesCorrectly(string portalHost, string candidateHost, bool expected)
    {
        Assert.Equal(expected, CaptivePortalManager.SharePortalParentDomain(portalHost, candidateHost));
    }

    [Fact]
    public async Task ProbePortalChainAsync_RedirectEndpoint_DetectsPortalUrlAndBlocksGoMicrosoftAndMsn()
    {
        var wfp = new MockWfpManager();
        var dns = new DnsConfigurator(NullLogger<DnsConfigurator>.Instance);
        var portalIp = IPAddress.Parse("200.115.195.22");
        var goMsIp = IPAddress.Parse("13.107.42.14");
        var msnIp = IPAddress.Parse("204.79.197.203");

        using var manager = new CaptivePortalManager(
            NullLogger<CaptivePortalManager>.Instance,
            wfp,
            dns,
            isDnsListening: () => false,
            localAddressProvider: () => new[] { IPAddress.Parse("10.0.0.1") },
            isHostHardBlocked: host => host == "www.google.com");

        manager.Start(5);

        // 1) Cuando ya hay internet, msftconnecttest.com/redirect redirige a go.microsoft.com -> NO se abre ni go.microsoft.com ni msn.com
        var cleanHandler = new StubHttpHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.Found);
            r.Headers.Location = new Uri("https://go.microsoft.com/fwlink/?LinkID=219472");
            return r;
        });

        using (var cleanHttp = new HttpClient(cleanHandler))
        {
            var outcome = await manager.ProbePortalChainAsync(
                cleanHttp,
                "http://www.msftconnecttest.com/redirect",
                (host, _) => Task.FromResult(host switch
                {
                    "go.microsoft.com" => new[] { goMsIp },
                    "www.msn.com" => new[] { msnIp },
                    _ => Array.Empty<IPAddress>()
                }),
                CancellationToken.None);

            Assert.Equal(CaptivePortalManager.PortalProbeOutcome.NoRedirect, outcome);
            Assert.Null(manager.LastDetectedPortalUrl);
            Assert.DoesNotContain(wfp.AllowedIpPorts, x => x.Ip.Equals(goMsIp));
            Assert.DoesNotContain(wfp.AllowedIpPorts, x => x.Ip.Equals(msnIp));
        }

        // 2) En Telecentro WiFi Calle, msftconnecttest.com/redirect redirige al portal real -> se guarda LastDetectedPortalUrl y se abre 80/443
        var portalHandler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.Host == "www.msftconnecttest.com")
            {
                var r = new HttpResponseMessage(HttpStatusCode.Found);
                r.Headers.Location = new Uri("https://accesowifi.telecentro.net.ar/login");
                return r;
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("<html><body>Portal</body></html>", Encoding.UTF8, "text/html")
            };
        });

        using (var portalHttp = new HttpClient(portalHandler))
        {
            var outcome = await manager.ProbePortalChainAsync(
                portalHttp,
                "http://www.msftconnecttest.com/redirect",
                (host, _) => Task.FromResult(host == "accesowifi.telecentro.net.ar" ? new[] { portalIp } : Array.Empty<IPAddress>()),
                CancellationToken.None);

            Assert.Equal(CaptivePortalManager.PortalProbeOutcome.DetectedPortalRedirect, outcome);
            Assert.Equal("https://accesowifi.telecentro.net.ar/login", manager.LastDetectedPortalUrl);
            Assert.Contains((portalIp, (ushort)80, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
            Assert.Contains((portalIp, (ushort)443, WfpConstants.IPPROTO_TCP), wfp.AllowedIpPorts);
        }

        manager.End();
        Assert.Null(manager.LastDetectedPortalUrl);
    }
}
