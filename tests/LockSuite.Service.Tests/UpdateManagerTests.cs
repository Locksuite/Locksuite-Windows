using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Net.Sockets;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Learning;
using LockSuite.Service.Network;
using LockSuite.Service.Updates;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class UpdateManagerTests
{
    private sealed class MockHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

        public MockHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(_handler(request));
        }
    }

    [Fact]
    public async Task CheckAndApplyUpdate_ReturnsFalse_WhenVersionIsSameOrOlder()
    {
        string json = """
        {
            "tag_name": "v0.2.0",
            "name": "LockSuite Windows v0.2.0",
            "assets": [
                {
                    "name": "LockSuiteSetup-0.2.0.exe",
                    "browser_download_url": "https://example.com/setup.exe"
                }
            ]
        }
        """;

        var handler = new MockHttpMessageHandler(req => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        });

        using var client = new HttpClient(handler);
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client);

        bool result = await manager.CheckAndApplyUpdateAsync(CancellationToken.None);
        Assert.False(result);
    }

    [Fact]
    public async Task CheckAndApplyUpdate_ReturnsFalse_WhenApiReturnsError()
    {
        var handler = new MockHttpMessageHandler(req => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        using var client = new HttpClient(handler);
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client);

        bool result = await manager.CheckAndApplyUpdateAsync(CancellationToken.None);
        Assert.False(result);
    }

    [Fact]
    public async Task CheckAndApplyUpdate_ReturnsFalse_WhenJsonIsInvalid()
    {
        var handler = new MockHttpMessageHandler(req => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"invalid\": true}", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client);

        bool result = await manager.CheckAndApplyUpdateAsync(CancellationToken.None);
        Assert.False(result);
    }

    // --- Verificación de integridad (SHA-256) del instalador ---

    [Fact]
    public void TryGetExpectedSha256_FindsHash_ClassicFormat()
    {
        const string h = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        string sums = h + "  LockSuiteSetup-0.3.0.exe\n";
        bool ok = UpdateManager.TryGetExpectedSha256(sums, "LockSuiteSetup-0.3.0.exe", out string hash);
        Assert.True(ok);
        Assert.Equal(h, hash);
    }

    [Fact]
    public void TryGetExpectedSha256_StarFormat_AndCaseInsensitiveName()
    {
        const string upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        string sums = upper + " *locksuitesetup-0.3.0.exe";
        bool ok = UpdateManager.TryGetExpectedSha256(sums, "LockSuiteSetup-0.3.0.exe", out string hash);
        Assert.True(ok);
        Assert.Equal(upper.ToLowerInvariant(), hash);
    }

    [Fact]
    public void TryGetExpectedSha256_ReturnsFalse_WhenAssetMissing()
    {
        const string h = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        string sums = h + "  otro.exe";
        bool ok = UpdateManager.TryGetExpectedSha256(sums, "LockSuiteSetup-0.3.0.exe", out string hash);
        Assert.False(ok);
        Assert.Equal("", hash);
    }

    [Fact]
    public void ComputeSha256_MatchesKnownVector()
    {
        // SHA-256 de "abc"
        string tmp = Path.Combine(Path.GetTempPath(), "ls_sha_" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.WriteAllText(tmp, "abc");
            string hash = UpdateManager.ComputeSha256(tmp);
            Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Theory]
    [InlineData("api.github.com", true)]
    [InlineData("github.com", true)]
    [InlineData("objects.githubusercontent.com", true)]
    [InlineData("githubusercontent.com", true)]
    [InlineData("evil.com", false)]
    [InlineData("github.com.evil.com", false)]
    [InlineData("", false)]
    public void IsAllowedUpdateHost_ValidatesAllowlistCorrectly(string host, bool expected)
    {
        Assert.Equal(expected, UpdateManager.IsAllowedUpdateHost(host));
    }

    [Fact]
    public async Task CheckAndApplyUpdate_DeletesDownloadedExe_WhenSha256DoesNotMatch()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_upd_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            const string assetName = "LockSuiteSetup-99.0.0.exe";
            string json = $$"""
            {
                "tag_name": "v99.0.0",
                "assets": [
                    {
                        "name": "{{assetName}}",
                        "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/{{assetName}}"
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt"
                    }
                ]
            }
            """;

            byte[] fakeExeBytes = new byte[1_050_000];
            string wrongSha = new string('0', 64) + "  " + assetName + "\n";

            var handler = new MockHttpMessageHandler(req =>
            {
                string url = req.RequestUri?.ToString() ?? "";
                if (url.EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(json, Encoding.UTF8, "application/json")
                    };
                }
                if (url.EndsWith(assetName, StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(fakeExeBytes)
                    };
                }
                if (url.EndsWith("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(wrongSha, Encoding.UTF8, "text/plain")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            using var client = new HttpClient(handler);
            using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client)
            {
                UpdatesDirectoryOverride = tempDir
            };

            bool result = await manager.CheckAndApplyUpdateAsync(CancellationToken.None);

            Assert.False(result);
            Assert.False(File.Exists(Path.Combine(tempDir, assetName)));
            Assert.False(File.Exists(Path.Combine(tempDir, assetName + ".part")));
            Assert.Equal("Failed", manager.GetStatus().State);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private sealed class AsyncMockHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;
        public bool WasDisposed { get; private set; }
        public AsyncMockHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) => _handler = handler;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _handler(request, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            WasDisposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class StubUpdateProcess : UpdateManager.IUpdateProcess
    {
        private readonly TaskCompletionSource _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _exited;
        private int _exitCode;

        public bool HasExited => _exited;
        public int ExitCode => _exitCode;

        public void ExitWith(int code)
        {
            _exitCode = code;
            _exited = true;
            _tcs.TrySetResult();
        }

        public async Task WaitForExitAsync(CancellationToken ct = default) => await _tcs.Task.WaitAsync(ct);
        public void Dispose() { }
    }

    private sealed class StallingStream : Stream
    {
        private readonly byte[] _firstChunk;
        private bool _sentFirst;

        public StallingStream(byte[] firstChunk) => _firstChunk = firstChunk;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_sentFirst)
            {
                _sentFirst = true;
                int n = Math.Min(buffer.Length, _firstChunk.Length);
                _firstChunk.AsMemory(0, n).CopyTo(buffer);
                return n;
            }
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }

    [Fact]
    public void BackoffSchedule_Matches30s_2m_10m_30m_4h()
    {
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance);
        Assert.Equal(TimeSpan.FromSeconds(30), manager.GetNextBackoffDelayForTests(1));
        Assert.Equal(TimeSpan.FromMinutes(2), manager.GetNextBackoffDelayForTests(2));
        Assert.Equal(TimeSpan.FromMinutes(10), manager.GetNextBackoffDelayForTests(3));
        Assert.Equal(TimeSpan.FromMinutes(30), manager.GetNextBackoffDelayForTests(4));
        Assert.Equal(TimeSpan.FromHours(4), manager.GetNextBackoffDelayForTests(5));
        Assert.Equal(TimeSpan.FromHours(4), manager.GetNextBackoffDelayForTests(99));
    }

    [Fact]
    public async Task Dispose_ConcurrentWithActiveCheck_DoesNotThrowOrDisposeInjectedClient()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new AsyncMockHttpHandler(async (_, ct) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using var client = new HttpClient(handler);
        var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client);

        var status = await manager.TriggerCheckNowAsync();
        Assert.Equal("Checking", status.State);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        manager.Dispose();
        manager.Dispose(); // idempotente
        Assert.False(handler.WasDisposed);
    }

    [Fact]
    public void LoadPendingUpdateState_DetectsFailedUpgradeAfter30s_AndCleansCompletedUpgrade()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_pending_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            // 1) targetVersion > Program.Version y >30s -> Failed + borra pending-update.json
            string pendingPath = Path.Combine(tempDir, "pending-update.json");
            File.WriteAllText(pendingPath, JsonSerializer.Serialize(new
            {
                targetVersion = "99.0.0",
                fromVersion = Program.Version,
                launchedUtc = DateTimeOffset.UtcNow.AddMinutes(-2),
                logPath = @"C:\ProgramData\LockSuite\logs\setup-update.log"
            }));

            using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance)
            {
                UpdatesDirectoryOverride = tempDir
            };

            var st = manager.GetStatus();
            Assert.Equal("Failed", st.State);
            Assert.Equal("99.0.0", st.AvailableVersion);
            Assert.Contains("setup-update.log", st.LastError ?? "");
            Assert.True(st.CanRetryNow);
            Assert.False(File.Exists(pendingPath));

            // 2) targetVersion <= Program.Version -> borra pending-update.json y .exe viejos
            string oldExe = Path.Combine(tempDir, "LockSuiteSetup-0.1.0.exe");
            File.WriteAllBytes(oldExe, new byte[] { 1, 2, 3 });
            File.WriteAllText(pendingPath, JsonSerializer.Serialize(new
            {
                targetVersion = Program.Version,
                fromVersion = "0.1.0",
                launchedUtc = DateTimeOffset.UtcNow.AddMinutes(-2)
            }));

            manager.LoadPendingUpdateState();
            Assert.False(File.Exists(pendingPath));
            Assert.False(File.Exists(oldExe));
            Assert.Equal("Idle", manager.GetStatus().State);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CheckAndApplyUpdate_RejectsHttpUrl_AndBlockedRedirectHost()
    {
        // 1) URL HTTP (no HTTPS) rechazada
        string httpReleaseJson = """
        {
            "tag_name": "v99.0.0",
            "assets": [
                { "name": "LockSuiteSetup-99.0.0.exe", "browser_download_url": "http://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/LockSuiteSetup-99.0.0.exe" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt" }
            ]
        }
        """;

        bool downloadedExe = false;
        var handler1 = new MockHttpMessageHandler(req =>
        {
            if (req.RequestUri!.ToString().EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(httpReleaseJson, Encoding.UTF8, "application/json")
                };
            }
            downloadedExe = true;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using (var c1 = new HttpClient(handler1))
        using (var m1 = new UpdateManager(NullLogger<UpdateManager>.Instance, c1))
        {
            Assert.False(await m1.CheckAndApplyUpdateAsync(CancellationToken.None));
            Assert.False(downloadedExe);
            Assert.Equal("Failed", m1.GetStatus().State);
        }

        // 2) Redirección final hacia host no permitido bloqueada
        string httpsReleaseJson = """
        {
            "tag_name": "v99.0.0",
            "assets": [
                { "name": "LockSuiteSetup-99.0.0.exe", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/LockSuiteSetup-99.0.0.exe" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt" }
            ]
        }
        """;

        var handler2 = new MockHttpMessageHandler(req =>
        {
            if (req.RequestUri!.ToString().EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(httpsReleaseJson, Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://evil-cdn.example.com/setup.exe"),
                Content = new ByteArrayContent(new byte[1_050_000])
            };
        });
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_redir_" + Guid.NewGuid().ToString("N"));
        try
        {
            using var c2 = new HttpClient(handler2);
            using var m2 = new UpdateManager(NullLogger<UpdateManager>.Instance, c2) { UpdatesDirectoryOverride = tempDir };
            Assert.False(await m2.CheckAndApplyUpdateAsync(CancellationToken.None));
            Assert.Equal("Failed", m2.GetStatus().State);
            Assert.Contains("host", m2.GetStatus().LastError ?? "", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CheckAndApplyUpdate_MissingSha256Sums_FailsWithoutDownloadingExe_AndNonHexShaRejected()
    {
        Assert.False(UpdateManager.TryGetExpectedSha256(new string('z', 64) + "  LockSuiteSetup-99.0.0.exe", "LockSuiteSetup-99.0.0.exe", out _));

        string json = """
        {
            "tag_name": "v99.0.0",
            "assets": [
                { "name": "LockSuiteSetup-99.0.0.exe", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/LockSuiteSetup-99.0.0.exe" }
            ]
        }
        """;

        bool exeRequested = false;
        var handler = new MockHttpMessageHandler(req =>
        {
            if (req.RequestUri!.ToString().EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                };
            }
            exeRequested = true;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var client = new HttpClient(handler);
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client);

        Assert.False(await manager.CheckAndApplyUpdateAsync(CancellationToken.None));
        Assert.False(exeRequested);
        Assert.Equal("Failed", manager.GetStatus().State);
    }

    [Fact]
    public async Task CheckAndApplyUpdate_DownloadStallTimeout_DeletesPartFileAndFails()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_stall_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            const string assetName = "LockSuiteSetup-99.0.0.exe";
            string json = $$"""
            {
                "tag_name": "v99.0.0",
                "assets": [
                    { "name": "{{assetName}}", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/{{assetName}}" },
                    { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt" }
                ]
            }
            """;

            var handler = new MockHttpMessageHandler(req =>
            {
                if (req.RequestUri!.ToString().EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(json, Encoding.UTF8, "application/json")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StreamContent(new StallingStream(new byte[1024]))
                };
            });

            using var client = new HttpClient(handler);
            using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client)
            {
                UpdatesDirectoryOverride = tempDir,
                ChunkInactivityTimeout = TimeSpan.FromMilliseconds(80)
            };

            Assert.False(await manager.CheckAndApplyUpdateAsync(CancellationToken.None));
            Assert.Equal("Failed", manager.GetStatus().State);
            Assert.False(File.Exists(Path.Combine(tempDir, assetName + ".part")));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CheckAndApplyUpdate_InstallerNonZeroExitCode_RevertsPendingUpdateAndMarksFailed()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_inst_" + Guid.NewGuid().ToString("N"));
        string logsDir = Path.Combine(tempDir, "logs");
        Directory.CreateDirectory(tempDir);

        try
        {
            const string assetName = "LockSuiteSetup-99.0.0.exe";
            byte[] exeBytes = new byte[1_050_000];
            new Random(42).NextBytes(exeBytes);
            string sha = Convert.ToHexString(SHA256.HashData(exeBytes)).ToLowerInvariant();

            string json = $$"""
            {
                "tag_name": "v99.0.0",
                "assets": [
                    { "name": "LockSuiteSetup-other.exe", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/LockSuiteSetup-other.exe" },
                    { "name": "{{assetName}}", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/{{assetName}}" },
                    { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt" }
                ]
            }
            """;

            var handler = new MockHttpMessageHandler(req =>
            {
                string u = req.RequestUri!.ToString();
                if (u.EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
                if (u.EndsWith(assetName, StringComparison.OrdinalIgnoreCase))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(exeBytes) };
                if (u.EndsWith("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{sha}  {assetName}\n", Encoding.UTF8, "text/plain") };
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            ProcessStartInfo? capturedPsi = null;
            var stubProc = new StubUpdateProcess();
            stubProc.ExitWith(5);

            using var client = new HttpClient(handler);
            using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client)
            {
                UpdatesDirectoryOverride = tempDir,
                LogsDirectoryOverride = logsDir,
                PreInstallNotifyDelay = TimeSpan.FromMilliseconds(20),
                PostLaunchObserveDelay = TimeSpan.FromMilliseconds(100),
                ProcessStarterOverride = psi =>
                {
                    capturedPsi = psi;
                    return stubProc;
                }
            };

            bool result = await manager.CheckAndApplyUpdateAsync(CancellationToken.None);

            Assert.False(result);
            Assert.NotNull(capturedPsi);
            Assert.EndsWith(assetName, capturedPsi!.FileName, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("/LOG=", capturedPsi.Arguments);
            Assert.Contains("setup-update.log", capturedPsi.Arguments);
            Assert.Equal("Failed", manager.GetStatus().State);
            Assert.False(File.Exists(Path.Combine(tempDir, "pending-update.json")));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CaptivePortalActive_DefersPeriodicAutoInstall_AndNotifyNetworkReadyTriggersCheckWithDebounce()
    {
        string json = """
        {
            "tag_name": "v99.0.0",
            "assets": [
                { "name": "LockSuiteSetup-99.0.0.exe", "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/LockSuiteSetup-99.0.0.exe" }
            ]
        }
        """;

        int apiCalls = 0;
        var handler = new MockHttpMessageHandler(req =>
        {
            Interlocked.Increment(ref apiCalls);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        });

        DateTimeOffset now = new(2026, 12, 16, 18, 0, 0, TimeSpan.Zero);
        using var client = new HttpClient(handler);
        using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client)
        {
            UtcNowProvider = () => now,
            InitialDelay = TimeSpan.FromMilliseconds(20)
        };
        manager.SetCaptivePortalActiveProvider(() => true);
        manager.StartPeriodicChecks();
        manager.StartPeriodicChecks(); // idempotente

        for (int i = 0; i < 40 && manager.GetStatus().State != "Available"; i++)
        {
            await Task.Delay(25);
        }

        Assert.Equal("Available", manager.GetStatus().State);
        Assert.Equal("99.0.0", manager.GetStatus().AvailableVersion);

        // Ahora termina portal cautivo y cambia respuesta a UpToDate; NotifyNetworkReady dispara chequeo con debounce 10s
        manager.SetCaptivePortalActiveProvider(() => false);
        int callsBeforeNotify = Volatile.Read(ref apiCalls);
        manager.NotifyNetworkReady();
        manager.NotifyNetworkReady(); // dentro de 10s -> debounced!

        for (int i = 0; i < 40 && Volatile.Read(ref apiCalls) < callsBeforeNotify + 1; i++)
        {
            await Task.Delay(25);
        }
        await Task.Delay(80);

        Assert.Equal(callsBeforeNotify + 1, Volatile.Read(ref apiCalls));
    }

    [Fact]
    public async Task UpstreamHttpConnector_DoesNotFallbackToSystemDnsWhenResolverReturnsEmpty_AndEnforcesPerIpTimeout()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_conn_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var cfg = new ConfigManager(NullLogger<ConfigManager>.Instance, Path.Combine(tempDir, "whitelist.json"));
            using var wfp = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
            wfp.Initialize(failClosed: false);
            using var learning = new LearningManager(NullLogger<LearningManager>.Instance, Path.Combine(tempDir, "blocked.json"));
            using var resolver = new DnsResolver(NullLogger<DnsResolver>.Instance, cfg, wfp, learning, listenPort: 0);

            // 1) Upstream DNS no responde -> ResolveUpstreamIpsAsync devuelve [] -> NO debe caer a System.Net.Dns
            using var closedUdp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            closedUdp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var deadPort = ((IPEndPoint)closedUdp.LocalEndPoint!).Port;
            closedUdp.Close();

            resolver.ConfigureUpstreamsForTests(
                new[] { new IPEndPoint(IPAddress.Loopback, deadPort) },
                primaryWithFallbackTimeoutMs: 50,
                upstreamTimeoutMs: 50);

            using var handler1 = new SocketsHttpHandler
            {
                UseProxy = false,
                Proxy = null,
                ConnectCallback = (ctx, ct) => UpstreamHttpConnector.ConnectAsync(ctx, UpdateManager.IsAllowedUpdateHost, resolver, "actualización", ct)
            };
            using var client1 = new HttpClient(handler1);

            var ex = await Assert.ThrowsAsync<HttpRequestException>(() =>
                client1.GetAsync("https://api.github.com/repos/Locksuite/Locksuite-Windows/releases/latest"));
            Assert.Contains("DNS upstream", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(learning.GetRecent());

            // 2) Timeout por IP (5s por defecto): comprobar que respeta PerIpConnectTimeout sin consumir el timeout global
            Assert.Equal(TimeSpan.FromSeconds(5), UpstreamHttpConnector.PerIpConnectTimeout);

            using var stubDns = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            stubDns.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int dnsPort = ((IPEndPoint)stubDns.LocalEndPoint!).Port;

            using var dnsStopCts = new CancellationTokenSource();
            var dnsTask = Task.Run(async () =>
            {
                byte[] buf = new byte[512];
                while (!dnsStopCts.IsCancellationRequested)
                {
                    try
                    {
                        var res = await stubDns.ReceiveFromAsync(buf, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), dnsStopCts.Token);
                        byte[] q = buf[..res.ReceivedBytes];
                        byte[] resp = BuildTwoARecordsResponse(q, IPAddress.Parse("192.0.2.1"), IPAddress.Parse("198.51.100.1"));
                        await stubDns.SendToAsync(resp, SocketFlags.None, res.RemoteEndPoint, dnsStopCts.Token);
                    }
                    catch { break; }
                }
            });

            resolver.ClearUpstreamCache();
            resolver.ConfigureUpstreamsForTests(
                new[] { new IPEndPoint(IPAddress.Loopback, dnsPort) },
                primaryWithFallbackTimeoutMs: 200,
                upstreamTimeoutMs: 500);

            var originalPerIp = UpstreamHttpConnector.PerIpConnectTimeout;
            UpstreamHttpConnector.PerIpConnectTimeout = TimeSpan.FromMilliseconds(80);
            var attemptedIps = new List<IPAddress>();
            UpstreamHttpConnector.ConnectTcpOverride = async (ip, port, perIpCt) =>
            {
                attemptedIps.Add(ip);
                if (ip.Equals(IPAddress.Parse("192.0.2.1")))
                {
                    // Simula IP caída que cuelga hasta que venza perIpCt (80 ms, NO los 15 s globales)
                    await Task.Delay(Timeout.InfiniteTimeSpan, perIpCt);
                }
                throw new SocketException((int)SocketError.ConnectionRefused);
            };
            try
            {
                using var handler2 = new SocketsHttpHandler
                {
                    UseProxy = false,
                    Proxy = null,
                    ConnectCallback = (ctx, ct) => UpstreamHttpConnector.ConnectAsync(ctx, UpdateManager.IsAllowedUpdateHost, resolver, "actualización", ct)
                };
                using var client2 = new HttpClient(handler2) { Timeout = TimeSpan.FromSeconds(15) };

                var sw = Stopwatch.StartNew();
                await Assert.ThrowsAsync<HttpRequestException>(() =>
                    client2.GetAsync("https://api.github.com/test"));
                sw.Stop();

                Assert.Equal(2, attemptedIps.Count);
                Assert.Equal(IPAddress.Parse("192.0.2.1"), attemptedIps[0]);
                Assert.Equal(IPAddress.Parse("198.51.100.1"), attemptedIps[1]);
                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(4), $"El conector tardó demasiado: {sw.Elapsed}");
            }
            finally
            {
                UpstreamHttpConnector.ConnectTcpOverride = null;
                UpstreamHttpConnector.PerIpConnectTimeout = originalPerIp;
                dnsStopCts.Cancel();
                try { await dnsTask; } catch { }
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CheckAndApplyUpdate_PreservesPendingUpdate_WhenCanceledDuringPostLaunchObserveDelay()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ls_upd_cancel_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            const string assetName = "LockSuiteSetup-99.0.0.exe";
            string json = $$"""
            {
                "tag_name": "v99.0.0",
                "assets": [
                    {
                        "name": "{{assetName}}",
                        "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/{{assetName}}"
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": "https://github.com/Locksuite/Locksuite-Windows/releases/download/v99.0.0/SHA256SUMS.txt"
                    }
                ]
            }
            """;

            byte[] fakeExeBytes = new byte[1_050_000];
            string realSha = Convert.ToHexString(SHA256.HashData(fakeExeBytes)).ToLowerInvariant();
            string sums = $"{realSha}  {assetName}\n";

            var handler = new MockHttpMessageHandler(req =>
            {
                string url = req.RequestUri?.ToString() ?? "";
                if (url.EndsWith("/releases/latest", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(json, Encoding.UTF8, "application/json")
                    };
                }
                if (url.EndsWith(assetName, StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(fakeExeBytes)
                    };
                }
                if (url.EndsWith("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(sums, Encoding.UTF8, "text/plain")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            using var cts = new CancellationTokenSource();
            var stubProc = new StubUpdateProcess();

            using var client = new HttpClient(handler);
            using var manager = new UpdateManager(NullLogger<UpdateManager>.Instance, client)
            {
                UpdatesDirectoryOverride = tempDir,
                LogsDirectoryOverride = tempDir,
                PreInstallNotifyDelay = TimeSpan.Zero,
                PostLaunchObserveDelay = TimeSpan.FromSeconds(10),
                ProcessStarterOverride = _ =>
                {
                    cts.CancelAfter(50);
                    return stubProc;
                }
            };

            bool result = await manager.CheckAndApplyUpdateAsync(cts.Token);

            Assert.False(result);
            Assert.True(File.Exists(Path.Combine(tempDir, "pending-update.json")));
            Assert.True(File.Exists(Path.Combine(tempDir, assetName)));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static byte[] BuildTwoARecordsResponse(byte[] query, IPAddress ip1, IPAddress ip2)
    {
        byte[] resp = new byte[query.Length + 32];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x02;

        int pos = query.Length;
        foreach (var ip in new[] { ip1, ip2 })
        {
            resp[pos++] = 0xC0;
            resp[pos++] = 0x0C;
            resp[pos++] = 0x00;
            resp[pos++] = 0x01;
            resp[pos++] = 0x00;
            resp[pos++] = 0x01;
            resp[pos++] = 0x00;
            resp[pos++] = 0x00;
            resp[pos++] = 0x00;
            resp[pos++] = 0x3C;
            resp[pos++] = 0x00;
            resp[pos++] = 0x04;
            Buffer.BlockCopy(ip.GetAddressBytes(), 0, resp, pos, 4);
            pos += 4;
        }
        return resp;
    }
}
