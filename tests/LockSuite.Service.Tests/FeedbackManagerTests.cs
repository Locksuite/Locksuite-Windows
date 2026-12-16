using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Feedback;
using LockSuite.Service.Ipc;
using LockSuite.Service.Learning;
using LockSuite.Service.Security;
using LockSuite.Service.Trial;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class FeedbackManagerTests : IDisposable
{
    private const string Valid1x1PngBase64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    private readonly string _tempDir;
    private readonly ConfigManager _configManager;
    private readonly WfpManager _wfpManager;
    private readonly LearningManager _learningManager;
    private readonly DnsResolver _dnsResolver;

    public FeedbackManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locksuite_fb_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _configManager = new ConfigManager(NullLogger<ConfigManager>.Instance, Path.Combine(_tempDir, "whitelist.json"));
        _wfpManager = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
        _wfpManager.Initialize(failClosed: false);
        _learningManager = new LearningManager(NullLogger<LearningManager>.Instance, Path.Combine(_tempDir, "blocked.json"));
        _dnsResolver = new DnsResolver(NullLogger<DnsResolver>.Instance, _configManager, _wfpManager, _learningManager, listenPort: 5365);
    }

    public void Dispose()
    {
        _dnsResolver.Dispose();
        _wfpManager.Dispose();
        _learningManager.Dispose();
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private sealed class MockHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, HttpResponseMessage> _handler;
        public int CallCount { get; private set; }
        public string? LastBody { get; private set; }
        public string? LastTokenHeader { get; private set; }
        public Uri? LastUri { get; private set; }

        public MockHttpMessageHandler(Func<HttpRequestMessage, string, HttpResponseMessage> handler)
        {
            _handler = handler;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            LastUri = request.RequestUri;
            LastTokenHeader = request.Headers.TryGetValues("X-LockSuite-Feedback-Token", out var vals)
                ? vals.FirstOrDefault()
                : null;
            LastBody = request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : null;
            return _handler(request, LastBody ?? string.Empty);
        }
    }

    [Theory]
    [InlineData("locksuite-feedback.israel-chueke.workers.dev", true)]
    [InlineData("LOCKSUITE-FEEDBACK.ISRAEL-CHUEKE.WORKERS.DEV.", true)]
    [InlineData("sub.locksuite-feedback.israel-chueke.workers.dev", false)]
    [InlineData("israel-chueke.workers.dev", false)]
    [InlineData("evil.com", false)]
    [InlineData("", false)]
    public void IsAllowedFeedbackHost_StrictExactMatch(string host, bool expected)
        => Assert.Equal(expected, FeedbackManager.IsAllowedFeedbackHost(host));

    [Fact]
    public async Task SendFeedback_SendsPayloadWithTokenAndDiagnostics_AndReturnsId()
    {
        _learningManager.RecordBlocked("ejemplo-bloqueado.com");
        string logsDir = Path.Combine(_tempDir, "logs");
        Directory.CreateDirectory(logsDir);
        File.WriteAllText(Path.Combine(logsDir, "cli.log"), "linea1\nlinea2\nInstall OK");

        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":true,"id":"email-123"}""", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client)
        {
            LogsDirectoryOverride = logsDir
        };

        var req = new FeedbackRequestDto
        {
            Message = "No descarga video de Chat",
            Contact = "usuario@ejemplo.com",
            AppVersion = "0.6.7",
            ScreenshotBase64 = "data:image/png;base64," + Valid1x1PngBase64,
            ClientDiagnostics = "UI estado OK",
            IncludeServiceDiagnostics = true
        };

        var (ok, res, err) = await manager.SendFeedbackAsync(req, CancellationToken.None);

        Assert.True(ok, err);
        Assert.NotNull(res);
        Assert.Equal("email-123", res!.Id);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal($"https://{FeedbackManager.FeedbackHost}/feedback", handler.LastUri?.ToString());
        Assert.False(string.IsNullOrWhiteSpace(handler.LastTokenHeader));

        using var sentDoc = JsonDocument.Parse(handler.LastBody!);
        var root = sentDoc.RootElement;
        Assert.Equal("No descarga video de Chat", root.GetProperty("message").GetString());
        Assert.Equal("usuario@ejemplo.com", root.GetProperty("contact").GetString());
        Assert.Equal(Valid1x1PngBase64, root.GetProperty("screenshotBase64").GetString());
        string diag = root.GetProperty("diagnostics").GetString() ?? "";
        Assert.Contains("UI estado OK", diag);
        Assert.Contains("ejemplo-bloqueado.com", diag);
        Assert.Contains("Install OK", diag);
    }

    [Fact]
    public async Task SendFeedback_RespectsIncludeServiceDiagnosticsFalse()
    {
        _learningManager.RecordBlocked("secreto-local.com");
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":true,"id":"id-2"}""", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client);

        var (ok, _, err) = await manager.SendFeedbackAsync(new FeedbackRequestDto
        {
            Message = "Error visual",
            ClientDiagnostics = "Solo info UI",
            IncludeServiceDiagnostics = false
        }, CancellationToken.None);

        Assert.True(ok, err);
        using var doc = JsonDocument.Parse(handler.LastBody!);
        string diag = doc.RootElement.GetProperty("diagnostics").GetString() ?? "";
        Assert.Contains("Solo info UI", diag);
        Assert.DoesNotContain("secreto-local.com", diag);
    }

    [Fact]
    public async Task SendFeedback_RejectsEmptyMessageAndInvalidImages_WithoutCallingUpstream()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client);

        var r1 = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "   " }, CancellationToken.None);
        Assert.False(r1.Success);
        Assert.Equal(0, handler.CallCount);

        var r2 = await manager.SendFeedbackAsync(new FeedbackRequestDto
        {
            Message = "Con adjunto invalido",
            ScreenshotBase64 = "AAAA_NO_ES_PNG"
        }, CancellationToken.None);
        Assert.False(r2.Success);
        Assert.Equal(0, handler.CallCount);

        var r3 = await manager.SendFeedbackAsync(new FeedbackRequestDto
        {
            Message = "Muy grande",
            ScreenshotBase64 = "iVBOR" + new string('A', 240_000)
        }, CancellationToken.None);
        Assert.False(r3.Success);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public async Task SendFeedback_EnforcesCooldownAndHourlyLimit()
    {
        DateTimeOffset now = new(2026, 12, 16, 18, 0, 0, TimeSpan.Zero);
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":true,"id":"id-ok"}""", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client)
        {
            UtcNowProvider = () => now,
            MinSendInterval = TimeSpan.FromSeconds(15),
            MaxReportsPerHour = 2
        };

        var first = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Primero" }, CancellationToken.None);
        Assert.True(first.Success);

        // 5s después -> bloqueado por cooldown
        now = now.AddSeconds(5);
        var tooFast = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Segundo rápido" }, CancellationToken.None);
        Assert.False(tooFast.Success);
        Assert.Contains("Esperá", tooFast.Error ?? "");

        // 20s después -> pasa el segundo
        now = now.AddSeconds(20);
        var second = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Segundo" }, CancellationToken.None);
        Assert.True(second.Success);

        // 20s después -> excede el tope de 2 por hora
        now = now.AddSeconds(20);
        var third = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Tercero" }, CancellationToken.None);
        Assert.False(third.Success);
        Assert.Contains("límite", third.Error ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task SendFeedback_UpstreamError_ReturnsFriendlyError()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.BadGateway)
        {
            Content = new StringContent("""{"ok":false,"error":"Email delivery failed"}""", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client);

        var (ok, _, err) = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Error" }, CancellationToken.None);
        Assert.False(ok);
        Assert.Contains("502", err ?? "");
    }

    [Fact]
    public async Task SendFeedback_OkFalseWithNonStringError_ReturnsFailure()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":false,"error":123}""", Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client);

        var (ok, res, err) = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Error no-string" }, CancellationToken.None);
        Assert.False(ok);
        Assert.Null(res);
        Assert.Contains("123", err ?? "");
    }

    [Fact]
    public async Task SendFeedback_Http200WithHtmlBody_ReturnsFailure_AndDoesNotSwallowJsonException()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<html><body>Captive Portal Login</body></html>", Encoding.UTF8, "text/html")
        });
        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client);

        var (ok, res, err) = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Portal" }, CancellationToken.None);
        Assert.False(ok);
        Assert.Null(res);
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public async Task SendFeedback_TransientNetworkAnd5xxFailures_DoNotConsumeHourlyQuotaOr15sCooldown()
    {
        DateTimeOffset now = new(2026, 12, 16, 18, 0, 0, TimeSpan.Zero);
        int mode = 0; // 0=network exception, 1=502, 2=200 ok
        var handler = new MockHttpMessageHandler((_, _) =>
        {
            if (mode == 0) throw new HttpRequestException("DNS down");
            if (mode == 1) return new HttpResponseMessage(HttpStatusCode.BadGateway);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"ok":true,"id":"ok-after-retry"}""", Encoding.UTF8, "application/json")
            };
        });

        using var client = new HttpClient(handler);
        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: client)
        {
            UtcNowProvider = () => now,
            MinSendInterval = TimeSpan.FromSeconds(15),
            MaxReportsPerHour = 1
        };

        // 1) Fallo de red -> bloqueado solo 3s de debounce, pero al +4s puede reintentar (no aplica 15s ni gasta cuota)
        var r1 = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Intento 1" }, CancellationToken.None);
        Assert.False(r1.Success);

        now = now.AddSeconds(1);
        var tooSoon = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Reintento inmediato" }, CancellationToken.None);
        Assert.False(tooSoon.Success);
        Assert.Contains("Esperá", tooSoon.Error ?? "");

        // 2) Fallo 502 a los +4s (antes de 15s!) -> tampoco gasta la cuota de 1/hora
        now = now.AddSeconds(4);
        mode = 1;
        var r2 = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Intento 2 (502)" }, CancellationToken.None);
        Assert.False(r2.Success);
        Assert.Contains("502", r2.Error ?? "");

        // 3) Éxito a los +4s (aún < 15s desde r1/r2) -> logra entregarse usando el único cupo horario
        now = now.AddSeconds(4);
        mode = 2;
        var r3 = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Intento 3 (OK)" }, CancellationToken.None);
        Assert.True(r3.Success, r3.Error);
        Assert.Equal("ok-after-retry", r3.Result?.Id);

        // 4) Ahora sí aplica cooldown 15s y cuota horaria = 1
        now = now.AddSeconds(20);
        var r4 = await manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Intento 4 (cuota agotada)" }, CancellationToken.None);
        Assert.False(r4.Success);
        Assert.Contains("límite", r4.Error ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BuildDiagnostics_SanitizesPiiSecretsAndPreservesLogTail()
    {
        string logsDir = Path.Combine(_tempDir, "logs_tail");
        Directory.CreateDirectory(logsDir);

        // Construir cli.log de >70 KB y líneas finales >5000 chars para verificar seek + conservación de la cola reciente
        var logSb = new StringBuilder();
        for (int i = 0; i < 1500; i++)
        {
            logSb.AppendLine($"OLD_LINE_{i:D4} padding_text_0123456789_0123456789_0123456789");
        }
        for (int i = 0; i < 30; i++)
        {
            logSb.AppendLine($"RECENT_{i:D2} path=C:\\Users\\IsraelChueke\\AppData\\Local\\LockSuite token=secret_log_tok_{i} " + new string('z', 250));
        }
        logSb.AppendLine("FINAL_RECENT_MARKER_OK");
        File.WriteAllText(Path.Combine(logsDir, "cli.log"), logSb.ToString());

        using var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager)
        {
            LogsDirectoryOverride = logsDir
        };

        string diag = manager.BuildDiagnostics(new FeedbackRequestDto
        {
            Message = "diag",
            ClientDiagnostics = @"Ruta: C:\Users\IsraelChueke\Docs | Auth: Bearer eyJhbGciOi.abc.def | password=MiClaveSecreta123 | X-LockSuite-Feedback-Token: 4de995061b247adbec76160267e070750b4232e34e6e5780",
            IncludeServiceDiagnostics = true
        });

        Assert.DoesNotContain("IsraelChueke", diag);
        Assert.Contains(@"C:\Users\<user>", diag);
        Assert.DoesNotContain("eyJhbGciOi", diag);
        Assert.Contains("Bearer <redacted>", diag);
        Assert.DoesNotContain("MiClaveSecreta123", diag);
        Assert.DoesNotContain("4de995061b247adbec76160267e070750b4232e34e6e5780", diag);
        Assert.DoesNotContain("secret_log_tok_", diag);

        // Debe conservar las líneas más recientes al final del log y descartar las más viejas
        Assert.Contains("FINAL_RECENT_MARKER_OK", diag);
        Assert.DoesNotContain("OLD_LINE_0001", diag);
    }

    private sealed class BlockingHttpHandler : HttpMessageHandler
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool WasDisposed { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        protected override void Dispose(bool disposing)
        {
            WasDisposed = true;
            base.Dispose(disposing);
        }
    }

    [Fact]
    public async Task Dispose_ConcurrentWithSend_DoesNotThrowOrDisposeInjectedClient()
    {
        var blocking = new BlockingHttpHandler();
        using var injectedClient = new HttpClient(blocking);
        var manager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: injectedClient);

        Assert.Empty(injectedClient.DefaultRequestHeaders.UserAgent);

        var sendTask = manager.SendFeedbackAsync(new FeedbackRequestDto { Message = "Hola" }, CancellationToken.None);
        await blocking.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        manager.Dispose();
        var (ok, _, err) = await sendTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(ok);
        Assert.Contains("deteniendo", err ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.False(blocking.WasDisposed);
        Assert.Empty(injectedClient.DefaultRequestHeaders.UserAgent);
    }

    [Fact]
    public async Task SendFeedback_IpcRoundTrip_WorksWithoutTutorAuth()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":true,"id":"ipc-fb-1"}""", Encoding.UTF8, "application/json")
        });
        using var httpClient = new HttpClient(handler);
        using var feedbackManager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: httpClient);

        var security = new SecurityManager(NullLogger<SecurityManager>.Instance, Path.Combine(_tempDir, "auth.dat"));
        security.SetInitialPassword("ClaveSecreta123");
        var trial = new TrialManager(NullLogger<TrialManager>.Instance, Path.Combine(_tempDir, "trial.json"));
        string pipeName = "LockSuiteFeedbackPipe_" + Guid.NewGuid().ToString("N");

        using var server = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance,
            _configManager, security, _wfpManager, _dnsResolver, _learningManager,
            trial, pipeName, feedbackManager: feedbackManager);
        server.Start();

        var client = new LockSuiteClient(pipeName);
        var (ok, result, err) = await client.SendFeedbackAsync(new FeedbackRequestDto
        {
            Message = "Prueba desde IPC sin contraseña",
            ScreenshotBase64 = Valid1x1PngBase64
        });

        Assert.True(ok, err);
        Assert.Equal("ipc-fb-1", result?.Id);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task SendFeedback_IpcRoundTrip_Large120KbScreenshotWithPlusSigns_FitsWithin256KbPipeLimit()
    {
        var handler = new MockHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"ok":true,"id":"ipc-large-1"}""", Encoding.UTF8, "application/json")
        });
        using var httpClient = new HttpClient(handler);
        using var feedbackManager = new FeedbackManager(
            NullLogger<FeedbackManager>.Instance,
            _configManager, _wfpManager, _dnsResolver, _learningManager, httpClient: httpClient)
        {
            MinSendInterval = TimeSpan.Zero
        };

        var security = new SecurityManager(NullLogger<SecurityManager>.Instance, Path.Combine(_tempDir, "auth2.dat"));
        var trial = new TrialManager(NullLogger<TrialManager>.Instance, Path.Combine(_tempDir, "trial2.json"));
        string pipeName = "LockSuiteFeedbackLargePipe_" + Guid.NewGuid().ToString("N");

        using var server = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance,
            _configManager, security, _wfpManager, _dnsResolver, _learningManager,
            trial, pipeName, feedbackManager: feedbackManager);
        server.Start();

        // Simula una captura JPEG de ~120 KB (incluyendo bytes 0xFB/0xFE para generar muchos '+' en base64)
        byte[] fakeJpeg = new byte[120_000];
        fakeJpeg[0] = 0xFF;
        fakeJpeg[1] = 0xD8;
        fakeJpeg[2] = 0xFF;
        for (int i = 3; i < fakeJpeg.Length; i++)
        {
            fakeJpeg[i] = (i % 7 == 0) ? (byte)0xFB : (byte)(i & 0xFF);
        }
        string jpegB64 = Convert.ToBase64String(fakeJpeg);

        var client = new LockSuiteClient(pipeName);
        var (ok, result, err) = await client.SendFeedbackAsync(new FeedbackRequestDto
        {
            Message = new string('X', 2000),
            Contact = "test@example.com",
            ScreenshotBase64 = jpegB64,
            ClientDiagnostics = "UI diagnostics"
        });

        Assert.True(ok, err);
        Assert.Equal("ipc-large-1", result?.Id);
    }
}
