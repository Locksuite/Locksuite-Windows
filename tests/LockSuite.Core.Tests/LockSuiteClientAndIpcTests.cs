using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LockSuite.Core;
using Xunit;

namespace LockSuite.Core.Tests;

public class LockSuiteClientAndIpcTests
{
    [Fact]
    public void DirectoryBuildProps_SetsSynchronizedAssemblyVersion()
    {
        var asm = typeof(LockSuiteClient).Assembly;
        var ver = asm.GetName().Version;
        Assert.NotNull(ver);
        Assert.NotEqual(new Version(1, 0, 0, 0), ver);
        Assert.True(ver >= new Version(0, 6, 7, 0), $"Versión inesperada: {ver}");

        var infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        Assert.False(string.IsNullOrWhiteSpace(infoVer));

        // Si estamos dentro del repo, comprobar coincidencia exacta con Directory.Build.props
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? propsPath = null;
        while (dir != null)
        {
            string candidate = Path.Combine(dir.FullName, "Directory.Build.props");
            if (File.Exists(candidate))
            {
                propsPath = candidate;
                break;
            }
            dir = dir.Parent;
        }

        if (propsPath != null)
        {
            string xml = File.ReadAllText(propsPath);
            var match = System.Text.RegularExpressions.Regex.Match(xml, @"<Version>([^<]+)</Version>");
            Assert.True(match.Success, "No se encontró <Version> en Directory.Build.props");
            string expectedVer = match.Groups[1].Value.Trim();
            Assert.Equal(Version.Parse(expectedVer + ".0"), ver);
            Assert.StartsWith(expectedVer, infoVer, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void IpcConstants_AndUpdateStatusDto_MatchExpectedContract()
    {
        Assert.Equal(524_288, IpcConstants.MaxRequestLineChars);

        var status = new ServiceStatusDto
        {
            IsRunning = true,
            ServiceVersion = "0.6.7",
            UpdateStatus = new UpdateStatusDto
            {
                State = "Available",
                CurrentVersion = "0.6.6",
                AvailableVersion = "0.6.7",
                DownloadPercent = 45,
                LastCheckUtc = DateTimeOffset.Parse("2026-12-16T20:00:00Z"),
                LastError = null,
                CanRetryNow = true
            }
        };

        string json = JsonSerializer.Serialize(status);
        var roundTrip = JsonSerializer.Deserialize<ServiceStatusDto>(json);
        Assert.NotNull(roundTrip);
        Assert.NotNull(roundTrip!.UpdateStatus);
        Assert.Equal("Available", roundTrip.UpdateStatus!.State);
        Assert.Equal("0.6.6", roundTrip.UpdateStatus.CurrentVersion);
        Assert.Equal("0.6.7", roundTrip.UpdateStatus.AvailableVersion);
        Assert.Equal(45, roundTrip.UpdateStatus.DownloadPercent);
        Assert.True(roundTrip.UpdateStatus.CanRetryNow);
    }

    [Fact]
    public void IsTrustedServerOwnerSid_AcceptsSystemBuiltinAdminsAndDomainRid500()
    {
        if (!OperatingSystem.IsWindows()) return;

        Assert.False(LockSuiteClient.IsTrustedServerOwnerSid(null));
        Assert.True(LockSuiteClient.IsTrustedServerOwnerSid(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.True(LockSuiteClient.IsTrustedServerOwnerSid(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));
        Assert.True(LockSuiteClient.IsTrustedServerOwnerSid(new SecurityIdentifier("S-1-5-21-1234567890-1234567890-1234567890-500")));

        Assert.False(LockSuiteClient.IsTrustedServerOwnerSid(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null)));
        Assert.False(LockSuiteClient.IsTrustedServerOwnerSid(new SecurityIdentifier("S-1-5-21-1234567890-1234567890-1234567890-1001")));
    }

    [Fact]
    public async Task SendCommandAsync_DistinguishesConnectTimeoutFromReadTimeout()
    {
        // 1) Connect timeout
        var missingClient = new LockSuiteClient("LockSuiteMissingTimeout_" + Guid.NewGuid().ToString("N"));
        var connectTimeout = await missingClient.SendCommandAsync("Ping", timeoutMs: 120);
        Assert.False(connectTimeout.Success);
        Assert.Contains("No se pudo conectar con el servicio", connectTimeout.ErrorMessage ?? "");

        // 2) Read timeout after connect
        string pipeName = "LockSuiteReadTimeout_" + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, LockSuiteClient.IpcEncoding, leaveOpen: true);
            await reader.ReadLineAsync();
            await Task.Delay(500);
        });

        var client = new LockSuiteClient(pipeName, requireTrustedServer: false);
        var readTimeout = await client.SendCommandAsync("Ping", timeoutMs: 150);
        Assert.False(readTimeout.Success);
        Assert.Equal("El servicio tardó demasiado en responder", readTimeout.ErrorMessage);

        await serverTask;
    }

    [Fact]
    public async Task SendCommandAsync_BrokenPipeDuringRequest_ReportsConnectionInterrupted()
    {
        string pipeName = "LockSuiteBrokenPipe_" + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            server.Dispose();
        });

        var client = new LockSuiteClient(pipeName, requireTrustedServer: false);
        var resp = await client.SendCommandAsync("Ping", timeoutMs: 2000);
        await serverTask;

        Assert.False(resp.Success);
        Assert.Equal("Conexión interrumpida con el servicio", resp.ErrorMessage);
        Assert.DoesNotContain("rechazado", resp.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task JsonDeserializationMethods_CatchInvalidJsonSafely()
    {
        string pipeName = "LockSuiteBadJson_" + Guid.NewGuid().ToString("N");

        async Task RunOneInvalidJsonTest(Func<LockSuiteClient, Task> assertAction, string serverLine)
        {
            using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            var serverTask = Task.Run(async () =>
            {
                await server.WaitForConnectionAsync();
                using var reader = new StreamReader(server, LockSuiteClient.IpcEncoding, leaveOpen: true);
                using var writer = new StreamWriter(server, LockSuiteClient.IpcEncoding, leaveOpen: true);
                await reader.ReadLineAsync();
                await writer.WriteLineAsync(serverLine);
                await writer.FlushAsync();
            });

            var client = new LockSuiteClient(pipeName, requireTrustedServer: false);
            await assertAction(client);
            await serverTask;
        }

        // Malformed IPC envelope
        await RunOneInvalidJsonTest(async c =>
        {
            var r = await c.SendCommandAsync("Ping");
            Assert.False(r.Success);
            Assert.Contains("deserializar", r.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);
        }, "{not-valid-json");

        string badPayloadResp = IpcResponse.Serialize(IpcResponse.Ok("{invalid-payload"));

        await RunOneInvalidJsonTest(async c =>
        {
            var (status, err) = await c.GetStatusDetailedAsync();
            Assert.Null(status);
            Assert.False(string.IsNullOrWhiteSpace(err));
        }, badPayloadResp);

        await RunOneInvalidJsonTest(async c =>
        {
            var cfg = await c.GetConfigAsync();
            Assert.Null(cfg);
        }, badPayloadResp);

        await RunOneInvalidJsonTest(async c =>
        {
            var (ok, items, err) = await c.GetRecentBlockedDetailedAsync();
            Assert.False(ok);
            Assert.Empty(items);
            Assert.False(string.IsNullOrWhiteSpace(err));
        }, badPayloadResp);

        await RunOneInvalidJsonTest(async c =>
        {
            var items = await c.GetRecentBlockedAsync();
            Assert.Empty(items);
        }, badPayloadResp);

        await RunOneInvalidJsonTest(async c =>
        {
            var trial = await c.GetTrialStatusAsync();
            Assert.Null(trial);
        }, badPayloadResp);

        await RunOneInvalidJsonTest(async c =>
        {
            var (ok, status, err) = await c.TriggerUpdateCheckAsync();
            Assert.False(ok);
            Assert.Null(status);
            Assert.False(string.IsNullOrWhiteSpace(err));
        }, badPayloadResp);
    }

    [Fact]
    public async Task NewDetailedClientMethods_WorkEndToEndAndDetectUnauthorized()
    {
        string pipeName = "LockSuiteDetailedIpc_" + Guid.NewGuid().ToString("N");
        var recorded = new List<IpcRequest>();

        var nextServer = new NamedPipeServerStream(pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var serverTask = Task.Run(async () =>
        {
            for (int i = 0; i < 7; i++)
            {
                using var srv = nextServer;
                nextServer = i < 6
                    ? new NamedPipeServerStream(pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous)
                    : null!;

                await srv.WaitForConnectionAsync();
                using var reader = new StreamReader(srv, LockSuiteClient.IpcEncoding, leaveOpen: true);
                using var writer = new StreamWriter(srv, LockSuiteClient.IpcEncoding, leaveOpen: true);
                string? line = await reader.ReadLineAsync();
                var req = IpcRequest.Deserialize(line!)!;
                recorded.Add(req);

                IpcResponse resp = req.Command switch
                {
                    "GetRecentBlocked" => IpcResponse.Ok(JsonSerializer.Serialize(new[]
                    {
                        new BlockedDomainEvent { Domain = "blocked.example.com", Count = 3 }
                    })),
                    "CheckForUpdates" => IpcResponse.Ok(JsonSerializer.Serialize(new UpdateStatusDto
                    {
                        State = "UpToDate",
                        CurrentVersion = "0.6.7"
                    })),
                    "AddBlockedDomain" => string.IsNullOrEmpty(req.SessionToken)
                        ? IpcResponse.Fail("No autorizado")
                        : IpcResponse.Ok(),
                    "TestWfp" => string.IsNullOrEmpty(req.SessionToken)
                        ? IpcResponse.Fail("No autorizado")
                        : IpcResponse.Ok("WFP OK"),
                    "ChangePassword" => string.IsNullOrEmpty(req.SessionToken)
                        ? IpcResponse.Fail("No autorizado")
                        : IpcResponse.Ok(),
                    "DecideTrial" => string.IsNullOrEmpty(req.SessionToken)
                        ? IpcResponse.Fail("No autorizado")
                        : IpcResponse.Ok(),
                    _ => IpcResponse.Fail("Unknown")
                };

                await writer.WriteLineAsync(IpcResponse.Serialize(resp));
                await writer.FlushAsync();
            }
        });

        var client = new LockSuiteClient(pipeName, requireTrustedServer: false);

        var blockedRes = await client.GetRecentBlockedDetailedAsync();
        Assert.True(blockedRes.Success);
        Assert.Single(blockedRes.Items);
        Assert.Equal("blocked.example.com", blockedRes.Items[0].Domain);

        var updRes = await client.TriggerUpdateCheckAsync();
        Assert.True(updRes.Success);
        Assert.Equal("UpToDate", updRes.Status?.State);

        var addBlockUnauth = await client.AddBlockedDomainDetailedAsync("bad.com", sessionToken: null);
        Assert.False(addBlockUnauth.Success);
        Assert.True(addBlockUnauth.Unauthorized);

        var addBlockOk = await client.AddBlockedDomainDetailedAsync("bad.com", sessionToken: "tok1");
        Assert.True(addBlockOk.Success);
        Assert.False(addBlockOk.Unauthorized);

        var wfpOk = await client.TestWfpDetailedAsync("tok1");
        Assert.True(wfpOk.Success);
        Assert.False(wfpOk.Unauthorized);
        Assert.Equal("WFP OK", wfpOk.Output);

        var chPwdUnauth = await client.ChangePasswordDetailedAsync("old", "new", sessionToken: null);
        Assert.False(chPwdUnauth.Success);
        Assert.True(chPwdUnauth.Unauthorized);

        var decideUnauth = await client.DecideTrialDetailedAsync(keep: false, sessionToken: null);
        Assert.False(decideUnauth.Success);
        Assert.True(decideUnauth.Unauthorized);

        await serverTask;

        Assert.Equal("AddBlockedDomain", recorded[2].Command);
        var addDto = JsonSerializer.Deserialize<AddDomainDto>(recorded[2].Payload!)!;
        Assert.Equal("bad.com", addDto.Domain);
    }

    [Fact]
    public void PrepareFeedbackPayload_TruncatesMessageTo4000_AndTrimsDiagnosticsWithinLimitMinusTwoBytes()
    {
        // Multi-byte UTF-8 and JSON-escaped characters inside diagnostics
        var diagSb = new StringBuilder();
        for (int i = 0; i < 120_000; i++)
        {
            diagSb.Append("á\n\"😀");
        }

        var req = new FeedbackRequestDto
        {
            Message = new string('M', 5000),
            ClientDiagnostics = diagSb.ToString(),
            ScreenshotBase64 = new string('A', 20_000)
        };

        var (ok, payload, error) = LockSuiteClient.PrepareFeedbackPayload(req);
        Assert.True(ok, error);
        Assert.NotNull(payload);

        // Request line without "\r\n" must fit inside MaxRequestLineChars - 2
        int envelopeBytes = LockSuiteClient.IpcEncoding.GetByteCount(IpcRequest.Serialize(new IpcRequest
        {
            Command = "SendFeedback",
            Payload = payload
        }));
        Assert.True(envelopeBytes <= IpcConstants.MaxRequestLineChars - 2, $"envelopeBytes={envelopeBytes}");

        var parsed = JsonSerializer.Deserialize<FeedbackRequestDto>(payload!);
        Assert.NotNull(parsed);
        Assert.Equal(4000, parsed!.Message.Length);
        Assert.NotNull(parsed.ClientDiagnostics);
        Assert.True(parsed.ClientDiagnostics!.Length < req.ClientDiagnostics.Length);
        Assert.True(parsed.ClientDiagnostics.Length > 0);
    }

    [Fact]
    public void PrepareFeedbackPayload_FailsWhenScreenshotAloneExceedsLimit()
    {
        var req = new FeedbackRequestDto
        {
            Message = "hola",
            ScreenshotBase64 = new string('A', IpcConstants.MaxRequestLineChars),
            ClientDiagnostics = "diag"
        };

        var (ok, payload, error) = LockSuiteClient.PrepareFeedbackPayload(req);
        Assert.False(ok);
        Assert.Null(payload);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }
}
