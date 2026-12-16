using System;
using System.IO;
using System.Text.Json;
using LockSuite.Core;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Ipc;
using LockSuite.Service.Learning;
using LockSuite.Service.Security;
using LockSuite.Service.Updates;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class IpcProtocolTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ConfigManager _configManager;
    private readonly SecurityManager _securityManager;
    private readonly WfpManager _wfpManager;
    private readonly LearningManager _learningManager;
    private readonly DnsResolver _dnsResolver;
    private readonly NamedPipeServer _server;

    public IpcProtocolTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locksuite_ipc_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);

        string cfgPath = Path.Combine(_tempDir, "whitelist.json");
        string authPath = Path.Combine(_tempDir, "auth.dat");
        string logPath = Path.Combine(_tempDir, "blocked.json");

        _configManager = new ConfigManager(NullLogger<ConfigManager>.Instance, cfgPath);
        _securityManager = new SecurityManager(NullLogger<SecurityManager>.Instance, authPath);
        _wfpManager = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
        _wfpManager.Initialize(failClosed: false);
        _learningManager = new LearningManager(NullLogger<LearningManager>.Instance, logPath);
        _dnsResolver = new DnsResolver(NullLogger<DnsResolver>.Instance, _configManager, _wfpManager, _learningManager, listenPort: 5354);

        _server = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance,
            _configManager,
            _securityManager,
            _wfpManager,
            _dnsResolver,
            _learningManager);
    }

    public void Dispose()
    {
        _server.Dispose();
        _dnsResolver.Dispose();
        _wfpManager.Dispose();

        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void PingCommand_ReturnsPong()
    {
        var resp = _server.ProcessRequest(new IpcRequest { Command = "Ping" });

        Assert.True(resp.Success);
        Assert.Equal("Pong", resp.Payload);
    }

    [Fact]
    public void GetStatusCommand_ReturnsServiceStatus()
    {
        var resp = _server.ProcessRequest(new IpcRequest { Command = "GetStatus" });

        Assert.True(resp.Success);
        Assert.NotNull(resp.Payload);
        var status = JsonSerializer.Deserialize<ServiceStatusDto>(resp.Payload);
        Assert.NotNull(status);
        Assert.True(status.IsRunning);
        Assert.True(status.IsWfpActive);
        Assert.True(status.WhitelistPatternsCount > 0);
    }

    [Fact]
    public void GetConfigCommand_ReturnsConfigJson()
    {
        var resp = _server.ProcessRequest(new IpcRequest { Command = "GetConfig" });

        Assert.True(resp.Success);
        Assert.NotNull(resp.Payload);
        var cfg = WhitelistConfig.FromJson(resp.Payload);
        Assert.NotNull(cfg);
        Assert.NotEmpty(cfg.Packs);
    }

    [Fact]
    public void PasswordAndProtectedOperations_WorkflowSucceeds()
    {
        // 1. Establecer contraseña inicial
        var initResp = _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        Assert.True(initOk(initResp));

        // 2. Autenticar con contraseña errónea
        var badAuth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveIncorrecta" })
        });
        Assert.False(badAuth.Success);

        // 3. Autenticar con contraseña correcta
        var goodAuth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        Assert.True(goodAuth.Success);
        string? token = goodAuth.Payload;
        Assert.NotNull(token);

        // 4. Agregar dominio sin token -> debe fallar
        var addNoToken = _server.ProcessRequest(new IpcRequest
        {
            Command = "AddDomain",
            Payload = JsonSerializer.Serialize(new AddDomainDto { Domain = "permitido-test.com", PackName = "Personalizados" })
        });
        Assert.False(addNoToken.Success);

        // 5. Agregar dominio con token válido -> debe ser exitoso
        var addWithToken = _server.ProcessRequest(new IpcRequest
        {
            Command = "AddDomain",
            SessionToken = token,
            Payload = JsonSerializer.Serialize(new AddDomainDto { Domain = "permitido-test.com", PackName = "Personalizados" })
        });
        Assert.True(addWithToken.Success);
        Assert.True(_configManager.IsAllowed("permitido-test.com"));

        // 6. Remover dominio con token válido
        var removeWithToken = _server.ProcessRequest(new IpcRequest
        {
            Command = "RemoveDomain",
            SessionToken = token,
            Payload = "permitido-test.com"
        });
        Assert.True(removeWithToken.Success);
        Assert.False(_configManager.IsAllowed("permitido-test.com"));

        // 7. TestWfp es diagnóstico no destructivo y mantiene WFP activo
        var testWfpResp = _server.ProcessRequest(new IpcRequest
        {
            Command = "TestWfp",
            SessionToken = token
        });
        Assert.True(testWfpResp.Success);
        Assert.True(_wfpManager.IsActive);

        // 8. Logout invalida el token de inmediato
        var logoutResp = _server.ProcessRequest(new IpcRequest
        {
            Command = "Logout",
            SessionToken = token
        });
        Assert.True(logoutResp.Success);
        var afterLogout = _server.ProcessRequest(new IpcRequest
        {
            Command = "TestWfp",
            SessionToken = token
        });
        Assert.False(afterLogout.Success);
        Assert.Equal("No autorizado", afterLogout.ErrorMessage);
    }

    [Fact]
    public void SaveConfig_RejectsSpoofedBuiltInPackWithDangerousPattern()
    {
        _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        var auth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        string token = auth.Payload!;

        var cfg = Presets.DefaultConfig();
        cfg.Packs.Add(new DomainPack
        {
            Id = null,
            Name = "Falso BuiltIn",
            BuiltIn = true,
            Enabled = true,
            Domains = { "com" }
        });

        var resp = _server.ProcessRequest(new IpcRequest
        {
            Command = "SaveConfig",
            SessionToken = token,
            Payload = cfg.ToJson()
        });
        Assert.False(resp.Success);
    }

    [Fact]
    public void AddDomain_InvalidPattern_ReturnsDescriptiveError()
    {
        _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        var auth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        string token = auth.Payload!;

        var resp = _server.ProcessRequest(new IpcRequest
        {
            Command = "AddDomain",
            SessionToken = token,
            Payload = JsonSerializer.Serialize(new AddDomainDto { Domain = "co.il", PackName = "Personalizados" })
        });
        Assert.False(resp.Success);
        Assert.Contains("inválido", resp.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SetSniInspection_RequiresAuthAndTogglesConfig()
    {
        var unauth = _server.ProcessRequest(new IpcRequest
        {
            Command = "SetSniInspection",
            Payload = "false"
        });
        Assert.False(unauth.Success);

        _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        var auth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        string token = auth.Payload!;

        var disable = _server.ProcessRequest(new IpcRequest
        {
            Command = "SetSniInspection",
            SessionToken = token,
            Payload = "false"
        });
        Assert.True(disable.Success);
        Assert.False(_configManager.SniInspectionEnabled);
    }

    [Fact]
    public void CaptivePortal_StartAndEnd_WorkWithoutAdminToken()
    {
        var captive = new LockSuite.Service.CaptivePortal.CaptivePortalManager(
            NullLogger<LockSuite.Service.CaptivePortal.CaptivePortalManager>.Instance,
            _wfpManager,
            new DnsConfigurator(NullLogger<DnsConfigurator>.Instance),
            isDnsListening: () => false,
            localAddressProvider: () => new[] { System.Net.IPAddress.Parse("192.168.1.1") });

        var serverWithPortal = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance,
            _configManager,
            _securityManager,
            _wfpManager,
            _dnsResolver,
            _learningManager,
            captivePortal: captive);

        var startResp = serverWithPortal.ProcessRequest(new IpcRequest
        {
            Command = "StartCaptivePortal",
            Payload = "5"
        });
        Assert.True(startResp.Success, startResp.ErrorMessage);
        Assert.True(captive.IsActive);

        var endResp = serverWithPortal.ProcessRequest(new IpcRequest
        {
            Command = "EndCaptivePortal"
        });
        Assert.True(endResp.Success, endResp.ErrorMessage);
        Assert.False(captive.IsActive);
    }

    [Fact]
    public void SaveConfig_RejectsNullJsonPayload()
    {
        _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        var auth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        string token = auth.Payload!;

        int countBefore = _configManager.ActivePatternCount;
        var nullResp = _server.ProcessRequest(new IpcRequest
        {
            Command = "SaveConfig",
            SessionToken = token,
            Payload = "null"
        });
        Assert.False(nullResp.Success);
        Assert.Equal(countBefore, _configManager.ActivePatternCount);
    }

    [Fact]
    public void AddBlockedDomain_RequiresAuth_AndBlocksDomain()
    {
        var unauth = _server.ProcessRequest(new IpcRequest
        {
            Command = "AddBlockedDomain",
            Payload = JsonSerializer.Serialize(new AddDomainDto { Domain = "bloqueado-ipc.com" })
        });
        Assert.False(unauth.Success);
        Assert.Equal("No autorizado", unauth.ErrorMessage);

        _server.ProcessRequest(new IpcRequest
        {
            Command = "SetInitialPassword",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        var auth = _server.ProcessRequest(new IpcRequest
        {
            Command = "Authenticate",
            Payload = JsonSerializer.Serialize(new AuthRequestDto { Password = "ClaveMaestra123!" })
        });
        string token = auth.Payload!;

        var okResp = _server.ProcessRequest(new IpcRequest
        {
            Command = "AddBlockedDomain",
            SessionToken = token,
            Payload = JsonSerializer.Serialize(new AddDomainDto { Domain = "bloqueado-ipc.com" })
        });
        Assert.True(okResp.Success, okResp.ErrorMessage);
        Assert.False(_configManager.IsAllowed("bloqueado-ipc.com"));
        Assert.True(_configManager.IsHardBlocked("bloqueado-ipc.com"));
    }

    private sealed class StubUpdateHandler : System.Net.Http.HttpMessageHandler
    {
        protected override System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> SendAsync(
            System.Net.Http.HttpRequestMessage request,
            System.Threading.CancellationToken cancellationToken)
        {
            return System.Threading.Tasks.Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new System.Net.Http.StringContent(
                    $$"""{"tag_name":"v{{Program.Version}}","assets":[]}""",
                    System.Text.Encoding.UTF8,
                    "application/json")
            });
        }
    }

    [Fact]
    public void GetStatusAndCheckForUpdates_IncludeUpdateStatusWithoutAdminAuth()
    {
        using var httpClient = new System.Net.Http.HttpClient(new StubUpdateHandler());
        using var updater = new UpdateManager(NullLogger<UpdateManager>.Instance, httpClient);
        using var serverWithUpdater = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance,
            _configManager, _securityManager, _wfpManager, _dnsResolver, _learningManager,
            updateManager: updater);

        var statusResp = serverWithUpdater.ProcessRequest(new IpcRequest { Command = "GetStatus" });
        Assert.True(statusResp.Success);
        var status = JsonSerializer.Deserialize<ServiceStatusDto>(statusResp.Payload!);
        Assert.NotNull(status?.UpdateStatus);
        Assert.Equal(Program.Version, status!.UpdateStatus!.CurrentVersion);

        var checkResp = serverWithUpdater.ProcessRequest(new IpcRequest { Command = "CheckForUpdates" });
        Assert.True(checkResp.Success, checkResp.ErrorMessage);
        var upd = JsonSerializer.Deserialize<UpdateStatusDto>(checkResp.Payload!);
        Assert.NotNull(upd);
    }

    private static bool initOk(IpcResponse r) => r.Success;
}
