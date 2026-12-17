using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

[assembly: InternalsVisibleTo("LockSuite.Core.Tests")]

namespace LockSuite.Core;

public sealed class LockSuiteClient
{
    private const int MaxFeedbackMessageChars = 4000;
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };
    private readonly string _pipeName;
    private readonly bool _requireTrustedServer;

    public LockSuiteClient(string? pipeName = null, bool? requireTrustedServer = null)
    {
        _pipeName = pipeName ?? IpcConstants.PipeName;
        _requireTrustedServer = requireTrustedServer ?? string.Equals(_pipeName, IpcConstants.PipeName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// UTF-8 SIN marca BOM para el canal IPC. Con <c>Encoding.UTF8</c> y <c>AutoFlush = true</c>,
    /// el StreamWriter escribe el BOM (3 bytes) de forma SINCRONA apenas se crea; como el pipe no
    /// tiene buffer, cliente y servidor quedaban bloqueados escribiendose el BOM el uno al otro
    /// (deadlock: la ventana se congelaba y el servicio nunca respondia).
    /// </summary>
    public static readonly Encoding IpcEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    public async Task<IpcResponse> SendCommandAsync(string command, string? payload = null, string? sessionToken = null, int timeoutMs = 3000)
    {
        bool connected = false;
        try
        {
            using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var cts = new CancellationTokenSource(timeoutMs);

            await pipe.ConnectAsync(cts.Token).ConfigureAwait(false);
            connected = true;

            if (OperatingSystem.IsWindows() && _requireTrustedServer)
            {
                var ownerCheck = VerifyTrustedServerOwner(pipe);
                if (ownerCheck == ServerOwnerCheckResult.PipeBroken)
                {
                    return IpcResponse.Fail("Conexión interrumpida con el servicio");
                }
                if (ownerCheck == ServerOwnerCheckResult.Untrusted)
                {
                    return IpcResponse.Fail("Servidor IPC rechazado: el proceso propietario no es SYSTEM ni Administrador");
                }
            }

            using var reader = new StreamReader(pipe, IpcEncoding, detectEncodingFromByteOrderMarks: true, bufferSize: 4096, leaveOpen: true);
            // Sin AutoFlush: el vaciado es explicito y asincrono (FlushAsync) con timeout.
            using var writer = new StreamWriter(pipe, IpcEncoding, bufferSize: 4096, leaveOpen: true);

            var req = new IpcRequest
            {
                Command = command,
                Payload = payload,
                SessionToken = sessionToken
            };

            string reqJson = IpcRequest.Serialize(req);
            await writer.WriteLineAsync(reqJson.AsMemory(), cts.Token).ConfigureAwait(false);
            await writer.FlushAsync(cts.Token).ConfigureAwait(false);

            string? resJson = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
            if (string.IsNullOrEmpty(resJson))
            {
                return IpcResponse.Fail("Respuesta vacía del servicio");
            }

            try
            {
                var resp = IpcResponse.Deserialize(resJson);
                return resp ?? IpcResponse.Fail("No se pudo deserializar la respuesta");
            }
            catch (JsonException)
            {
                return IpcResponse.Fail("No se pudo deserializar la respuesta");
            }
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            return IpcResponse.Fail(connected
                ? "El servicio tardó demasiado en responder"
                : "No se pudo conectar con el servicio (tiempo de espera agotado)");
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            return IpcResponse.Fail(connected
                ? "Conexión interrumpida con el servicio"
                : $"No se pudo conectar al servicio LockSuite: {ex.Message}");
        }
        catch (Exception ex)
        {
            return IpcResponse.Fail($"No se pudo conectar al servicio LockSuite: {ex.Message}");
        }
    }

    public async Task<ServiceStatusDto?> GetStatusAsync()
        => (await GetStatusDetailedAsync()).Status;

    public async Task<(ServiceStatusDto? Status, string? Error)> GetStatusDetailedAsync()
    {
        var resp = await SendCommandAsync("GetStatus");
        if (resp.Success && !string.IsNullOrEmpty(resp.Payload))
        {
            try
            {
                var status = JsonSerializer.Deserialize<ServiceStatusDto>(resp.Payload, JsonOpts);
                return status is not null
                    ? (status, null)
                    : (null, "No se pudo deserializar el estado del servicio");
            }
            catch (JsonException ex)
            {
                return (null, $"Respuesta de estado inválida: {ex.Message}");
            }
        }
        return (null, resp.ErrorMessage);
    }

    public async Task<WhitelistConfig?> GetConfigAsync()
    {
        var resp = await SendCommandAsync("GetConfig");
        if (resp.Success && !string.IsNullOrEmpty(resp.Payload))
        {
            try
            {
                return WhitelistConfig.FromJson(resp.Payload);
            }
            catch (JsonException)
            {
                return null;
            }
        }
        return null;
    }

    public async Task<List<BlockedDomainEvent>> GetRecentBlockedAsync()
        => (await GetRecentBlockedDetailedAsync()).Items;

    public async Task<(bool Success, List<BlockedDomainEvent> Items, string? Error)> GetRecentBlockedDetailedAsync(int timeoutMs = 3000)
    {
        var resp = await SendCommandAsync("GetRecentBlocked", timeoutMs: timeoutMs);
        if (!resp.Success)
        {
            return (false, new(), resp.ErrorMessage);
        }
        if (string.IsNullOrEmpty(resp.Payload))
        {
            return (true, new(), null);
        }
        try
        {
            var items = JsonSerializer.Deserialize<List<BlockedDomainEvent>>(resp.Payload, JsonOpts) ?? new();
            return (true, items, null);
        }
        catch (JsonException ex)
        {
            return (false, new(), $"No se pudo deserializar la lista de bloqueados: {ex.Message}");
        }
    }

    public async Task<(bool Success, UpdateStatusDto? Status, string? Error)> TriggerUpdateCheckAsync(int timeoutMs = 5000)
    {
        var resp = await SendCommandAsync("CheckForUpdates", timeoutMs: timeoutMs);
        if (!resp.Success)
        {
            return (false, null, resp.ErrorMessage);
        }
        if (string.IsNullOrWhiteSpace(resp.Payload))
        {
            return (true, null, null);
        }
        try
        {
            var dto = JsonSerializer.Deserialize<UpdateStatusDto>(resp.Payload, JsonOpts);
            return (true, dto, null);
        }
        catch (JsonException ex)
        {
            return (false, null, $"No se pudo deserializar el estado de actualización: {ex.Message}");
        }
    }

    public async Task<bool> ClearRecentBlockedAsync(string sessionToken)
        => (await ClearRecentBlockedDetailedAsync(sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> ClearRecentBlockedDetailedAsync(string sessionToken)
        => ToDetailedResult(await SendCommandAsync("ClearRecentBlocked", sessionToken: sessionToken));

    public async Task<(bool Success, string? Token, string? Error)> AuthenticateAsync(string password)
    {
        string payload = JsonSerializer.Serialize(new AuthRequestDto { Password = password });
        var resp = await SendCommandAsync("Authenticate", payload: payload);
        if (resp.Success)
        {
            return (true, resp.Payload, null);
        }
        return (false, null, resp.ErrorMessage ?? "Contraseña incorrecta");
    }

    public async Task<bool> LogoutAsync(string sessionToken)
    {
        var resp = await SendCommandAsync("Logout", sessionToken: sessionToken);
        return resp.Success;
    }

    public async Task<(bool Success, string? Error)> SetInitialPasswordAsync(string password)
    {
        string payload = JsonSerializer.Serialize(new AuthRequestDto { Password = password });
        var resp = await SendCommandAsync("SetInitialPassword", payload: payload);
        return (resp.Success, resp.ErrorMessage);
    }

    public async Task<(bool Success, string? Error)> ChangePasswordAsync(string oldPassword, string newPassword, string sessionToken)
    {
        var res = await ChangePasswordDetailedAsync(oldPassword, newPassword, sessionToken);
        return (res.Success, res.Error);
    }

    public async Task<(bool Success, bool Unauthorized, string? Error)> ChangePasswordDetailedAsync(
        string oldPassword,
        string newPassword,
        string? sessionToken,
        int timeoutMs = 5000)
    {
        string payload = JsonSerializer.Serialize(new AuthRequestDto { Password = oldPassword, NewPassword = newPassword });
        return ToDetailedResult(await SendCommandAsync("ChangePassword", payload: payload, sessionToken: sessionToken, timeoutMs: timeoutMs));
    }

    public async Task<bool> TogglePackAsync(string packName, bool enabled, string sessionToken)
        => (await TogglePackDetailedAsync(packName, enabled, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> TogglePackDetailedAsync(string packName, bool enabled, string sessionToken)
    {
        string payload = JsonSerializer.Serialize(new TogglePackDto { PackName = packName, Enabled = enabled });
        return ToDetailedResult(await SendCommandAsync("TogglePack", payload: payload, sessionToken: sessionToken));
    }

    public async Task<bool> AddDomainAsync(string domain, string? packName, string sessionToken)
        => (await AddDomainDetailedAsync(domain, packName, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> AddDomainDetailedAsync(string domain, string? packName, string sessionToken)
    {
        string payload = JsonSerializer.Serialize(new AddDomainDto { Domain = domain, PackName = packName });
        return ToDetailedResult(await SendCommandAsync("AddDomain", payload: payload, sessionToken: sessionToken));
    }

    public async Task<(bool Success, bool Unauthorized, string? Error)> AddBlockedDomainDetailedAsync(string domain, string? sessionToken, int timeoutMs = 3000)
    {
        string payload = JsonSerializer.Serialize(new AddDomainDto { Domain = domain });
        return ToDetailedResult(await SendCommandAsync("AddBlockedDomain", payload: payload, sessionToken: sessionToken, timeoutMs: timeoutMs));
    }

    public async Task<bool> RemoveDomainAsync(string domain, string sessionToken)
        => (await RemoveDomainDetailedAsync(domain, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> RemoveDomainDetailedAsync(string domain, string sessionToken)
        => ToDetailedResult(await SendCommandAsync("RemoveDomain", payload: domain, sessionToken: sessionToken));

    public async Task<bool> SaveConfigAsync(WhitelistConfig config, string sessionToken)
        => (await SaveConfigDetailedAsync(config, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> SaveConfigDetailedAsync(WhitelistConfig config, string sessionToken)
    {
        string payload = config.ToJson();
        return ToDetailedResult(await SendCommandAsync("SaveConfig", payload: payload, sessionToken: sessionToken));
    }

    public async Task<string> TestWfpAsync(string sessionToken)
    {
        var res = await TestWfpDetailedAsync(sessionToken);
        return res.Success ? (res.Output ?? "Test iniciado") : (res.Error ?? "Error");
    }

    public async Task<(bool Success, bool Unauthorized, string? Output, string? Error)> TestWfpDetailedAsync(string? sessionToken, int timeoutMs = 5000)
    {
        var resp = await SendCommandAsync("TestWfp", sessionToken: sessionToken, timeoutMs: timeoutMs);
        if (resp.Success)
        {
            return (true, false, resp.Payload, null);
        }
        return (false, IsUnauthorizedError(resp.ErrorMessage), null, resp.ErrorMessage);
    }

    public async Task<bool> SetLearningModeAsync(bool enabled, string sessionToken)
        => (await SetLearningModeDetailedAsync(enabled, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> SetLearningModeDetailedAsync(bool enabled, string sessionToken)
        => ToDetailedResult(await SendCommandAsync("SetLearningMode", payload: enabled ? "true" : "false", sessionToken: sessionToken));

    public async Task<bool> SetAllowLocalNetworkAsync(bool enabled, string sessionToken)
        => (await SetAllowLocalNetworkDetailedAsync(enabled, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> SetAllowLocalNetworkDetailedAsync(bool enabled, string sessionToken)
        => ToDetailedResult(await SendCommandAsync("SetAllowLocalNetwork", payload: enabled ? "true" : "false", sessionToken: sessionToken));

    public async Task<bool> SetSniInspectionAsync(bool enabled, string sessionToken)
        => (await SetSniInspectionDetailedAsync(enabled, sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> SetSniInspectionDetailedAsync(bool enabled, string sessionToken)
        => ToDetailedResult(await SendCommandAsync("SetSniInspection", payload: enabled ? "true" : "false", sessionToken: sessionToken));

    /// <summary>Abre el modo portal cautivo por unos minutos (accesible para usuario y tutor).</summary>
    public async Task<(bool Success, string? Error)> StartCaptivePortalAsync(int minutes, string? sessionToken = null)
    {
        var res = await StartCaptivePortalDetailedAsync(minutes, sessionToken);
        return (res.Success, res.Error);
    }

    public async Task<(bool Success, bool Unauthorized, string? Error)> StartCaptivePortalDetailedAsync(int minutes, string? sessionToken = null)
        => ToDetailedResult(await SendCommandAsync("StartCaptivePortal", payload: minutes.ToString(), sessionToken: sessionToken, timeoutMs: 8000));

    public async Task<(bool Success, StartCaptivePortalResultDto? Result, string? Error)> StartCaptivePortalWithInfoAsync(int minutes, string? sessionToken = null)
    {
        var resp = await SendCommandAsync("StartCaptivePortal", payload: minutes.ToString(), sessionToken: sessionToken, timeoutMs: 8000);
        if (!resp.Success)
        {
            return (false, null, resp.ErrorMessage);
        }

        StartCaptivePortalResultDto? dto = null;
        if (!string.IsNullOrWhiteSpace(resp.Payload))
        {
            if (resp.Payload.TrimStart().StartsWith('{'))
            {
                try { dto = JsonSerializer.Deserialize<StartCaptivePortalResultDto>(resp.Payload, JsonOpts); }
                catch (JsonException) { }
            }
            else if (int.TryParse(resp.Payload, out int count))
            {
                dto = new StartCaptivePortalResultDto { OpenedCount = count };
            }
        }
        return (true, dto, null);
    }

    public async Task<bool> EndCaptivePortalAsync(string? sessionToken = null)
        => (await EndCaptivePortalDetailedAsync(sessionToken)).Success;

    public async Task<(bool Success, bool Unauthorized, string? Error)> EndCaptivePortalDetailedAsync(string? sessionToken = null)
        => ToDetailedResult(await SendCommandAsync("EndCaptivePortal", sessionToken: sessionToken));

    private static bool IsUnauthorizedError(string? errorMessage)
        => string.Equals(errorMessage, "No autorizado", StringComparison.OrdinalIgnoreCase);

    private static (bool Success, bool Unauthorized, string? Error) ToDetailedResult(IpcResponse resp)
    {
        if (resp.Success) return (true, false, null);
        return (false, IsUnauthorizedError(resp.ErrorMessage), resp.ErrorMessage);
    }

    internal enum ServerOwnerCheckResult
    {
        Trusted,
        Untrusted,
        PipeBroken
    }

    [SupportedOSPlatform("windows")]
    private static ServerOwnerCheckResult VerifyTrustedServerOwner(NamedPipeClientStream pipe)
    {
        try
        {
            var security = pipe.GetAccessControl();
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            return IsTrustedServerOwnerSid(owner)
                ? ServerOwnerCheckResult.Trusted
                : ServerOwnerCheckResult.Untrusted;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            return ServerOwnerCheckResult.PipeBroken;
        }
        catch
        {
            return ServerOwnerCheckResult.Untrusted;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static bool IsTrustedServerOwnerSid(SecurityIdentifier? owner)
    {
        if (owner is null) return false;
        if (owner.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
        {
            return true;
        }

        // Cuenta Administrador integrada de máquina/dominio (RID -500)
        return owner.AccountDomainSid != null
            && owner.Value.EndsWith("-500", StringComparison.Ordinal);
    }

    // ----------------- Modo de prueba (trial) -----------------

    public async Task<TrialStatusDto?> GetTrialStatusAsync()
    {
        var resp = await SendCommandAsync("GetTrialStatus");
        if (resp.Success && !string.IsNullOrEmpty(resp.Payload))
        {
            try
            {
                return JsonSerializer.Deserialize<TrialStatusDto>(resp.Payload, JsonOpts);
            }
            catch (JsonException)
            {
                return null;
            }
        }
        return null;
    }

    /// <summary>Decisión del usuario al terminar la prueba. keep=true conserva; keep=false quita todo.
    /// El token solo es necesario si la prueba fue configurada con "pedir contraseña del tutor para quitar".</summary>
    public async Task<(bool Success, string? Error)> DecideTrialAsync(bool keep, string? sessionToken = null)
    {
        var res = await DecideTrialDetailedAsync(keep, sessionToken);
        return (res.Success, res.Error);
    }

    public async Task<(bool Success, bool Unauthorized, string? Error)> DecideTrialDetailedAsync(
        bool keep,
        string? sessionToken = null,
        int timeoutMs = 5000)
    {
        string payload = JsonSerializer.Serialize(new TrialDecisionDto { Keep = keep });
        return ToDetailedResult(await SendCommandAsync("DecideTrial", payload: payload, sessionToken: sessionToken, timeoutMs: timeoutMs));
    }

    /// <summary>Inicia/reinicia un período de prueba desde la GUI (requiere tutor autenticado).</summary>
    public async Task<(bool Success, string? Error)> SetTrialAsync(int durationMinutes, string endAction, bool requireTutorToRemove, string sessionToken)
    {
        string payload = JsonSerializer.Serialize(new SetTrialDto
        {
            DurationMinutes = durationMinutes,
            EndAction = endAction,
            RequireTutorToRemove = requireTutorToRemove
        });
        var resp = await SendCommandAsync("SetTrial", payload: payload, sessionToken: sessionToken);
        return (resp.Success, resp.ErrorMessage);
    }

    // ----------------- Reporte de errores / Feedback -----------------

    /// <summary>Envía un reporte de error o feedback a través del servicio (no requiere contraseña de tutor).</summary>
    public async Task<(bool Success, FeedbackResultDto? Result, string? Error)> SendFeedbackAsync(
        FeedbackRequestDto request,
        int timeoutMs = 25_000)
    {
        var (ok, payload, prepError) = PrepareFeedbackPayload(request);
        if (!ok || payload == null)
        {
            return (false, null, prepError ?? "El reporte está vacío.");
        }

        var resp = await SendCommandAsync("SendFeedback", payload: payload, timeoutMs: timeoutMs);
        if (!resp.Success)
        {
            return (false, null, resp.ErrorMessage ?? "No se pudo enviar el reporte.");
        }

        FeedbackResultDto? dto = null;
        if (!string.IsNullOrWhiteSpace(resp.Payload))
        {
            try { dto = JsonSerializer.Deserialize<FeedbackResultDto>(resp.Payload, JsonOpts); }
            catch (JsonException) { }
        }
        return (true, dto, null);
    }

    /// <summary>
    /// Habilita o quita una extensión curada del catálogo de LockSuite en las políticas
    /// de navegador (no requiere contraseña de tutor; solo acepta IDs del catálogo aprobado).
    /// </summary>
    public async Task<(bool Success, SetBrowserExtensionResultDto? Result, string? Error)> SetBrowserExtensionAsync(
        string extensionId,
        bool enabled,
        int timeoutMs = 5000)
    {
        if (string.IsNullOrWhiteSpace(extensionId))
        {
            return (false, null, "ID de extensión vacío.");
        }

        string payload = JsonSerializer.Serialize(new SetBrowserExtensionDto
        {
            Id = extensionId.Trim(),
            Enabled = enabled
        });

        var resp = await SendCommandAsync("SetBrowserExtension", payload: payload, timeoutMs: timeoutMs);
        if (!resp.Success)
        {
            return (false, null, resp.ErrorMessage ?? "No se pudo actualizar la extensión.");
        }

        SetBrowserExtensionResultDto? dto = null;
        if (!string.IsNullOrWhiteSpace(resp.Payload))
        {
            try { dto = JsonSerializer.Deserialize<SetBrowserExtensionResultDto>(resp.Payload, JsonOpts); }
            catch (JsonException) { }
        }
        return (true, dto, null);
    }

    internal static (bool Success, string? Payload, string? Error) PrepareFeedbackPayload(FeedbackRequestDto? request)
    {
        if (request == null) return (false, null, "El reporte está vacío.");

        string msg = request.Message ?? "";
        if (msg.Length > MaxFeedbackMessageChars)
        {
            msg = msg[..AdjustForSurrogateBoundary(msg, MaxFeedbackMessageChars)];
        }

        var working = new FeedbackRequestDto
        {
            Message = msg,
            Contact = request.Contact,
            AppVersion = request.AppVersion,
            OsVersion = request.OsVersion,
            ScreenshotBase64 = request.ScreenshotBase64,
            ClientDiagnostics = request.ClientDiagnostics,
            IncludeServiceDiagnostics = request.IncludeServiceDiagnostics
        };

        int maxEnvelopeBytes = IpcConstants.MaxRequestLineChars - 2; // reserva para "\r\n"
        (string payload, int envelopeBytes) = MeasureFeedbackEnvelope(working);

        if (envelopeBytes > maxEnvelopeBytes && !string.IsNullOrEmpty(working.ClientDiagnostics))
        {
            string origDiag = working.ClientDiagnostics;
            working.ClientDiagnostics = null;
            (string bestPayload, int bestBytes) = MeasureFeedbackEnvelope(working);

            if (bestBytes > maxEnvelopeBytes)
            {
                return (false, null, "El reporte con la captura supera el tamaño máximo del canal interno. Guardalo como .zip local.");
            }

            int lo = 1;
            int hi = origDiag.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + (hi - lo) / 2;
                int cut = AdjustForSurrogateBoundary(origDiag, mid);
                working.ClientDiagnostics = cut > 0 ? origDiag[..cut] : null;
                (string candPayload, int candBytes) = MeasureFeedbackEnvelope(working);
                if (candBytes <= maxEnvelopeBytes)
                {
                    bestPayload = candPayload;
                    bestBytes = candBytes;
                    lo = mid + 1;
                }
                else
                {
                    hi = cut < mid && cut > lo ? cut - 1 : mid - 1;
                }
            }

            payload = bestPayload;
            envelopeBytes = bestBytes;
        }

        if (envelopeBytes > maxEnvelopeBytes)
        {
            return (false, null, "El reporte con la captura supera el tamaño máximo del canal interno. Guardalo como .zip local.");
        }

        return (true, payload, null);
    }

    private static (string Payload, int EnvelopeBytes) MeasureFeedbackEnvelope(FeedbackRequestDto dto)
    {
        string payload = JsonSerializer.Serialize(dto);
        int bytes = IpcEncoding.GetByteCount(IpcRequest.Serialize(new IpcRequest
        {
            Command = "SendFeedback",
            Payload = payload
        }));
        return (payload, bytes);
    }

    private static int AdjustForSurrogateBoundary(string s, int len)
    {
        if (len <= 0) return 0;
        if (len >= s.Length) return s.Length;
        if (char.IsHighSurrogate(s[len - 1]) && char.IsLowSurrogate(s[len]))
        {
            return len - 1;
        }
        return len;
    }
}
