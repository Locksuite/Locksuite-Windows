using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LockSuite.Core;

public static class IpcConstants
{
    public const string PipeName = "LockSuiteServicePipe";
    public const int MaxRequestLineChars = 524_288;
}

public sealed class IpcRequest
{
    [JsonPropertyName("command")]
    public string Command { get; set; } = "";

    [JsonPropertyName("sessionToken")]
    public string? SessionToken { get; set; }

    [JsonPropertyName("payload")]
    public string? Payload { get; set; }

    public static string Serialize(IpcRequest request) => JsonSerializer.Serialize(request);
    public static IpcRequest? Deserialize(string json) => JsonSerializer.Deserialize<IpcRequest>(json);
}

public sealed class IpcResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; set; }

    [JsonPropertyName("errorMessage")]
    public string? ErrorMessage { get; set; }

    [JsonPropertyName("payload")]
    public string? Payload { get; set; }

    public static string Serialize(IpcResponse response) => JsonSerializer.Serialize(response);
    public static IpcResponse? Deserialize(string json) => JsonSerializer.Deserialize<IpcResponse>(json);

    public static IpcResponse Ok(string? payload = null) => new() { Success = true, Payload = payload };
    public static IpcResponse Fail(string error) => new() { Success = false, ErrorMessage = error };
}

public sealed class ServiceStatusDto
{
    [JsonPropertyName("isRunning")]
    public bool IsRunning { get; set; }

    [JsonPropertyName("isWfpActive")]
    public bool IsWfpActive { get; set; }

    [JsonPropertyName("isSimulationMode")]
    public bool IsSimulationMode { get; set; }

    [JsonPropertyName("isDnsListening")]
    public bool IsDnsListening { get; set; }

    [JsonPropertyName("failClosed")]
    public bool FailClosed { get; set; }

    [JsonPropertyName("learningMode")]
    public bool LearningMode { get; set; }

    [JsonPropertyName("isPasswordConfigured")]
    public bool IsPasswordConfigured { get; set; }

    [JsonPropertyName("activeDynamicRulesCount")]
    public int ActiveDynamicRulesCount { get; set; }

    [JsonPropertyName("totalQueries")]
    public long TotalQueries { get; set; }

    [JsonPropertyName("allowedQueries")]
    public long AllowedQueries { get; set; }

    [JsonPropertyName("blockedQueries")]
    public long BlockedQueries { get; set; }

    [JsonPropertyName("whitelistPatternsCount")]
    public int WhitelistPatternsCount { get; set; }

    [JsonPropertyName("allowLocalNetwork")]
    public bool AllowLocalNetwork { get; set; }

    [JsonPropertyName("captivePortalActive")]
    public bool CaptivePortalActive { get; set; }

    [JsonPropertyName("captivePortalRemainingSeconds")]
    public int CaptivePortalRemainingSeconds { get; set; }

    [JsonPropertyName("isSniProxyActive")]
    public bool IsSniProxyActive { get; set; }

    [JsonPropertyName("sniInspectionEnabled")]
    public bool SniInspectionEnabled { get; set; }

    [JsonPropertyName("sniAllowedConnections")]
    public long SniAllowedConnections { get; set; }

    [JsonPropertyName("sniBlockedConnections")]
    public long SniBlockedConnections { get; set; }

    [JsonPropertyName("isNrptApplied")]
    public bool IsNrptApplied { get; set; }

    [JsonPropertyName("captivePortalUrl")]
    public string? CaptivePortalUrl { get; set; }

    [JsonPropertyName("serviceVersion")]
    public string? ServiceVersion { get; set; }

    [JsonPropertyName("updateStatus")]
    public UpdateStatusDto? UpdateStatus { get; set; }
}

public sealed class UpdateStatusDto
{
    [JsonPropertyName("state")]
    public string State { get; set; } = "Idle"; // Idle, Checking, UpToDate, Available, Downloading, Verifying, Installing, Failed

    [JsonPropertyName("currentVersion")]
    public string CurrentVersion { get; set; } = "";

    [JsonPropertyName("availableVersion")]
    public string? AvailableVersion { get; set; }

    [JsonPropertyName("downloadPercent")]
    public int? DownloadPercent { get; set; }

    [JsonPropertyName("lastCheckUtc")]
    public DateTimeOffset? LastCheckUtc { get; set; }

    [JsonPropertyName("lastError")]
    public string? LastError { get; set; }

    [JsonPropertyName("canRetryNow")]
    public bool CanRetryNow { get; set; } = true;
}

public sealed class StartCaptivePortalResultDto
{
    [JsonPropertyName("openedCount")]
    public int OpenedCount { get; set; }

    [JsonPropertyName("portalUrl")]
    public string? PortalUrl { get; set; }

    [JsonPropertyName("outcome")]
    public string? Outcome { get; set; }
}

public sealed class AuthRequestDto
{
    [JsonPropertyName("password")]
    public string Password { get; set; } = "";

    [JsonPropertyName("newPassword")]
    public string? NewPassword { get; set; }
}

public sealed class AddDomainDto
{
    [JsonPropertyName("domain")]
    public string Domain { get; set; } = "";

    [JsonPropertyName("packName")]
    public string? PackName { get; set; }
}

public sealed class TogglePackDto
{
    [JsonPropertyName("packName")]
    public string PackName { get; set; } = "";

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }
}

public sealed class SetBrowserExtensionDto
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }
}

public sealed class SetBrowserExtensionResultDto
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("warning")]
    public string? Warning { get; set; }

    [JsonPropertyName("enabledExtensions")]
    public List<string> EnabledExtensions { get; set; } = new();
}

public sealed class BlockedDomainEvent
{
    [JsonPropertyName("domain")]
    public string Domain { get; set; } = "";

    [JsonPropertyName("timestamp")]
    public DateTimeOffset Timestamp { get; set; }

    [JsonPropertyName("clientIp")]
    public string ClientIp { get; set; } = "";

    [JsonPropertyName("count")]
    public int Count { get; set; } = 1;
}

public sealed class TrialStatusDto
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("state")]
    public string State { get; set; } = "None";

    [JsonPropertyName("remainingSeconds")]
    public int RemainingSeconds { get; set; }

    [JsonPropertyName("durationMinutes")]
    public int DurationMinutes { get; set; }

    [JsonPropertyName("endUtc")]
    public DateTimeOffset EndUtc { get; set; }

    [JsonPropertyName("endAction")]
    public string EndAction { get; set; } = "Prompt";

    [JsonPropertyName("requireTutorToRemove")]
    public bool RequireTutorToRemove { get; set; }
}

public sealed class TrialDecisionDto
{
    [JsonPropertyName("keep")]
    public bool Keep { get; set; }
}

public sealed class SetTrialDto
{
    [JsonPropertyName("durationMinutes")]
    public int DurationMinutes { get; set; }

    [JsonPropertyName("endAction")]
    public string EndAction { get; set; } = "Prompt";

    [JsonPropertyName("requireTutorToRemove")]
    public bool RequireTutorToRemove { get; set; }
}

public sealed class FeedbackRequestDto
{
    [JsonPropertyName("message")]
    public string Message { get; set; } = "";

    [JsonPropertyName("contact")]
    public string? Contact { get; set; }

    [JsonPropertyName("appVersion")]
    public string? AppVersion { get; set; }

    [JsonPropertyName("osVersion")]
    public string? OsVersion { get; set; }

    [JsonPropertyName("screenshotBase64")]
    public string? ScreenshotBase64 { get; set; }

    [JsonPropertyName("clientDiagnostics")]
    public string? ClientDiagnostics { get; set; }

    [JsonPropertyName("includeServiceDiagnostics")]
    public bool IncludeServiceDiagnostics { get; set; } = true;
}

public sealed class FeedbackResultDto
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }
}
