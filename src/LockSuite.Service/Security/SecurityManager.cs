using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Security;

public enum AuthResult
{
    Success,
    InvalidPassword,
    LockedOut,
    NotInitialized
}

/// <summary>
/// Gestiona la contraseña maestra (hash con sal, PBKDF2 + SHA256),
/// almacenamiento protegido con DPAPI (LocalMachine) y protección anti-fuerza bruta.
/// </summary>
public sealed class SecurityManager
{
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int Iterations = 100_000;
    private const int MaxActiveSessions = 32;
    public const int MinPasswordLength = 6;
    private static readonly byte[] Entropy = "LockSuite-Master-Key-Entropy-v1"u8.ToArray();
    private static readonly TimeSpan MaxLockoutDuration = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan SessionDuration = TimeSpan.FromMinutes(15);

    private readonly string _authFilePath;
    private readonly ILogger<SecurityManager> _logger;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly object _lock = new();

    // Anti-fuerza bruta
    private int _consecutiveFailedAttempts;
    private DateTimeOffset _lockoutUntil = DateTimeOffset.MinValue;
    private DateTimeOffset _lockoutStartUtc = DateTimeOffset.MinValue;
    private TimeSpan _lockoutDuration = TimeSpan.Zero;
    private long _lockoutStartTicks;

    // Tokens de sesión autenticada
    private sealed record SessionEntry(DateTimeOffset Expiration, DateTimeOffset LastSeenUtc, long IssuedTickMs);
    private readonly ConcurrentDictionary<string, SessionEntry> _activeSessions = new();

    public SecurityManager(
        ILogger<SecurityManager> logger,
        string? customAuthPath = null,
        Func<DateTimeOffset>? utcNowProvider = null)
    {
        _logger = logger;
        _utcNow = utcNowProvider ?? (() => DateTimeOffset.UtcNow);
        if (!string.IsNullOrEmpty(customAuthPath))
        {
            _authFilePath = customAuthPath;
        }
        else
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            _authFilePath = Path.Combine(programData, "LockSuite", "config", "auth.dat");
        }
    }

    private bool HasValidAuthFileNoLock()
        => File.Exists(_authFilePath) && new FileInfo(_authFilePath).Length > 0;

    public bool IsPasswordSet()
    {
        lock (_lock)
        {
            return HasValidAuthFileNoLock();
        }
    }

    public bool SetInitialPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < MinPasswordLength) return false;

        lock (_lock)
        {
            if (HasValidAuthFileNoLock())
            {
                _logger.LogWarning("Intento de establecer contraseña inicial cuando ya existe una configurada");
                return false;
            }

            SavePasswordInternal(password);
            _logger.LogInformation("Contraseña maestra inicial configurada exitosamente");
            return true;
        }
    }

    public bool ChangePassword(string oldPassword, string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < MinPasswordLength) return false;

        lock (_lock)
        {
            var authResult = VerifyAndTrackAttemptNoLock(oldPassword, out _);
            if (authResult != AuthResult.Success)
            {
                _logger.LogWarning("Fallo al cambiar contraseña: autenticación de contraseña anterior denegada ({Result})", authResult);
                return false;
            }

            SavePasswordInternal(newPassword);
            _activeSessions.Clear(); // Invalida sesiones anteriores
            _logger.LogInformation("Contraseña maestra actualizada exitosamente");
            return true;
        }
    }

    public AuthResult Authenticate(string password, out string? sessionToken)
    {
        sessionToken = null;

        lock (_lock)
        {
            var result = VerifyAndTrackAttemptNoLock(password, out var now);
            if (result != AuthResult.Success)
            {
                return result;
            }

            long nowTicks = Environment.TickCount64;
            long sessionDurationMs = (long)SessionDuration.TotalMilliseconds;

            // Purgar sesiones expiradas antes de emitir una nueva
            foreach (var kvp in _activeSessions)
            {
                if (now >= kvp.Value.Expiration || (nowTicks - kvp.Value.IssuedTickMs) >= sessionDurationMs)
                {
                    _activeSessions.TryRemove(kvp.Key, out _);
                }
            }

            // Acotar sesiones activas simultáneas (evicción de la más antigua)
            while (_activeSessions.Count >= MaxActiveSessions)
            {
                string? oldestKey = null;
                DateTimeOffset oldestExp = DateTimeOffset.MaxValue;
                foreach (var kvp in _activeSessions)
                {
                    if (kvp.Value.Expiration < oldestExp)
                    {
                        oldestExp = kvp.Value.Expiration;
                        oldestKey = kvp.Key;
                    }
                }
                if (oldestKey == null || !_activeSessions.TryRemove(oldestKey, out _))
                {
                    break;
                }
            }

            // Generar token de sesión criptográficamente seguro
            sessionToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            _activeSessions[sessionToken] = new SessionEntry(now.Add(SessionDuration), now, nowTicks);
            _logger.LogInformation("Autenticación exitosa. Sesión emitida válida por {Minutes} minutos", SessionDuration.TotalMinutes);
            return AuthResult.Success;
        }
    }

    private AuthResult VerifyAndTrackAttemptNoLock(string password, out DateTimeOffset now)
    {
        now = _utcNow();
        long nowTicks = Environment.TickCount64;

        if (_lockoutUntil != DateTimeOffset.MinValue)
        {
            if (_lockoutDuration > TimeSpan.Zero && (nowTicks - _lockoutStartTicks) >= (long)_lockoutDuration.TotalMilliseconds)
            {
                ClearLockoutStateNoLock();
            }
            else if (now < _lockoutStartUtc)
            {
                // Salto hacia atrás del reloj (NTP): acotar el lockout restante a <= MaxLockoutDuration.
                var remainingBeforeJump = _lockoutUntil - _lockoutStartUtc;
                var maxAllowed = _lockoutDuration > TimeSpan.Zero && _lockoutDuration < MaxLockoutDuration
                    ? _lockoutDuration
                    : MaxLockoutDuration;
                if (remainingBeforeJump > maxAllowed) remainingBeforeJump = maxAllowed;
                if (remainingBeforeJump < TimeSpan.Zero) remainingBeforeJump = TimeSpan.Zero;
                _lockoutStartUtc = now;
                _lockoutUntil = now.Add(remainingBeforeJump);
            }
            else if ((_lockoutUntil - now) > MaxLockoutDuration)
            {
                _lockoutUntil = now.Add(MaxLockoutDuration);
            }
        }

        if (now < _lockoutUntil)
        {
            var remaining = _lockoutUntil - now;
            _logger.LogWarning("Intento de login bloqueado por límite de intentos. Restante: {Seconds}s",
                (int)remaining.TotalSeconds);
            return AuthResult.LockedOut;
        }

        // El bloqueo expiró: limpiar _lockoutUntil SIN reiniciar _consecutiveFailedAttempts
        // para preservar la escalada progresiva hasta una autenticación exitosa.
        if (_lockoutUntil != DateTimeOffset.MinValue)
        {
            ClearLockoutStateNoLock();
        }

        if (!HasValidAuthFileNoLock())
        {
            _logger.LogWarning("Autenticación solicitada pero la contraseña maestra no fue inicializada");
            return AuthResult.NotInitialized;
        }

        if (!VerifyPasswordInternal(password))
        {
            _consecutiveFailedAttempts++;
            TimeSpan duration = TimeSpan.Zero;
            if (_consecutiveFailedAttempts >= 15)
            {
                duration = TimeSpan.FromMinutes(15);
                _logger.LogWarning("Límite severo de fallos alcanzado ({Attempts}). Bloqueo por 15 minutos.", _consecutiveFailedAttempts);
            }
            else if (_consecutiveFailedAttempts >= 10)
            {
                duration = TimeSpan.FromMinutes(5);
                _logger.LogWarning("Límite crítico de fallos alcanzado ({Attempts}). Bloqueo por 5 minutos.", _consecutiveFailedAttempts);
            }
            else if (_consecutiveFailedAttempts >= 5)
            {
                duration = TimeSpan.FromSeconds(60);
                _logger.LogWarning("Límite de fallos alcanzado ({Attempts}). Bloqueo por 60 segundos.", _consecutiveFailedAttempts);
            }

            if (duration > TimeSpan.Zero)
            {
                _lockoutStartUtc = now;
                _lockoutDuration = duration;
                _lockoutStartTicks = nowTicks;
                _lockoutUntil = now.Add(duration);
            }

            return AuthResult.InvalidPassword;
        }

        // Éxito: reiniciar contador de fallos y lockout
        _consecutiveFailedAttempts = 0;
        ClearLockoutStateNoLock();
        return AuthResult.Success;
    }

    private void ClearLockoutStateNoLock()
    {
        _lockoutUntil = DateTimeOffset.MinValue;
        _lockoutStartUtc = DateTimeOffset.MinValue;
        _lockoutDuration = TimeSpan.Zero;
        _lockoutStartTicks = 0;
    }

    public bool ValidateSession(string? sessionToken)
    {
        if (string.IsNullOrWhiteSpace(sessionToken)) return false;

        var now = _utcNow();
        long nowTicks = Environment.TickCount64;
        long sessionDurationMs = (long)SessionDuration.TotalMilliseconds;

        while (_activeSessions.TryGetValue(sessionToken, out var entry))
        {
            DateTimeOffset effectiveExpiration = entry.Expiration;
            if (now < entry.LastSeenUtc)
            {
                // Salto hacia atrás del reloj (NTP): acotar el resto de la sesión a <= SessionDuration.
                var remaining = effectiveExpiration - entry.LastSeenUtc;
                if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                if (remaining > SessionDuration) remaining = SessionDuration;
                effectiveExpiration = now.Add(remaining);
            }
            else if ((effectiveExpiration - now) > SessionDuration)
            {
                effectiveExpiration = now.Add(SessionDuration);
            }

            if (now >= effectiveExpiration || (nowTicks - entry.IssuedTickMs) >= sessionDurationMs)
            {
                _activeSessions.TryRemove(new KeyValuePair<string, SessionEntry>(sessionToken, entry));
                return false;
            }

            // TryUpdate evita resucitar un token revocado o limpiado concurrentemente por ChangePassword/RevokeSession.
            var renewed = new SessionEntry(now.Add(SessionDuration), now, nowTicks);
            if (_activeSessions.TryUpdate(sessionToken, renewed, entry))
            {
                return true;
            }
        }

        return false;
    }

    public void RevokeSession(string sessionToken)
    {
        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            _activeSessions.TryRemove(sessionToken, out _);
        }
    }

    private void SavePasswordInternal(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashSize);

        byte[] payload = new byte[SaltSize + HashSize];
        Buffer.BlockCopy(salt, 0, payload, 0, SaltSize);
        Buffer.BlockCopy(hash, 0, payload, SaltSize, HashSize);

        byte[] encrypted;
        try
        {
            encrypted = ProtectedData.Protect(payload, Entropy, DataProtectionScope.LocalMachine);
        }
        catch (PlatformNotSupportedException)
        {
            // Fallback si no está en Windows
            encrypted = payload;
        }

        string? dir = Path.GetDirectoryName(_authFilePath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string temp = _authFilePath + ".tmp";
        using (var fs = new FileStream(
            temp,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            FileOptions.WriteThrough))
        {
            fs.Write(encrypted, 0, encrypted.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(temp, _authFilePath, overwrite: true);
    }

    private bool VerifyPasswordInternal(string password)
    {
        if (password is null) return false;
        try
        {
            byte[] encrypted = File.ReadAllBytes(_authFilePath);
            byte[] payload;
            try
            {
                payload = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.LocalMachine);
            }
            catch (PlatformNotSupportedException)
            {
                payload = encrypted;
            }

            if (payload.Length != SaltSize + HashSize) return false;

            byte[] salt = new byte[SaltSize];
            byte[] storedHash = new byte[HashSize];
            Buffer.BlockCopy(payload, 0, salt, 0, SaltSize);
            Buffer.BlockCopy(payload, SaltSize, storedHash, 0, HashSize);

            byte[] computedHash = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                HashSize);

            return CryptographicOperations.FixedTimeEquals(storedHash, computedHash);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error al desencriptar o verificar contraseña maestra");
            return false;
        }
    }
}
