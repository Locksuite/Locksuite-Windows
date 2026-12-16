using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using LockSuite.Service.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class SecurityManagerTests : IDisposable
{
    private readonly string _tempAuthFile;

    public SecurityManagerTests()
    {
        _tempAuthFile = Path.Combine(Path.GetTempPath(), "locksuite_test_" + Guid.NewGuid().ToString("N") + ".dat");
    }

    public void Dispose()
    {
        if (File.Exists(_tempAuthFile))
        {
            try { File.Delete(_tempAuthFile); } catch { }
        }
    }

    [Fact]
    public void SetInitialPassword_WhenNotSet_Succeeds()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);

        Assert.False(manager.IsPasswordSet());
        bool success = manager.SetInitialPassword("ClaveSegura123!");
        Assert.True(success);
        Assert.True(manager.IsPasswordSet());
    }

    [Fact]
    public void SetInitialPassword_WhenAlreadySet_ReturnsFalse()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("ClaveSegura123!");

        bool secondAttempt = manager.SetInitialPassword("OtraClave456!");
        Assert.False(secondAttempt);
    }

    [Fact]
    public void Authenticate_CorrectPassword_ReturnsSuccessAndToken()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("MiPasswordTutor2026");

        var result = manager.Authenticate("MiPasswordTutor2026", out string? token);

        Assert.Equal(AuthResult.Success, result);
        Assert.NotNull(token);
        Assert.True(manager.ValidateSession(token));
    }

    [Fact]
    public void Authenticate_WrongPassword_Fails()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("MiPasswordTutor2026");

        var result = manager.Authenticate("PasswordErroneo", out string? token);

        Assert.Equal(AuthResult.InvalidPassword, result);
        Assert.Null(token);
    }

    [Fact]
    public void Authenticate_MultipleFailures_LocksOut()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("Correcto123");

        for (int i = 0; i < 5; i++)
        {
            var res = manager.Authenticate("Incorrecto", out _);
            Assert.Equal(AuthResult.InvalidPassword, res);
        }

        // 6to intento: debe estar bloqueado por rate limit
        var lockedResult = manager.Authenticate("Correcto123", out string? token);
        Assert.Equal(AuthResult.LockedOut, lockedResult);
        Assert.Null(token);
    }

    [Fact]
    public void ChangePassword_WithValidOldPassword_UpdatesSuccessfully()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("Vieja123!");

        bool changed = manager.ChangePassword("Vieja123!", "Nueva456!");
        Assert.True(changed);

        var oldAuth = manager.Authenticate("Vieja123!", out _);
        Assert.Equal(AuthResult.InvalidPassword, oldAuth);

        var newAuth = manager.Authenticate("Nueva456!", out string? token);
        Assert.Equal(AuthResult.Success, newAuth);
        Assert.NotNull(token);
    }

    [Fact]
    public void SetInitialPassword_RejectsBelowMinLengthOrWhitespace()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);

        Assert.False(manager.SetInitialPassword("12345"));
        Assert.False(manager.SetInitialPassword("abc"));
        Assert.False(manager.SetInitialPassword("      "));
        Assert.False(manager.IsPasswordSet());

        Assert.True(manager.SetInitialPassword("123456"));
        Assert.True(manager.IsPasswordSet());
    }

    [Fact]
    public void ChangePassword_RejectsBelowMinLength()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        Assert.True(manager.SetInitialPassword("ClaveInicial1"));

        Assert.False(manager.ChangePassword("ClaveInicial1", "12345"));
        Assert.False(manager.ChangePassword("ClaveInicial1", "     "));

        // La clave original sigue vigente
        Assert.Equal(AuthResult.Success, manager.Authenticate("ClaveInicial1", out _));
    }

    [Fact]
    public void RevokeSession_InvalidatesSessionToken()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("ClaveSegura123");

        Assert.Equal(AuthResult.Success, manager.Authenticate("ClaveSegura123", out string? token));
        Assert.NotNull(token);
        Assert.True(manager.ValidateSession(token));

        manager.RevokeSession(token!);
        Assert.False(manager.ValidateSession(token));
    }

    [Fact]
    public void Authenticate_ProgressiveLockoutEscalation_WithSimulatedClock()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile, () => now);
        manager.SetInitialPassword("Correcto123");

        // 5 fallos -> bloqueo de 60 segundos
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(AuthResult.InvalidPassword, manager.Authenticate("Incorrecto", out _));
        }
        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));

        // A los 59s sigue bloqueado; a los +61s expira el bloqueo (sin reiniciar el contador)
        now = now.AddSeconds(59);
        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));
        now = now.AddSeconds(2);

        // 5 fallos más (intentos 6..10, avanzando +61s tras cada bloqueo de 60s) -> bloqueo de 5 minutos
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(AuthResult.InvalidPassword, manager.Authenticate("Incorrecto", out _));
            if (i < 4)
            {
                now = now.AddSeconds(61);
            }
        }

        // Tras +61s debe SEGUIR bloqueado (demuestra escalada a 5 minutos)
        now = now.AddSeconds(61);
        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));

        // Tras completar >5 min se desbloquea y el login correcto reinicia el contador
        now = now.AddMinutes(4);
        Assert.Equal(AuthResult.Success, manager.Authenticate("Correcto123", out string? token));
        Assert.NotNull(token);
        Assert.Equal(AuthResult.InvalidPassword, manager.Authenticate("Incorrecto", out _));
        Assert.Equal(AuthResult.Success, manager.Authenticate("Correcto123", out _));
    }

    [Fact]
    public void ChangePassword_WrongOldPassword_CountsTowardsLockout()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile, () => now);
        manager.SetInitialPassword("Correcto123");

        for (int i = 0; i < 5; i++)
        {
            Assert.False(manager.ChangePassword("Erronea", "NuevaValida123"));
        }

        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));
    }

    [Fact]
    public void EmptyAuthFile_IsTreatedAsNotConfigured_AndAllowsSettingInitialPassword()
    {
        File.WriteAllBytes(_tempAuthFile, Array.Empty<byte>());
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);

        Assert.False(manager.IsPasswordSet());
        Assert.Equal(AuthResult.NotInitialized, manager.Authenticate("Cualquiera", out _));
        Assert.True(manager.SetInitialPassword("ClaveNueva123"));
        Assert.True(manager.IsPasswordSet());
        Assert.Equal(AuthResult.Success, manager.Authenticate("ClaveNueva123", out _));
    }

    [Fact]
    public async Task ValidateSession_ConcurrentWithRevokeAndChangePassword_NeverResurrectsToken()
    {
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile);
        manager.SetInitialPassword("ClaveSegura123");

        Assert.Equal(AuthResult.Success, manager.Authenticate("ClaveSegura123", out string? token));
        Assert.NotNull(token);

        var validateTasks = new Task[8];
        for (int i = 0; i < validateTasks.Length; i++)
        {
            validateTasks[i] = Task.Run(() =>
            {
                for (int j = 0; j < 200; j++)
                {
                    manager.ValidateSession(token);
                }
            });
        }

        await Task.Delay(5);
        manager.RevokeSession(token!);
        await Task.WhenAll(validateTasks);

        Assert.False(manager.ValidateSession(token));

        Assert.Equal(AuthResult.Success, manager.Authenticate("ClaveSegura123", out string? token2));
        Assert.True(manager.ChangePassword("ClaveSegura123", "ClaveNueva456!"));
        Assert.False(manager.ValidateSession(token2));
    }

    [Fact]
    public void BackwardNtpJump_CapsLockoutAndSessionDuration()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile, () => now);
        manager.SetInitialPassword("Correcto123");

        // Emitir sesión a las 12:00 (expira 12:15) y simular salto NTP hacia atrás a las 08:00
        Assert.Equal(AuthResult.Success, manager.Authenticate("Correcto123", out string? token));
        now = now.AddHours(-4); // 08:00
        Assert.True(manager.ValidateSession(token));

        // 16 minutos después (08:16) la sesión debe expirar, no durar 4 horas
        now = now.AddMinutes(16);
        Assert.False(manager.ValidateSession(token));

        // Activar lockout de 60s y simular salto NTP hacia atrás de 3 horas
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(AuthResult.InvalidPassword, manager.Authenticate("Incorrecto", out _));
        }
        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));

        now = now.AddHours(-3);
        Assert.Equal(AuthResult.LockedOut, manager.Authenticate("Correcto123", out _));

        // Tras 65s desde el salto, el lockout debe vencer (no quedar bloqueado 3 horas)
        now = now.AddSeconds(65);
        Assert.Equal(AuthResult.Success, manager.Authenticate("Correcto123", out _));
    }

    [Fact]
    public void Authenticate_CapsActiveSessionsAt32_EvictingOldest()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var manager = new SecurityManager(NullLogger<SecurityManager>.Instance, _tempAuthFile, () => now);
        manager.SetInitialPassword("Correcto123");

        var tokens = new List<string>();
        for (int i = 0; i < 35; i++)
        {
            now = now.AddSeconds(1);
            Assert.Equal(AuthResult.Success, manager.Authenticate("Correcto123", out string? t));
            tokens.Add(t!);
        }

        // Las primeras 3 sesiones debieron ser evictadas; las últimas 32 siguen válidas
        Assert.False(manager.ValidateSession(tokens[0]));
        Assert.False(manager.ValidateSession(tokens[1]));
        Assert.False(manager.ValidateSession(tokens[2]));
        Assert.True(manager.ValidateSession(tokens[3]));
        Assert.True(manager.ValidateSession(tokens[^1]));
    }
}
