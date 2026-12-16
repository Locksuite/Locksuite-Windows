@echo off
setlocal
echo ============================================================
echo   LockSuite Windows - Diagnostico Wi-Fi / Portal Cautivo
echo ============================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [AVISO] No se esta ejecutando como Administrador.
    echo Algunas secciones ^(config.json, logs, filtros WFP^) pueden quedar incompletas.
    echo Recomendacion: clic derecho sobre este archivo ^> "Ejecutar como administrador".
    echo.
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0diagnostico-wifi.ps1" -NonInteractive
echo.
echo Listo. Busca el archivo diagnostico-wifi-*.txt en esta misma carpeta ^(o en el Escritorio^).
pause
