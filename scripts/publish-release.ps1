# publish-release.ps1
# Script de automatizacion de compilacion, empaquetado y publicacion de releases en GitHub para LockSuite Windows.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Version,

    [Parameter(Mandatory = $false, Position = 1)]
    [string]$Notes = "Actualizacion de LockSuite Windows",

    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Publicando LockSuite Windows v$Version" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Validar formato de version (ej. 0.3.1)
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    Write-Error "El formato de version debe ser semver numerico (ej: 0.3.1). Recibido: $Version"
    exit 1
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Update-FilePattern {
    param(
        [string]$FilePath,
        [string]$Pattern,
        [string]$Replacement,
        [string]$Label
    )
    $content = [System.IO.File]::ReadAllText($FilePath, $utf8NoBom)
    if ($content -notmatch $Pattern) {
        throw "No se encontro el patron esperado ($Label) en $FilePath"
    }
    $updated = [System.Text.RegularExpressions.Regex]::Replace($content, $Pattern, $Replacement)
    [System.IO.File]::WriteAllText($FilePath, $updated, $utf8NoBom)
}

# Verificar arbol limpio y evitar duplicacion de tag/release
$gitStatus = git status --porcelain
if ($LASTEXITCODE -ne 0) {
    Write-Error "No se pudo consultar git status."
    exit 1
}
if (-not [string]::IsNullOrWhiteSpace($gitStatus)) {
    Write-Error "El repositorio tiene cambios sin commitear. Commitea o guarda tus cambios antes de publicar un release."
    exit 1
}

$remoteTag = git ls-remote --tags origin "refs/tags/v$Version"
if ($LASTEXITCODE -ne 0) {
    Write-Error "No se pudo verificar tags remotos en origin."
    exit 1
}
if (-not [string]::IsNullOrWhiteSpace($remoteTag)) {
    Write-Error "El tag remoto v$Version ya existe en origin."
    exit 1
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& gh release view "v$Version" --repo "Locksuite/Locksuite-Windows" 2>&1 | Out-Null
$releaseCheckExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($releaseCheckExit -eq 0) {
    Write-Error "El release v$Version ya existe en GitHub."
    exit 1
}

# Resolver comando dotnet
$dotnetCmd = "dotnet"
$dotnetDefault = "$env:USERPROFILE\.dotnet\dotnet.exe"
if (Test-Path $dotnetDefault) {
    $dotnetCmd = $dotnetDefault
}

# 2. Fijar la version en las fuentes (unica fuente de verdad para servicio, UI, props e instalador)
Write-Host "[1/6] Fijando version en Directory.Build.props, Program.cs y LockSuiteSetup.iss..." -ForegroundColor Yellow
$propsPath = "$repoRoot\Directory.Build.props"
Update-FilePattern -FilePath $propsPath -Pattern '<Version>[^<]*</Version>' -Replacement "<Version>$Version</Version>" -Label "Version"
Update-FilePattern -FilePath $propsPath -Pattern '<FileVersion>[^<]*</FileVersion>' -Replacement "<FileVersion>$Version.0</FileVersion>" -Label "FileVersion"
Update-FilePattern -FilePath $propsPath -Pattern '<AssemblyVersion>[^<]*</AssemblyVersion>' -Replacement "<AssemblyVersion>$Version.0</AssemblyVersion>" -Label "AssemblyVersion"

$issPath = "$repoRoot\installer\LockSuiteSetup.iss"
Update-FilePattern -FilePath $issPath -Pattern '#define MyAppVersion ".*"' -Replacement "#define MyAppVersion ""$Version""" -Label "MyAppVersion"

$progPath = "$repoRoot\src\LockSuite.Service\Program.cs"
Update-FilePattern -FilePath $progPath -Pattern 'public const string Version = ".*";' -Replacement "public const string Version = ""$Version"";" -Label "Program.Version"

# 3. Ejecutar tests unitarios DESPUES de actualizar versiones
if (-not $SkipTests) {
    Write-Host "[2/6] Ejecutando suite completa de tests..." -ForegroundColor Yellow
    & "$dotnetCmd" test -c Release
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Fallaron los tests. Abortando publicacion."
        exit 1
    }
    Write-Host "  -> Tests pasaron al 100%." -ForegroundColor Green
} else {
    Write-Host "[2/6] Tests omitidos por parametro -SkipTests." -ForegroundColor DarkYellow
}

# 4. Limpiar carpetas de salida previas y compilar publicacion autocontenida
Write-Host "[3/6] Limpiando salidas previas y compilando publicacion autocontenida (win-x64)..." -ForegroundColor Yellow
$publishDir = "$repoRoot\installer\publish"
$binInstallerDir = "$repoRoot\bin\installer"
if (Test-Path $publishDir) { Remove-Item -Recurse -Force $publishDir }
if (Test-Path $binInstallerDir) { Remove-Item -Recurse -Force $binInstallerDir }

& "$dotnetCmd" publish src/LockSuite.Service -c Release -r win-x64 --self-contained true -o installer/publish/service
if ($LASTEXITCODE -ne 0) { exit 1 }

& "$dotnetCmd" publish src/LockSuite.UI -c Release -r win-x64 --self-contained true -o installer/publish/ui
if ($LASTEXITCODE -ne 0) { exit 1 }

# 5. Compilar instalador con Inno Setup
Write-Host "[4/6] Compilando instalador Inno Setup..." -ForegroundColor Yellow
$isccCandidates = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}

if (-not $iscc) {
    Write-Error "No se encontro ISCC.exe (Inno Setup 6). Verifique la instalacion."
    exit 1
}

& "$iscc" "/DMyAppVersion=$Version" "$issPath"
if ($LASTEXITCODE -ne 0) { exit 1 }

$installerPath = "$repoRoot\bin\installer\LockSuiteSetup-$Version.exe"
if (-not (Test-Path $installerPath)) {
    Write-Error "El instalador esperado en $installerPath no fue generado."
    exit 1
}
Write-Host "  -> Instalador generado: $installerPath ($([math]::Round((Get-Item $installerPath).Length / 1MB, 2)) MB)" -ForegroundColor Green

# 6. Generar SHA256SUMS.txt (lo verifica el auto-updater antes de ejecutar el .exe como SYSTEM)
Write-Host "[5/6] Generando SHA256SUMS.txt..." -ForegroundColor Yellow
$sha = (Get-FileHash $installerPath -Algorithm SHA256).Hash.ToLower()
$sumsPath = "$repoRoot\bin\installer\SHA256SUMS.txt"
# Formato clasico: "<hash>  <nombre>" (dos espacios), sin BOM.
[System.IO.File]::WriteAllText($sumsPath, "$sha  LockSuiteSetup-$Version.exe`n", $utf8NoBom)
Write-Host "  -> SHA256: $sha" -ForegroundColor Green

# 7. Git commit y push (solo archivos de version)
Write-Host "[6/6] Commit, push y Release en GitHub..." -ForegroundColor Yellow
git add -- "Directory.Build.props" "src/LockSuite.Service/Program.cs" "installer/LockSuiteSetup.iss"
if ($LASTEXITCODE -ne 0) { exit 1 }

git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    git commit -m "release: v$Version - $Notes"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Fallo git commit."
        exit 1
    }
}

git push origin main
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo git push origin main."
    exit 1
}

# 8. Crear GitHub Release como borrador con ambos assets y luego publicar, para que el tag v*
#    solo se dispare cuando ambos binarios + SHA256SUMS.txt ya estan subidos (evita carrera con Actions).
& gh release create "v$Version" "$installerPath" "$sumsPath" --repo "Locksuite/Locksuite-Windows" --title "LockSuite Windows v$Version" --notes "$Notes" --target main --draft
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo al crear el borrador del release en GitHub."
    exit 1
}

& gh release edit "v$Version" --repo "Locksuite/Locksuite-Windows" --draft=false
if ($LASTEXITCODE -ne 0) {
    Write-Error "Fallo al publicar el release en GitHub."
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  Publicacion completada exitosamente!" -ForegroundColor Green
Write-Host "  URL: https://github.com/Locksuite/Locksuite-Windows/releases/tag/v$Version" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
