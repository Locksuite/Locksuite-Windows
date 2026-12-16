<#
.SYNOPSIS
    Diagnóstico read-only de red, DNS, portal cautivo y estado de LockSuite Windows.
    Pensado para ejecutarse en una PC conectada a Telecentro WiFi calle u otra red.
#>
[CmdletBinding()]
param(
    [switch]$NonInteractive
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$fileName = "diagnostico-wifi-$timestamp.txt"
$baseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$outFile = Join-Path $baseDir $fileName

try {
    [System.IO.File]::WriteAllText($outFile, "LockSuite - Diagnostico WiFi / Portal Cautivo ($timestamp)`r`n", (New-Object System.Text.UTF8Encoding($false)))
}
catch {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $desktop) { $desktop = "$env:USERPROFILE\Desktop" }
    $outFile = Join-Path $desktop $fileName
    [System.IO.File]::WriteAllText($outFile, "LockSuite - Diagnostico WiFi / Portal Cautivo ($timestamp)`r`n", (New-Object System.Text.UTF8Encoding($false)))
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Log {
    param([string]$Text = '')
    [System.IO.File]::AppendAllText($outFile, "$Text`r`n", $utf8NoBom)
}

function Write-Section {
    param([string]$Title)
    Write-Log ''
    Write-Log ('=' * 78)
    Write-Log ("  " + $Title)
    Write-Log ('=' * 78)
    Write-Host "[*] Recolectando: $Title" -ForegroundColor Cyan
}

function Invoke-SafeStep {
    param(
        [string]$Label,
        [scriptblock]$Action
    )
    Write-Log ''
    Write-Log "--- $Label ---"
    try {
        $result = & $Action 2>&1
        if ($null -ne $result) {
            $text = ($result | Out-String -Width 240).TrimEnd()
            if ($text.Length -gt 0) {
                Write-Log $text
            } else {
                Write-Log '(sin salida)'
            }
        } else {
            Write-Log '(sin salida)'
        }
    }
    catch {
        Write-Log ("[ERROR en '$Label']: " + $_.Exception.Message)
    }
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

$isAdmin = Test-IsAdmin
Write-Host "Iniciando diagnostico LockSuite (Admin=$isAdmin)..." -ForegroundColor Yellow
try {
    $profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
    if ($profiles) {
        foreach ($prof in $profiles) {
            Write-Host "Red activa: $($prof.Name) ($($prof.InterfaceAlias)) | IPv4=$($prof.IPv4Connectivity) | IPv6=$($prof.IPv6Connectivity)" -ForegroundColor Magenta
        }
    }
}
catch { }
Write-Host "Archivo de salida: $outFile" -ForegroundColor Gray

# ============================================================================
# 1. SISTEMA Y VERSIONES LOCKSUITE
# ============================================================================
Write-Section '1. SISTEMA Y VERSIONES LOCKSUITE'

Invoke-SafeStep 'Informacion del sistema' {
    $os = Get-CimInstance Win32_OperatingSystem
    [PSCustomObject]@{
        FechaLocal      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
        Equipo          = $env:COMPUTERNAME
        Usuario         = "$env:USERDOMAIN\$env:USERNAME"
        ElevadoAdmin    = $isAdmin
        WindowsCaption  = $os.Caption
        WindowsVersion  = $os.Version
        WindowsBuild    = $os.BuildNumber
    } | Format-List
}

Invoke-SafeStep 'Binarios instalados de LockSuite' {
    $paths = @(
        'C:\Program Files\LockSuite\service\LockSuite.Service.exe',
        'C:\Program Files\LockSuite\ui\LockSuite.UI.exe'
    )
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            $item = Get-Item -LiteralPath $p
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
            [PSCustomObject]@{
                Ruta           = $p
                Existe         = $true
                TamanoBytes    = $item.Length
                LastWriteTime  = $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
                FileVersion    = $fvi.FileVersion
                ProductVersion = $fvi.ProductVersion
            } | Format-List
        } else {
            [PSCustomObject]@{
                Ruta   = $p
                Existe = $false
            } | Format-List
        }
    }
}

# ============================================================================
# 2. SERVICIO, PROCESOS Y PUERTOS
# ============================================================================
Write-Section '2. SERVICIO, PROCESOS Y PUERTOS'

Invoke-SafeStep 'sc.exe query LockSuiteService' {
    & sc.exe query LockSuiteService
}

Invoke-SafeStep 'sc.exe qc LockSuiteService' {
    & sc.exe qc LockSuiteService
}

Invoke-SafeStep 'Procesos LockSuite' {
    $procs = Get-Process -Name 'LockSuite*' -ErrorAction SilentlyContinue
    if ($procs) {
        $procs | Select-Object Name, Id, StartTime, Path | Format-Table -AutoSize
    } else {
        'No hay procesos LockSuite* en ejecucion.'
    }
}

Invoke-SafeStep 'Puertos TCP en escucha (53, 80, 443)' {
    $conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 53, 80, 443 }
    if ($conns) {
        $conns | Select-Object LocalAddress, LocalPort, OwningProcess, @{
            Name = 'Proceso'
            Expression = { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }
        } | Sort-Object LocalPort, LocalAddress | Format-Table -AutoSize
    } else {
        'Sin listeners TCP en 53, 80 o 443.'
    }
}

Invoke-SafeStep 'Puertos UDP en escucha (53)' {
    $eps = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue
    if ($eps) {
        $eps | Select-Object LocalAddress, LocalPort, OwningProcess, @{
            Name = 'Proceso'
            Expression = { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }
        } | Format-Table -AutoSize
    } else {
        'Sin endpoints UDP en puerto 53.'
    }
}

# ============================================================================
# 3. ESTADO IPC EN VIVO (LockSuiteServicePipe)
# ============================================================================
Write-Section '3. ESTADO IPC EN VIVO (LockSuiteServicePipe)'

function Invoke-PipeCommand {
    param([string]$JsonCommand)
    $pipe = $null
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'LockSuiteServicePipe', [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(2000)
        $writer = New-Object System.IO.StreamWriter($pipe, $utf8NoBom, 4096, $true)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($pipe, $utf8NoBom, $false, 4096, $true)
        $writer.WriteLine($JsonCommand)
        $line = $reader.ReadLine()
        if ([string]::IsNullOrEmpty($line)) {
            return '(respuesta vacia)'
        }
        return $line
    }
    catch {
        return "[ERROR IPC]: " + $_.Exception.Message
    }
    finally {
        if ($null -ne $pipe) { $pipe.Dispose() }
    }
}

foreach ($cmdName in @('GetStatus', 'GetRecentBlocked', 'GetTrialStatus')) {
    Invoke-SafeStep "IPC -> $cmdName" {
        $payload = '{"Command":"' + $cmdName + '"}'
        Invoke-PipeCommand -JsonCommand $payload
    }
}

# ============================================================================
# 4. RED Y WI-FI
# ============================================================================
Write-Section '4. RED Y WI-FI'

Invoke-SafeStep 'netsh wlan show interfaces' {
    & netsh wlan show interfaces
}

Invoke-SafeStep 'Get-NetConnectionProfile' {
    Get-NetConnectionProfile | Format-List
}

Invoke-SafeStep 'ipconfig /all' {
    & ipconfig /all
}

Invoke-SafeStep 'Get-NetIPConfiguration -Detailed' {
    Get-NetIPConfiguration -Detailed | Out-String -Width 240
}

Invoke-SafeStep 'Get-DnsClientServerAddress' {
    Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | Format-Table -AutoSize
}

Invoke-SafeStep 'route print -4' {
    & route print -4
}

Invoke-SafeStep 'route print -6' {
    & route print -6
}

Invoke-SafeStep 'arp -a' {
    & arp -a
}

Invoke-SafeStep 'ping -n 2 al Default Gateway IPv4' {
    $gws = @()
    try {
        $gws = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric |
            Select-Object -ExpandProperty NextHop -Unique |
            Where-Object { $_ -and $_ -ne '0.0.0.0' }
    }
    catch { }
    if (-not $gws -or $gws.Count -eq 0) {
        'No se encontro Default Gateway IPv4.'
    } else {
        foreach ($gw in $gws) {
            Write-Log ">> ping -n 2 $gw"
            & ping.exe -n 2 -w 1500 $gw
        }
    }
}

# ============================================================================
# 5. NRPT, CACHE DNS, PROXY Y POLITICAS DE NAVEGADOR
# ============================================================================
Write-Section '5. NRPT, CACHE DNS, PROXY Y POLITICAS DE NAVEGADOR'

Invoke-SafeStep 'Get-DnsClientNrptRule' {
    $rules = Get-DnsClientNrptRule -ErrorAction SilentlyContinue
    if ($rules) {
        $rules | Format-List *
    } else {
        'No hay reglas NRPT activas.'
    }
}

Invoke-SafeStep 'Get-DnsClientGlobalSetting' {
    Get-DnsClientGlobalSetting | Format-List *
}

Invoke-SafeStep 'Get-DnsClientCache (primeras 80 entradas)' {
    $cache = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 80 Entry, RecordName, RecordType, Status, TimeToLive, Data
    if ($cache) {
        $cache | Format-Table -AutoSize
    } else {
        'Cache DNS vacia o no disponible.'
    }
}

Invoke-SafeStep 'Proxy de Windows (WinHTTP e Internet Settings)' {
    Write-Log '>> netsh winhttp show proxy'
    & netsh winhttp show proxy
    Write-Log ''
    Write-Log '>> HKCU Internet Settings'
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if (Test-Path -LiteralPath $inetKey) {
        Get-ItemProperty -LiteralPath $inetKey | Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL, AutoDetect | Format-List
    } else {
        'Clave Internet Settings no encontrada.'
    }
}

Invoke-SafeStep 'Politicas de navegadores (DoH / ECH / Extensiones)' {
    $policyPaths = @(
        'HKLM:\SOFTWARE\Policies\Google\Chrome',
        'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
        'HKLM:\SOFTWARE\Policies\Mozilla\Firefox',
        'HKCU:\SOFTWARE\Policies\Google\Chrome',
        'HKCU:\SOFTWARE\Policies\Microsoft\Edge',
        'HKCU:\SOFTWARE\Policies\Mozilla\Firefox'
    )
    foreach ($pp in $policyPaths) {
        Write-Log ">> $pp"
        if (Test-Path -LiteralPath $pp) {
            Get-ItemProperty -LiteralPath $pp | Format-List
            Get-ChildItem -LiteralPath $pp -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                Write-Log ("  Subclave: " + $_.Name)
                Get-ItemProperty -LiteralPath $_.PSPath | Format-List
            }
        } else {
            '  (no existe)'
        }
    }
}

# ============================================================================
# 6. PRUEBAS DNS
# ============================================================================
Write-Section '6. PRUEBAS DNS'

$dnsTestDomains = @(
    'www.msftconnecttest.com',
    'www.msftncsi.com',
    'accounts.google.com',
    'mail.google.com',
    'telecentro.com.ar'
)

Invoke-SafeStep 'Resolve-DnsName (resolucion normal de Windows)' {
    foreach ($d in $dnsTestDomains) {
        Write-Log ">> Resolve-DnsName $d"
        try {
            $res = Resolve-DnsName -Name $d -Type A -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
            Write-Log (($res | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
        }
        catch {
            Write-Log ("   ERROR: " + $_.Exception.Message)
        }
    }
}

Invoke-SafeStep 'Resolve-DnsName -DnsOnly -Server 127.0.0.1' {
    foreach ($d in $dnsTestDomains) {
        Write-Log ">> Resolve-DnsName $d @ 127.0.0.1"
        try {
            $res = Resolve-DnsName -Name $d -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
            Write-Log (($res | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
        }
        catch {
            Write-Log ("   ERROR: " + $_.Exception.Message)
        }
    }
}

# Recolectar DNS configurados en adaptadores activos (IPv4 e IPv6, excluyendo loopback)
$adapterDnsServers = New-Object System.Collections.Generic.List[string]
try {
    $upAliases = (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }).Name
    $addrList = Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -in $upAliases }
    foreach ($entry in $addrList) {
        foreach ($srv in $entry.ServerAddresses) {
            if ($srv -and $srv -ne '127.0.0.1' -and $srv -ne '::1' -and -not $adapterDnsServers.Contains($srv)) {
                $adapterDnsServers.Add($srv)
            }
        }
    }
}
catch { }

$explicitDnsServers = New-Object System.Collections.Generic.List[string]
foreach ($s in @('1.1.1.1', '8.8.8.8')) {
    if (-not $explicitDnsServers.Contains($s)) { $explicitDnsServers.Add($s) }
}
foreach ($s in $adapterDnsServers) {
    if (-not $explicitDnsServers.Contains($s)) { $explicitDnsServers.Add($s) }
}

Invoke-SafeStep 'Resolve-DnsName -DnsOnly contra 1.1.1.1, 8.8.8.8 y DNS del adaptador' {
    Write-Log ("Servidores DNS evaluados: " + ($explicitDnsServers -join ', '))
    foreach ($srv in $explicitDnsServers) {
        foreach ($d in @('www.msftconnecttest.com', 'accounts.google.com')) {
            Write-Log ">> Resolve-DnsName $d @ $srv"
            try {
                $res = Resolve-DnsName -Name $d -Type A -Server $srv -DnsOnly -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
                Write-Log (($res | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
            }
            catch {
                Write-Log ("   ERROR: " + $_.Exception.Message)
            }
        }
    }
}

Invoke-SafeStep 'Resolve-DnsName -Type AAAA (www.msftconnecttest.com y accounts.google.com)' {
    foreach ($d in @('www.msftconnecttest.com', 'accounts.google.com')) {
        Write-Log ">> Resolve-DnsName -Type AAAA $d (Windows)"
        try {
            $res = Resolve-DnsName -Name $d -Type AAAA -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
            Write-Log (($res | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
        }
        catch {
            Write-Log ("   ERROR: " + $_.Exception.Message)
        }

        Write-Log ">> Resolve-DnsName -Type AAAA $d @ 127.0.0.1"
        try {
            $resLocal = Resolve-DnsName -Name $d -Type AAAA -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
            Write-Log (($resLocal | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
        }
        catch {
            Write-Log ("   ERROR: " + $_.Exception.Message)
        }
    }
}

Invoke-SafeStep 'Resolve-DnsName -TcpOnly -DnsOnly (127.0.0.1 y DNS del adaptador)' {
    $tcpServers = New-Object System.Collections.Generic.List[string]
    $tcpServers.Add('127.0.0.1')
    foreach ($s in $adapterDnsServers) {
        if (-not $tcpServers.Contains($s)) { $tcpServers.Add($s) }
    }
    foreach ($srv in $tcpServers) {
        Write-Log ">> Resolve-DnsName www.msftconnecttest.com -Type A -TcpOnly @ $srv"
        try {
            $res = Resolve-DnsName -Name 'www.msftconnecttest.com' -Type A -Server $srv -TcpOnly -DnsOnly -ErrorAction Stop | Select-Object Name, Type, Section, IPAddress, NameHost, TTL
            Write-Log (($res | Format-Table -AutoSize | Out-String -Width 220).TrimEnd())
        }
        catch {
            Write-Log ("   ERROR: " + $_.Exception.Message)
        }
    }
}

# ============================================================================
# 7. PRUEBAS HTTP / HTTPS / PORTAL CAUTIVO
# ============================================================================
Write-Section '7. PRUEBAS HTTP / HTTPS / PORTAL CAUTIVO'

function Invoke-CurlRaw {
    param([string[]]$CurlArgs)
    $curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curlExe)) {
        return [PSCustomObject]@{ ExitCode = -1; Stdout = ''; Stderr = 'curl.exe no encontrado en System32.' }
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $curlExe
    $psi.Arguments = ($CurlArgs -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit(10000) | Out-Null
    return [PSCustomObject]@{
        ExitCode = $p.ExitCode
        Stdout   = $stdout
        Stderr   = $stderr
    }
}

function Format-CurlResult {
    param($Res, [int]$MaxChars = 4000)
    $combined = "ExitCode: $($Res.ExitCode)`r`n"
    if ($Res.Stdout) {
        $out = $Res.Stdout
        if ($out.Length -gt $MaxChars) {
            $out = $out.Substring(0, $MaxChars) + "`r`n...[TRUNCADO A $MaxChars CHARS]..."
        }
        $combined += "--- STDOUT ---`r`n$out`r`n"
    }
    if ($Res.Stderr) {
        $err = $Res.Stderr
        if ($err.Length -gt $MaxChars) {
            $err = $err.Substring(0, $MaxChars) + "`r`n...[TRUNCADO A $MaxChars CHARS]..."
        }
        $combined += "--- STDERR ---`r`n$err`r`n"
    }
    return $combined
}

function Invoke-CurlCapture {
    param([string[]]$CurlArgs, [int]$MaxChars = 4000)
    $res = Invoke-CurlRaw -CurlArgs $CurlArgs
    return Format-CurlResult -Res $res -MaxChars $MaxChars
}

function Get-RedirectUrlFromResponse {
    param([string]$RawResponse, [string]$BaseUrl)
    if ([string]::IsNullOrWhiteSpace($RawResponse)) { return $null }
    try { $baseUri = [Uri]$BaseUrl } catch { return $null }

    # 1. Cabecera Location: (HTTP 30x)
    $locMatch = [regex]::Match($RawResponse, '(?im)^Location:\s*([^\r\n]+)')
    if ($locMatch.Success) {
        $rawLoc = $locMatch.Groups[1].Value.Trim()
        try {
            $u = New-Object System.Uri($baseUri, $rawLoc)
            if ($u.Scheme -eq 'http' -or $u.Scheme -eq 'https') { return $u.AbsoluteUri }
        }
        catch { }
    }

    # 2. <meta http-equiv="refresh" content="0;url=...">
    $metaMatch = [regex]::Match($RawResponse, '(?is)<meta\b[^>]*http-equiv\s*=\s*["'']?refresh["'']?[^>]*content\s*=\s*["''][^"'']*?\burl\s*=\s*([^"''\s>;]+)')
    if ($metaMatch.Success) {
        $rawMeta = [System.Net.WebUtility]::HtmlDecode($metaMatch.Groups[1].Value.Trim())
        try {
            $u = New-Object System.Uri($baseUri, $rawMeta)
            if ($u.Scheme -eq 'http' -or $u.Scheme -eq 'https') { return $u.AbsoluteUri }
        }
        catch { }
    }

    # 3. location.href / window.location / location.replace(...)
    $jsMatch = [regex]::Match($RawResponse, '(?is)(?:(?:window|top|self)\.)?location(?:\.href)?\s*=\s*["'']([^"'']+)["'']|location\.(?:replace|assign)\(\s*["'']([^"'']+)["'']\s*\)')
    if ($jsMatch.Success) {
        $rawJs = if ($jsMatch.Groups[1].Success) { $jsMatch.Groups[1].Value } else { $jsMatch.Groups[2].Value }
        $rawJs = [System.Net.WebUtility]::HtmlDecode($rawJs.Trim())
        try {
            $u = New-Object System.Uri($baseUri, $rawJs)
            if ($u.Scheme -eq 'http' -or $u.Scheme -eq 'https') { return $u.AbsoluteUri }
        }
        catch { }
    }

    return $null
}

$detectedPortalUrls = New-Object System.Collections.Generic.List[string]

foreach ($probeUrl in @(
    'http://www.msftconnecttest.com/connecttest.txt',
    'http://www.msftconnecttest.com/redirect',
    'http://www.msftncsi.com/ncsi.txt',
    'http://captive.apple.com/hotspot-detect.html'
)) {
    Invoke-SafeStep "curl HTTP -> $probeUrl" {
        $r = Invoke-CurlRaw -CurlArgs @('-i', '-sS', '--max-time', '6', '--noproxy', '"*"', $probeUrl)
        $nextUrl = Get-RedirectUrlFromResponse -RawResponse $r.Stdout -BaseUrl $probeUrl
        if ($nextUrl -and -not $detectedPortalUrls.Contains($nextUrl)) {
            $detectedPortalUrls.Add($nextUrl)
        }
        Format-CurlResult -Res $r -MaxChars 4000
    }
}

Invoke-SafeStep 'Seguimiento cadena de redireccion del portal cautivo (hasta 4 saltos)' {
    if ($detectedPortalUrls.Count -eq 0) {
        'No se detectaron redirecciones (Location / meta refresh / JS location) en los endpoints de prueba.'
    } else {
        $visited = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
        foreach ($seedUrl in $detectedPortalUrls) {
            $curr = $seedUrl
            for ($hop = 1; $hop -le 4 -and $curr; $hop++) {
                if (-not $visited.Add($curr)) { break }
                Write-Log "=== Salto $hop -> $curr ==="
                $r = Invoke-CurlRaw -CurlArgs @('-i', '-k', '-sS', '--max-time', '6', '--noproxy', '"*"', ('"' + $curr + '"'))
                Write-Log (Format-CurlResult -Res $r -MaxChars 6000)

                if ($r.Stdout) {
                    $refHosts = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
                    foreach ($m in [regex]::Matches($r.Stdout, '(?i)https?://([a-z0-9.-]+(?::\d+)?)')) {
                        [void]$refHosts.Add($m.Groups[1].Value)
                    }
                    if ($refHosts.Count -gt 0) {
                        Write-Log ("Hosts referenciados en respuesta: " + (($refHosts | Sort-Object) -join ', '))
                    }
                    $curr = Get-RedirectUrlFromResponse -RawResponse $r.Stdout -BaseUrl $curr
                } else {
                    $curr = $null
                }
            }
        }
    }
}

Invoke-SafeStep 'Prueba TCP directa a 127.0.0.1 (puertos 53, 80, 443)' {
    foreach ($port in @(53, 80, 443)) {
        $client = $null
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $ar = $client.BeginConnect('127.0.0.1', $port, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(1500, $false)
            if ($ok -and $client.Connected) {
                $client.EndConnect($ar)
                Write-Log "127.0.0.1:${port} -> ABIERTO"
            } else {
                Write-Log "127.0.0.1:${port} -> CERRADO / TIMEOUT"
            }
        }
        catch {
            Write-Log ("127.0.0.1:${port} -> ERROR: " + $_.Exception.Message)
        }
        finally {
            if ($null -ne $client) { $client.Dispose() }
        }
    }
}

Invoke-SafeStep 'curl HTTPS verbose -> https://accounts.google.com' {
    Invoke-CurlCapture -CurlArgs @('-v', '-I', '--max-time', '6', '--noproxy', '"*"', 'https://accounts.google.com') -MaxChars 6000
}

Invoke-SafeStep 'curl HTTPS verbose -> https://mail.google.com' {
    Invoke-CurlCapture -CurlArgs @('-v', '-I', '--max-time', '6', '--noproxy', '"*"', 'https://mail.google.com') -MaxChars 6000
}

Invoke-SafeStep 'Prueba TCP directa al Default Gateway (puertos 80, 443, 8080, 8443)' {
    $gws = @()
    try {
        $gws = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric |
            Select-Object -ExpandProperty NextHop -Unique |
            Where-Object { $_ -and $_ -ne '0.0.0.0' }
    }
    catch { }

    if (-not $gws -or $gws.Count -eq 0) {
        'No se encontro Default Gateway IPv4.'
    } else {
        foreach ($gw in $gws) {
            foreach ($port in @(80, 443, 8080, 8443)) {
                $client = $null
                try {
                    $client = New-Object System.Net.Sockets.TcpClient
                    $ar = $client.BeginConnect($gw, $port, $null, $null)
                    $ok = $ar.AsyncWaitHandle.WaitOne(2000, $false)
                    if ($ok -and $client.Connected) {
                        $client.EndConnect($ar)
                        Write-Log "Gateway ${gw}:${port} -> ABIERTO (TCP conectado)"
                    } else {
                        Write-Log "Gateway ${gw}:${port} -> TIMEOUT / BLOQUEADO"
                    }
                }
                catch {
                    Write-Log ("Gateway ${gw}:${port} -> ERROR: " + $_.Exception.Message)
                }
                finally {
                    if ($null -ne $client) { $client.Dispose() }
                }
            }
        }
    }
}

# ============================================================================
# 8. CONFIGURACION Y LOGS DE LOCKSUITE
# ============================================================================
Write-Section '8. CONFIGURACION Y LOGS DE LOCKSUITE'

Invoke-SafeStep 'Configuracion whitelist.json (sin auth.dat)' {
    $cfgPath = 'C:\ProgramData\LockSuite\config\whitelist.json'
    if (Test-Path -LiteralPath $cfgPath) {
        Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8
    } else {
        "No existe o no accesible: $cfgPath (Admin=$isAdmin)"
    }
}

Invoke-SafeStep 'Contenido de C:\ProgramData\LockSuite\logs\' {
    $logDir = 'C:\ProgramData\LockSuite\logs'
    if (Test-Path -LiteralPath $logDir) {
        Get-ChildItem -LiteralPath $logDir | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
        foreach ($lf in @('cli.log', 'install.log')) {
            $full = Join-Path $logDir $lf
            if (Test-Path -LiteralPath $full) {
                Write-Log "=== Ultimas 80 lineas de $lf ==="
                Get-Content -LiteralPath $full -Tail 80 -Encoding UTF8 | ForEach-Object { Write-Log $_ }
            }
        }
        $rbPath = Join-Path $logDir 'recent_blocked.json'
        if (Test-Path -LiteralPath $rbPath) {
            Write-Log '=== recent_blocked.json (ultimos 15000 chars) ==='
            $rbRaw = Get-Content -LiteralPath $rbPath -Raw -Encoding UTF8
            if ($rbRaw.Length -gt 15000) {
                $rbRaw = '...[TRUNCADO AL INICIO]...`r`n' + $rbRaw.Substring($rbRaw.Length - 15000)
            }
            Write-Log $rbRaw
        }
    } else {
        "No existe o no accesible: $logDir (Admin=$isAdmin)"
    }
}

Invoke-SafeStep 'Ultimos 150 eventos EventLog (LockSuiteService)' {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'LockSuiteService' } -MaxEvents 150 -ErrorAction SilentlyContinue
    if ($events) {
        $ordered = $events | Sort-Object TimeCreated
        foreach ($ev in $ordered) {
            $ts = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            $lvl = $ev.LevelDisplayName
            $msg = ($ev.Message -replace "`r`n", ' ' -replace "`n", ' ').Trim()
            Write-Log "[$ts] [$lvl] (Id=$($ev.Id)) $msg"
        }
    } else {
        'No se encontraron eventos del proveedor LockSuiteService en Application.'
    }
}

Invoke-SafeStep 'Eventos recientes de red en System (Dnscache, NlaSvc, WlanSvc, SCM LockSuite)' {
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName      = 'System'
        ProviderName = @('Microsoft-Windows-DNS-Client', 'Microsoft-Windows-NlaSvc', 'Microsoft-Windows-WLAN-AutoConfig', 'Service Control Manager')
    } -MaxEvents 80 -ErrorAction SilentlyContinue
    if ($sysEvents) {
        $filtered = $sysEvents | Where-Object {
            $_.ProviderName -ne 'Service Control Manager' -or $_.Message -like '*LockSuite*'
        } | Select-Object -First 20 | Sort-Object TimeCreated
        if ($filtered) {
            foreach ($ev in $filtered) {
                $ts = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                $msg = ($ev.Message -replace "`r`n", ' ' -replace "`n", ' ').Trim()
                Write-Log "[$ts] [$($ev.ProviderName)] (Id=$($ev.Id)) $msg"
            }
        } else {
            'Sin eventos recientes relevantes en System.'
        }
    } else {
        'No se pudieron leer eventos de System.'
    }
}

Invoke-SafeStep 'Eventos Microsoft-Windows-NCSI/Operational (ultimos 40)' {
    try {
        $ncsiEvents = Get-WinEvent -LogName 'Microsoft-Windows-NCSI/Operational' -MaxEvents 40 -ErrorAction Stop
        if ($ncsiEvents) {
            foreach ($ev in ($ncsiEvents | Sort-Object TimeCreated)) {
                $ts = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                $lvl = $ev.LevelDisplayName
                $msg = ($ev.Message -replace "`r`n", ' ' -replace "`n", ' ').Trim()
                Write-Log "[$ts] [$lvl] (Id=$($ev.Id)) $msg"
            }
        } else {
            'Sin eventos recientes en Microsoft-Windows-NCSI/Operational.'
        }
    }
    catch {
        'No se pudieron leer eventos de Microsoft-Windows-NCSI/Operational: ' + $_.Exception.Message
    }
}

Invoke-SafeStep 'Eventos de drops WFP en Security (Event ID 5157 / 5152, ultimos 30)' {
    if (-not $isAdmin) {
        'Requiere ejecucion como Administrador para leer auditoria y log Security.'
    } else {
        Write-Log '>> auditpol /get /subcategory:{0cce9226-69ae-11d9-bed3-505054503030}'
        try {
            $auditOut = & auditpol.exe /get /subcategory:'{0cce9226-69ae-11d9-bed3-505054503030}' 2>&1
            Write-Log (($auditOut | Out-String).TrimEnd())
        }
        catch {
            Write-Log ('No se pudo consultar auditpol: ' + $_.Exception.Message)
        }
        Write-Log ''
        try {
            $wfpEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = @(5157, 5152) } -MaxEvents 30 -ErrorAction Stop
            if ($wfpEvents) {
                foreach ($ev in ($wfpEvents | Sort-Object TimeCreated)) {
                    $ts = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    $msg = ($ev.Message -replace "`r`n", ' ' -replace "`n", ' ').Trim()
                    Write-Log "[$ts] (Id=$($ev.Id)) $msg"
                }
            } else {
                'Sin eventos 5157/5152 en Security.'
            }
        }
        catch {
            'No hay eventos WFP 5157/5152 (auditoria WFP desactivada o sin coincidencias): ' + $_.Exception.Message
        }
    }
}

# ============================================================================
# 9. FILTROS WFP ACTIVOS DE LOCKSUITE
# ============================================================================
Write-Section '9. FILTROS WFP ACTIVOS DE LOCKSUITE'

Invoke-SafeStep 'netsh wfp show filters (filtrado por LockSuite)' {
    if (-not $isAdmin) {
        'Requiere ejecucion como Administrador para consultar netsh wfp show filters.'
    } else {
        $tempXml = Join-Path $env:TEMP ("locksuite-wfp-" + [Guid]::NewGuid().ToString('N') + ".xml")
        try {
            $outNetsh = & netsh wfp show filters file="$tempXml" 2>&1
            if (-not (Test-Path -LiteralPath $tempXml)) {
                "No se genero el XML WFP. Salida netsh:`r`n" + ($outNetsh | Out-String)
            } else {
                [xml]$xml = Get-Content -LiteralPath $tempXml -Raw
                $filters = $xml.SelectNodes('//filters/item')
                $matched = New-Object System.Collections.Generic.List[object]
                foreach ($f in $filters) {
                    $name = [string]$f.displayData.name
                    $desc = [string]$f.displayData.description
                    if (($name -like '*LockSuite*') -or ($desc -like '*LockSuite*')) {
                        $conds = @()
                        foreach ($c in $f.filterCondition.item) {
                            $field = [string]$c.fieldKey
                            $match = [string]$c.matchType
                            $val = ''
                            if ($c.conditionValue.uint8) { $val = "uint8=$($c.conditionValue.uint8)" }
                            elseif ($c.conditionValue.uint16) { $val = "uint16=$($c.conditionValue.uint16)" }
                            elseif ($c.conditionValue.uint32) { $val = "uint32=$($c.conditionValue.uint32)" }
                            elseif ($c.conditionValue.v4AddrMask) { $val = "v4=$($c.conditionValue.v4AddrMask.addr)/$($c.conditionValue.v4AddrMask.mask)" }
                            elseif ($c.conditionValue.v6AddrMask) { $val = "v6=$($c.conditionValue.v6AddrMask.addr)/$($c.conditionValue.v6AddrMask.prefixLength)" }
                            elseif ($c.conditionValue.byteBlob) { $val = 'byteBlob' }
                            else {
                                $rawXml = [string]$c.conditionValue.InnerXml
                                if ($rawXml.Length -gt 200) { $rawXml = $rawXml.Substring(0, 200) + '...' }
                                $val = if ($rawXml) { "$($c.conditionValue.type):$rawXml" } else { [string]$c.conditionValue.type }
                            }
                            $conds += "$field($match=$val)"
                        }
                        $matched.Add([PSCustomObject]@{
                            FilterId   = [string]$f.filterId
                            Name       = $name
                            LayerKey   = [string]$f.layerKey
                            Action     = [string]$f.action.type
                            Conditions = ($conds -join '; ')
                        })
                    }
                }
                Write-Log ("Total filtros WFP en sistema: $($filters.Count) | Filtros LockSuite: $($matched.Count)")
                if ($matched.Count -gt 0) {
                    $matched | Format-List | Out-String -Width 240
                } else {
                    'No se encontraron filtros WFP con LockSuite en displayData.'
                }
            }
        }
        finally {
            if (Test-Path -LiteralPath $tempXml) {
                Remove-Item -LiteralPath $tempXml -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Write-Host ""
Write-Host "Diagnostico completado." -ForegroundColor Green
Write-Host "Archivo generado: $outFile" -ForegroundColor Green

if (-not $NonInteractive -and [Environment]::UserInteractive) {
    try {
        [void](Read-Host 'Presiona ENTER para cerrar')
    }
    catch { }
}
