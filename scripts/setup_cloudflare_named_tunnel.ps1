[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'NODO\bin'),
    [string]$StateDirectory = (Join-Path $env:LOCALAPPDATA 'NODO\cloudflare')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Step([string]$Text) { Write-Host "[NODO Stable Tunnel] $Text" -ForegroundColor Cyan }
function Fail([string]$Text) { throw $Text }

try {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA) -or [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        Fail 'Windows no definio LOCALAPPDATA o USERPROFILE.'
    }
    New-Item -ItemType Directory -Path $StateDirectory -Force | Out-Null
    $statePath = Join-Path $StateDirectory 'stable-tunnel.json'
    $configPath = Join-Path $StateDirectory 'config.yml'
    $cloudflared = Join-Path $InstallDirectory 'cloudflared.exe'
    if (-not (Test-Path -LiteralPath $cloudflared -PathType Leaf)) {
        $found = Get-Command cloudflared.exe -ErrorAction SilentlyContinue
        if ($found) { $cloudflared = $found.Source }
    }
    if (-not (Test-Path -LiteralPath $cloudflared -PathType Leaf)) {
        $installer = Join-Path $PSScriptRoot 'install_cloudflared.ps1'
        if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { Fail 'No se encontro el instalador oficial de cloudflared.' }
        Step 'Cloudflared no esta instalado; iniciando el instalador verificado de NODO...'
        & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installer
        if ($LASTEXITCODE -ne 0) { Fail 'La instalacion automatica de cloudflared fallo.' }
    }
    if (Test-Path -LiteralPath $statePath -PathType Leaf) {
        $existing = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ((Test-Path -LiteralPath $configPath) -and (Test-Path -LiteralPath $existing.credentials_path)) {
            Step "Ya existe un tunel persistente: $($existing.hostname)"
            Step "URL MCP estable: https://$($existing.hostname)/mcp"
            Step 'No se creo otro tunel ni se modifico el conector existente.'
            exit 0
        }
        Fail 'Hay metadata de tunel persistente pero falta config/credencial. No se sobrescribira automaticamente; revisa el directorio de Cloudflare.'
    }

    $cloudHome = Join-Path $env:USERPROFILE '.cloudflared'
    New-Item -ItemType Directory -Path $cloudHome -Force | Out-Null
    $certPath = Join-Path $cloudHome 'cert.pem'
    if (-not (Test-Path -LiteralPath $certPath -PathType Leaf)) {
        Step 'Se abrira el navegador para autenticar cloudflared con tu cuenta Cloudflare.'
        Step 'Elegí la zona/dominio que vas a usar para el hostname MCP.'
        & $cloudflared tunnel login
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $certPath -PathType Leaf)) {
            Fail 'No se completo cloudflared tunnel login o no se genero cert.pem.'
        }
    }

    $hostname = (Read-Host 'Escribe el hostname estable (ejemplo: mcp.tudominio.com)').Trim().ToLowerInvariant()
    if ($hostname.Length -gt 253 -or $hostname -notmatch '^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') {
        Fail 'Hostname invalido. Debe ser un subdominio DNS real dentro de tu zona Cloudflare.'
    }
    $tunnelName = (Read-Host 'Nombre del tunel [nodo-mcp]').Trim()
    if (-not $tunnelName) { $tunnelName = 'nodo-mcp' }
    if ($tunnelName -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$') { Fail 'Nombre de tunel invalido.' }

    Step "Creando tunel localmente administrado '$tunnelName'..."
    $createOutput = @(& $cloudflared tunnel create $tunnelName 2>&1)
    $createCode = $LASTEXITCODE
    $createText = ($createOutput | Out-String)
    if ($createCode -ne 0) { Write-Host $createText; Fail 'No se pudo crear el tunel. El nombre puede existir ya; usa otro nombre o revisa Cloudflare Zero Trust.' }
    $uuidMatch = [regex]::Match($createText, '(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b')
    if (-not $uuidMatch.Success) { Fail 'Cloudflared creo el tunel pero NODO no pudo detectar su UUID en la salida.' }
    $tunnelId = $uuidMatch.Value.ToLowerInvariant()
    $credentialsPath = Join-Path $cloudHome ($tunnelId + '.json')
    if (-not (Test-Path -LiteralPath $credentialsPath -PathType Leaf)) { Fail "No se encontro el archivo de credenciales esperado: $credentialsPath" }

    Step "Creando ruta DNS para $hostname..."
    $dnsOutput = @(& $cloudflared tunnel route dns $tunnelName $hostname 2>&1)
    if ($LASTEXITCODE -ne 0) {
        Write-Host ($dnsOutput | Out-String)
        Fail 'No se pudo crear el CNAME DNS. Verifica que el dominio pertenezca a la cuenta Cloudflare autenticada y que cert.pem tenga permisos.'
    }

    $credentialForward = $credentialsPath.Replace('\', '/')
    $yaml = @(
        "tunnel: $tunnelId",
        "credentials-file: '$credentialForward'",
        'no-autoupdate: true',
        'ingress:',
        '  - hostname: ' + $hostname,
        '    service: http://127.0.0.1:8766',
        '  - service: http_status:404',
        ''
    ) -join "`n"
    $yaml | Set-Content -LiteralPath $configPath -Encoding UTF8
    $state = [ordered]@{
        schema = 'nodo.cloudflare.stable-tunnel.v1'
        tunnel_name = $tunnelName
        tunnel_id = $tunnelId
        hostname = $hostname
        mcp_url = "https://$hostname/mcp"
        config_path = $configPath
        credentials_path = $credentialsPath
        created_at = (Get-Date).ToUniversalTime().ToString('o')
        note = 'Named locally-managed Cloudflare Tunnel; this hostname remains fixed until DNS/tunnel is changed.'
    }
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding UTF8

    Step 'Tunel persistente configurado y DNS registrado.'
    Write-Host ''
    Write-Host 'URL MCP ESTABLE PARA CLAUDE:' -ForegroundColor Green
    Write-Host "https://$hostname/mcp" -ForegroundColor Green
    Write-Host ''
    Write-Host 'IMPORTANTE: esta URL se conserva en los siguientes inicios. Guarda el conector de Claude una sola vez con esta URL.' -ForegroundColor Green
    Write-Host 'Mantene el archivo de credenciales de Cloudflare privado. NODO solo expone el gateway MCP en localhost:8766.' -ForegroundColor Yellow
    exit 0
}
catch {
    Write-Host ''
    Write-Host "[NODO Stable Tunnel] ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Documentacion oficial: https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/create-local-tunnel/' -ForegroundColor Yellow
    exit 1
}
