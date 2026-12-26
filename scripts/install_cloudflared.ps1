# Instala cloudflared para el usuario actual, sin privilegios de administrador.
# Descarga solamente desde el repositorio oficial y verifica SHA-256 publicado
# en el cuerpo de la release oficial antes de instalar el ejecutable.
[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'NODO\bin')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$temp = $null
$candidateExe = $null
$staged = $null
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Step([string]$Message) {
    Write-Host "[NODO cloudflared] $Message" -ForegroundColor Cyan
}

try {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'Windows no definio LOCALAPPDATA para el usuario actual.'
    }

    $is64Bit = [Environment]::Is64BitOperatingSystem
    if ($is64Bit) {
        # Cloudflare publica el binario Windows amd64; Windows ARM64 puede
        # ejecutarlo mediante la capa de emulacion x64 de Windows 11.
        $assetName = 'cloudflared-windows-amd64.exe'
    }
    else {
        $assetName = 'cloudflared-windows-386.exe'
    }

    $target = Join-Path $InstallDirectory 'cloudflared.exe'
    $temp = Join-Path $env:TEMP ("nodo-cloudflared-{0}.download" -f [Guid]::NewGuid().ToString('N'))

    if (Test-Path -LiteralPath $target -PathType Leaf) {
        Write-Step 'Hay una copia local; comprobando que se pueda ejecutar...'
        $existingVersion = & $target --version 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Step ("Ya esta instalado: {0}" -f (($existingVersion | Out-String).Trim()))
            exit 0
        }
        Write-Step 'La copia local no funciona; se descargara una copia verificada.'
        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
    }

    Write-Step 'Consultando la ultima version estable del repositorio oficial de Cloudflare...'
    $headers = @{
        'User-Agent' = 'NODO-Edge-cloudflared-bootstrap/1.0'
        'Accept' = 'application/vnd.github+json'
    }
    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/cloudflare/cloudflared/releases/latest' -Headers $headers -Method Get -TimeoutSec 30

    if (-not $release -or $release.draft -or $release.prerelease) {
        throw 'GitHub no devolvio una release estable verificable de cloudflared.'
    }

    $asset = @($release.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1)
    if ($asset.Count -ne 1) {
        throw ("La release {0} no contiene el ejecutable esperado {1}." -f $release.tag_name, $assetName)
    }

    $downloadUri = [Uri]$asset[0].browser_download_url
    if ($downloadUri.Scheme -ne 'https' -or $downloadUri.Host -ne 'github.com' -or
        $downloadUri.AbsolutePath -notmatch '^/cloudflare/cloudflared/releases/download/') {
        throw 'La URL del ejecutable no pertenece a una descarga oficial de cloudflare/cloudflared.'
    }

    $checksumPattern = [regex]::Escape($assetName) + ':\s*([a-fA-F0-9]{64})'
    $checksumMatch = [regex]::Match([string]$release.body, $checksumPattern)
    if (-not $checksumMatch.Success) {
        throw 'La release no publica un SHA-256 verificable para el ejecutable Windows; se cancelo la instalacion.'
    }
    $expectedHash = $checksumMatch.Groups[1].Value.ToUpperInvariant()

    Write-Step ("Descargando {0} ({1})..." -f $assetName, $release.tag_name)
    Invoke-WebRequest -Uri $downloadUri.AbsoluteUri -OutFile $temp -Headers @{ 'User-Agent' = 'NODO-Edge-cloudflared-bootstrap/1.0' } -UseBasicParsing -TimeoutSec 180

    if (-not (Test-Path -LiteralPath $temp -PathType Leaf)) {
        throw 'La descarga no creo el archivo esperado.'
    }
    $downloadInfo = Get-Item -LiteralPath $temp
    if ($downloadInfo.Length -lt 5MB) {
        throw ("La descarga parece incompleta o no es un ejecutable ({0} bytes)." -f $downloadInfo.Length)
    }

    $actualHash = (Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actualHash -ne $expectedHash) {
        throw ("SHA-256 no coincide. Esperado: {0}; obtenido: {1}. No se instalara el archivo." -f $expectedHash, $actualHash)
    }
    Write-Step 'SHA-256 verificado contra la release oficial.'

    # IMPORTANTE: Windows/PowerShell intenta abrir con la app asociada los
    # archivos con extensiones desconocidas. Nunca ejecutar el temporal .download.
    # Copiarlo a un nombre .exe real ANTES de invocarlo evita el dialogo
    # «¿Con que desea abrir este archivo?» de Windows.
    $candidateExe = Join-Path $env:TEMP ("nodo-cloudflared-{0}.exe" -f [Guid]::NewGuid().ToString('N'))
    Copy-Item -LiteralPath $temp -Destination $candidateExe -Force
    $candidateHash = (Get-FileHash -LiteralPath $candidateExe -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($candidateHash -ne $expectedHash) {
        throw 'La copia ejecutable temporal no supero la verificacion SHA-256; se cancelo la instalacion.'
    }

    Write-Step 'Validando el ejecutable temporal con extension .exe...'
    $versionOutput = & $candidateExe --version 2>&1
    $versionExitCode = $LASTEXITCODE
    if ($versionExitCode -ne 0) {
        $versionDetail = ($versionOutput | Out-String).Trim()
        throw ("El ejecutable verificado termino con codigo {0}. {1}" -f $versionExitCode, $versionDetail)
    }

    New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
    $staged = Join-Path $InstallDirectory 'cloudflared.installing.exe'
    Copy-Item -LiteralPath $candidateExe -Destination $staged -Force
    $stagedHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($stagedHash -ne $expectedHash) {
        throw 'La copia local no supero la verificacion SHA-256; se cancelo la instalacion.'
    }
    Move-Item -LiteralPath $staged -Destination $target -Force
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $candidateExe -Force -ErrorAction SilentlyContinue
    $candidateExe = $null

    Write-Step ("Instalacion completada: {0}" -f $target)
    Write-Step (($versionOutput | Out-String).Trim())
    exit 0
}
catch {
    Write-Host ''
    Write-Host '[NODO cloudflared] ERROR: no se pudo instalar cloudflared automaticamente.' -ForegroundColor Red
    Write-Host ("Detalle: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    Write-Host 'Comprueba tu conexion a Internet, el acceso a api.github.com y github.com, y que el antivirus no haya bloqueado la descarga.' -ForegroundColor Yellow
    Write-Host 'Descarga manual oficial: https://developers.cloudflare.com/tunnel/downloads/' -ForegroundColor Yellow
    Write-Host 'No se instalo ningun archivo cuyo SHA-256 no coincidiera.' -ForegroundColor Yellow
    if ($temp -and (Test-Path -LiteralPath $temp)) {
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    }
    if ($candidateExe -and (Test-Path -LiteralPath $candidateExe)) {
        Remove-Item -LiteralPath $candidateExe -Force -ErrorAction SilentlyContinue
    }
    if ($staged -and (Test-Path -LiteralPath $staged)) {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    }
    exit 1
}
