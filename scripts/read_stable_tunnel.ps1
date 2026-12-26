$ErrorActionPreference = 'Stop'
$statePath = Join-Path $env:LOCALAPPDATA 'NODO\cloudflare\stable-tunnel.json'
$configPath = Join-Path $env:LOCALAPPDATA 'NODO\cloudflare\config.yml'
if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { exit 2 }
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { exit 3 }
try { $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json } catch { exit 4 }
if (-not $state.hostname -or -not $state.tunnel_id -or -not $state.credentials_path) { exit 5 }
if (-not (Test-Path -LiteralPath $state.credentials_path -PathType Leaf)) { exit 6 }
if ($state.hostname -notmatch '^[a-z0-9.-]+$' -or $state.tunnel_id -notmatch '^[0-9a-f-]{36}$') { exit 7 }
Write-Output ($state.hostname + '|' + $state.tunnel_id)
