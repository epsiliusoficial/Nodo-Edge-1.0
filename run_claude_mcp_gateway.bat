@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo.
echo  NODO EDGE - REMOTE MCP GATEWAY (CLAUDE / MCP CLIENTS)
echo =======================================================
call "%~dp0scripts\resolve_nodo_runtime.bat"
if errorlevel 1 (
  echo ERROR: No se encontro el runtime privado de NODO.
  echo Ejecuta run_windows.bat y espera a que aparezca Application startup complete.
  pause
  exit /b 1
)
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/health -TimeoutSec 3; if ($r.StatusCode -ne 200) { exit 1 } } catch { exit 1 }" >nul 2>nul
if errorlevel 1 (
  echo ERROR: NODO no responde en http://127.0.0.1:8765.
  echo Primero inicia NODO con run_windows.bat y verifica el panel.
  pause
  exit /b 1
)

rem Reuse cloudflared from PATH or NODO's verified per-user installation.
set "CLOUDFLARED_EXE="
for /f "delims=" %%I in ('where cloudflared 2^>nul') do if not defined CLOUDFLARED_EXE set "CLOUDFLARED_EXE=%%I"
if not defined CLOUDFLARED_EXE if defined LOCALAPPDATA if exist "%LOCALAPPDATA%\NODO\bin\cloudflared.exe" set "CLOUDFLARED_EXE=%LOCALAPPDATA%\NODO\bin\cloudflared.exe"
if defined CLOUDFLARED_EXE (
  "%CLOUDFLARED_EXE%" --version >nul 2>nul
  if errorlevel 1 set "CLOUDFLARED_EXE="
)
if not defined CLOUDFLARED_EXE (
  echo cloudflared no esta instalado. NODO lo instalara automaticamente.
  powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install_cloudflared.ps1"
  if errorlevel 1 (
    echo ERROR: La instalacion automatica de cloudflared fallo.
    pause
    exit /b 1
  )
  set "CLOUDFLARED_EXE=%LOCALAPPDATA%\NODO\bin\cloudflared.exe"
)
if not exist "%CLOUDFLARED_EXE%" (
  echo ERROR: No se encontro cloudflared.exe despues de instalarlo.
  pause
  exit /b 1
)
"%CLOUDFLARED_EXE%" --version
if errorlevel 1 (
  echo ERROR: cloudflared esta presente pero no puede ejecutarse.
  pause
  exit /b 1
)

set "PYTHONPATH=%CD%\src"
set "NODO_MCP_GATEWAY_HOST=127.0.0.1"
set "NODO_MCP_GATEWAY_PORT=8766"
set "NODO_MCP_GATEWAY_UPSTREAM=http://127.0.0.1:8765/mcp"
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8766/health -TimeoutSec 1; if ($r.StatusCode -eq 200) { exit 0 } } catch { exit 1 }" >nul 2>nul
if errorlevel 1 (
  start "NODO Remote MCP Gateway - SOLO /mcp" cmd /k call "%~dp0run_remote_mcp_gateway_local.bat"
)
powershell -NoProfile -Command "$ok=$false; 1..30 | ForEach-Object { if (-not $ok) { try { $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8766/health -TimeoutSec 1; if ($r.StatusCode -eq 200) { $ok=$true } } catch {}; if (-not $ok) { Start-Sleep -Milliseconds 500 } } }; if (-not $ok) { exit 1 }" >nul 2>nul
if errorlevel 1 (
  echo ERROR: El gateway MCP local no inicio correctamente en 127.0.0.1:8766.
  echo Revisa la ventana NODO Remote MCP Gateway.
  pause
  exit /b 1
)

set "NODO_CF_STATE=%LOCALAPPDATA%\NODO\cloudflare\stable-tunnel.json"
set "NODO_CF_CONFIG=%LOCALAPPDATA%\NODO\cloudflare\config.yml"
if exist "%NODO_CF_STATE%" (
  if not exist "%NODO_CF_CONFIG%" (
    echo ERROR: Se encontro stable-tunnel.json pero falta config.yml.
    echo No se iniciara un Quick Tunnel nuevo para evitar cambiar la URL de Claude.
    echo Revisa %NODO_CF_CONFIG% y ejecuta el asistente de configuracion.
    pause
    exit /b 1
  )
  goto stable_tunnel
)

echo.
echo MODO QUICK TUNNEL TEMPORAL
 echo La URL trycloudflare cambiara cuando reinicies. Para conservar Claude conectado:
echo ejecuta setup_claude_mcp_stable_tunnel.bat UNA SOLA VEZ.
echo Requiere cuenta Cloudflare y dominio administrado en Cloudflare.
echo.
echo Iniciando Quick Tunnel temporal; copia la URL y agrega /mcp.
echo.
"%CLOUDFLARED_EXE%" tunnel --url http://127.0.0.1:8766
exit /b %errorlevel%

:stable_tunnel
set "NODO_CF_META="
for /f "usebackq delims=" %%M in (`powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\read_stable_tunnel.ps1"`) do set "NODO_CF_META=%%M"
if not defined NODO_CF_META (
  echo ERROR: Existe metadata del tunel estable, pero falta hostname, UUID o credencial.
  echo Ejecuta setup_claude_mcp_stable_tunnel.bat o revisa %NODO_CF_STATE%.
  pause
  exit /b 1
)
for /f "tokens=1,2 delims=|" %%A in ("%NODO_CF_META%") do (
  set "NODO_CF_HOST=%%A"
  set "NODO_CF_ID=%%B"
)
echo.
echo MODO TUNEL ESTABLE ACTIVADO
 echo URL MCP fija: https://%NODO_CF_HOST%/mcp
echo No cambies ni elimines el conector de Claude: esta URL se reutilizara en cada inicio.
echo.
"%CLOUDFLARED_EXE%" tunnel --config "%NODO_CF_CONFIG%" run "%NODO_CF_ID%"
