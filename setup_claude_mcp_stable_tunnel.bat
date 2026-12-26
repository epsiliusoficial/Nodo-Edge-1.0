@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo.
echo  NODO EDGE - CONFIGURACION MCP ESTABLE PARA CLAUDE
 echo ===================================================
echo Este asistente configura UNA URL HTTPS fija para tu conector MCP.
echo Requisitos: cuenta Cloudflare y un dominio/zona administrado por Cloudflare.
echo Solo se publica el gateway MCP aislado en 127.0.0.1:8766.
echo.
if not exist "%~dp0scripts\setup_cloudflare_named_tunnel.ps1" (
  echo ERROR: Falta scripts\setup_cloudflare_named_tunnel.ps1.
  pause
  exit /b 1
)
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_cloudflare_named_tunnel.ps1"
if errorlevel 1 (
  echo.
  echo No se completo la configuracion del tunel estable.
  pause
  exit /b 1
)
echo.
echo Configuracion terminada. A partir de ahora ejecuta run_claude_mcp_gateway.bat.
echo La URL MCP guardada no cambiara entre reinicios del gateway.
pause
