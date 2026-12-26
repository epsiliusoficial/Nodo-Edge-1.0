@echo off
setlocal EnableExtensions
cd /d "%~dp0"
call "%~dp0scripts\resolve_nodo_runtime.bat"
if errorlevel 1 (
  echo ERROR: No se encontro el runtime privado de NODO. Ejecuta run_windows.bat primero.
  pause
  exit /b 1
)
set "PYTHONPATH=%CD%\src"
set "NODO_API_URL=http://127.0.0.1:8765"
set "NODO_MCP_GATEWAY_HOST=127.0.0.1"
set "NODO_MCP_GATEWAY_PORT=8766"
set "NODO_MCP_GATEWAY_UPSTREAM=http://127.0.0.1:8765/mcp"
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/health -TimeoutSec 3; if ($r.StatusCode -ne 200) { exit 1 } } catch { exit 1 }" >nul 2>nul
if errorlevel 1 (
  echo ERROR: NODO no responde en http://127.0.0.1:8765.
  echo Ejecuta run_windows.bat y espera Application startup complete.
  pause
  exit /b 1
)
"%NODO_RUNTIME_PY%" -m nodo_edge.remote_gateway
exit /b %errorlevel%
