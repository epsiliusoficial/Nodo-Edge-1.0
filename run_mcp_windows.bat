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
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/health -TimeoutSec 3; if ($r.StatusCode -ne 200) { exit 1 } } catch { exit 1 }" >nul 2>nul
if errorlevel 1 (
  echo ERROR: NODO no responde en http://127.0.0.1:8765. Ejecuta run_windows.bat.
  pause
  exit /b 1
)
if not defined NODO_MCP_API_TOKEN (
  echo ERROR: Falta NODO_MCP_API_TOKEN.
  echo Crea una credencial con scopes minimos en Panel ^> Accesos IA.
  echo Configurala en el entorno antes de iniciar este servidor MCP.
  echo No se utilizara el token administrador automaticamente.
  pause
  exit /b 1
)
"%NODO_RUNTIME_PY%" -m nodo_edge.mcp_server
exit /b %errorlevel%
