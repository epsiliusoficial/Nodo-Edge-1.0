@echo off
setlocal
cd /d "%~dp0"
echo.
echo  NODO EDGE - LOCAL AI INFRASTRUCTURE
echo =====================================
where py >nul 2>nul
if not errorlevel 1 (
  py nodo_bootstrap.py
  goto :done
)
where python >nul 2>nul
if not errorlevel 1 (
  python nodo_bootstrap.py
  goto :done
)
echo ERROR: No se encontro Python. Instala Python 3.7+ para iniciar el asistente.
echo El asistente buscara automaticamente Python 3.11+ para ejecutar NODO.
pause
exit /b 1
:done
if errorlevel 1 pause
exit /b %errorlevel%
