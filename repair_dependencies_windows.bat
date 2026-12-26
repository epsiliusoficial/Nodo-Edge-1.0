@echo off
setlocal
cd /d "%~dp0"
echo Este proceso elimina solo el entorno virtual .venv y lo recrea. No borra proyectos ni datos de NODO.
where py >nul 2>nul
if errorlevel 1 (
  echo ERROR: instala Python 3.11 o superior con el launcher py.
  pause
  exit /b 1
)
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
if errorlevel 1 (
  echo ERROR: el Python seleccionado es anterior a 3.11.
  pause
  exit /b 1
)
if exist ".venv" rmdir /s /q ".venv"
py -3 -m venv .venv
if errorlevel 1 goto :error
.venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 goto :error
.venv\Scripts\python.exe -m pip install --upgrade -r requirements.txt
if errorlevel 1 goto :error
.venv\Scripts\python.exe -m pip check
if errorlevel 1 goto :error
echo.
echo Entorno limpio y dependencias verificadas. Ahora ejecuta run_windows.bat.
pause
exit /b 0
:error
echo.
echo No se pudo preparar el entorno. Revisa la conexion a PyPI y los errores anteriores.
pause
exit /b 1
