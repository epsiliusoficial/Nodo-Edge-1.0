@echo off
rem Resolve NODO's private Python runtime using the same bootstrap as run_windows.bat.
set "NODO_RUNTIME_PY="
where py >nul 2>nul
if not errorlevel 1 (
  for /f "usebackq delims=" %%P in (`py -3 "%~dp0nodo_bootstrap.py" --print-runtime 2^>nul`) do set "NODO_RUNTIME_PY=%%P"
) else (
  where python >nul 2>nul
  if not errorlevel 1 (
    for /f "usebackq delims=" %%P in (`python "%~dp0nodo_bootstrap.py" --print-runtime 2^>nul`) do set "NODO_RUNTIME_PY=%%P"
  )
)
if not defined NODO_RUNTIME_PY exit /b 1
if not exist "%NODO_RUNTIME_PY%" exit /b 1
"%NODO_RUNTIME_PY%" -c "import sys; assert sys.version_info >= (3,11); print(sys.version_info[:3])" >nul 2>nul
if errorlevel 1 exit /b 1
exit /b 0
