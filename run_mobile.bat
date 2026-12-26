@echo off
setlocal
cd /d "%~dp0"
echo.
echo  NODO EDGE - ACCESO MOVIL POR RED LOCAL
echo =======================================
echo Este modo permite que un celular en la MISMA Wi-Fi abra el panel de NODO.
echo No lo uses en Wi-Fi publica ni configures reenvio de puertos hacia Internet.
echo Protege el archivo %LOCALAPPDATA%\NODO Edge\data\admin.token y no compartas el token.
echo.
choice /C SN /N /M "Iniciar NODO en la red local? [S/N]: "
if errorlevel 2 exit /b 0
where py >nul 2>nul
if not errorlevel 1 (
  py nodo_bootstrap.py --host 0.0.0.0 --port 8765
  goto :done
)
where python >nul 2>nul
if not errorlevel 1 (
  python nodo_bootstrap.py --host 0.0.0.0 --port 8765
  goto :done
)
echo ERROR: No se encontro Python 3.7+ para iniciar el asistente.
pause
exit /b 1
:done
if errorlevel 1 pause
exit /b %errorlevel%
