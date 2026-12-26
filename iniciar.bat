@echo off
setlocal
call "%~dp0run_windows.bat" %*
exit /b %errorlevel%
