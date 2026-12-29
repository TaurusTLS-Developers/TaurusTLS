@echo off
setlocal

where pwsh >nul 2>&1
if not errorlevel 1 goto run_pwsh

where powershell >nul 2>&1
if not errorlevel 1 goto run_powershell

echo Error: Neither pwsh nor powershell was found on PATH. 1>&2
exit /b 1

:run_pwsh
pwsh -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0regenerate-packages.ps1" %*
exit /b %ERRORLEVEL%

:run_powershell
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0regenerate-packages.ps1" %*
exit /b %ERRORLEVEL%
