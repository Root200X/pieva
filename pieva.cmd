@echo off
REM PieVa launcher for Windows - runs pieva.ps1 even when script execution is restricted
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0pieva.ps1" %*
