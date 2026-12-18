@echo off
title Setup Client Workstation for WinRM Remote Deployment
cd /d "%~dp0"

set "DSP_HOST=127.0.0.1"
set "DSP_PORT=8000"

:: Check for Administrator permissions
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] Administrator privileges required. Requesting elevation...
    powershell.exe -NoProfile -Command "Start-Process cmd.exe -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo Starting 1-Click Client Workstation Configuration...
echo ==========================================================

set "CLIENT_PS=%~dp0Setup_Client.ps1"
if not exist "%CLIENT_PS%" (
    echo [*] Fetching Setup_Client.ps1 from DSP Host %DSP_HOST%:%DSP_PORT%...
    set "CLIENT_PS=%TEMP%\DSP_Setup_Client.ps1"
    powershell.exe -NoProfile -Command "Invoke-WebRequest -Uri 'http://%DSP_HOST%:%DSP_PORT%/api/lan/onboarding/download/Setup_Client.ps1' -OutFile '%CLIENT_PS%' -UseBasicParsing"
)

if not exist "%CLIENT_PS%" (
    echo [ERROR] Could not locate or download Setup_Client.ps1.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CLIENT_PS%"
echo.
pause
