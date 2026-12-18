@echo off
title Remote Deployment Control Center
cd /d "D:\DeployShare"

:: Start background HTTP streaming server if present
powershell.exe -NoProfile -Command "if ((Test-Path 'D:\DeployShare\http_server.js') -and -not (Get-CimInstance Win32_Process -Filter \"CommandLine LIKE '%%http_server.js%%'\")) { Start-Process node.exe -ArgumentList '\"D:\DeployShare\http_server.js\"' -WindowStyle Hidden }" 2>nul

:: Launch the Modern WPF GUI Control Center if present
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "D:\DeployShare\Deploy-GUI.ps1"
