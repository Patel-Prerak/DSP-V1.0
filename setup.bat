@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Device Surveillance Platform (DSP) - Windows Setup

echo ========================================================================
echo   DEVICE SURVEILLANCE PLATFORM (DSP) - Environment Setup
echo ========================================================================
echo.

cd /d "%~dp0"

:: 1. Check Administrator privileges (recommended for Scapy/WinRM/netsh)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Not running as Administrator.
    echo        Basic dashboard and ML features will work, but live Scapy sniffing,
    echo        WinRM deployment, and netsh quarantine require an Admin terminal.
    echo.
)

:: 2. Locate Python 3
set "PY_CMD="
python --version >nul 2>&1
if %errorlevel% equ 0 (
    set "PY_CMD=python"
) else (
    py -3 --version >nul 2>&1
    if %errorlevel% equ 0 (
        set "PY_CMD=py -3"
    )
)

if "%PY_CMD%"=="" (
    echo [ERROR] Python 3 is not installed or not on PATH.
    echo         Download Python 3.10+ from https://www.python.org/downloads/
    echo         Make sure to check "Add Python to PATH" during installation.
    pause
    exit /b 1
)

for /f "tokens=*" %%v in ('%PY_CMD% --version 2^>^&1') do set "PY_VER=%%v"
echo [OK] Found %PY_VER%

:: 3. Create virtual environment (.venv) if missing
if not exist ".venv\Scripts\python.exe" (
    echo [..] Creating Python virtual environment in .venv ...
    %PY_CMD% -m venv .venv
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo [OK] Virtual environment created.
) else (
    echo [OK] Virtual environment .venv already exists.
)

set "VENV_PY=.venv\Scripts\python.exe"

:: 4. Upgrade pip and install dependencies
echo.
echo [..] Upgrading pip and installing dependencies from requirements.txt ...
"%VENV_PY%" -m pip install --upgrade pip -q
"%VENV_PY%" -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo [ERROR] Dependency installation failed. Check your internet connection or Python version.
    pause
    exit /b 1
)
echo [OK] All Python dependencies installed.

:: 5. Ensure runtime directories exist
echo.
echo [..] Verifying required directories...
for %%D in ("data" "data\captures" "data\datasets" "data\deploy_staging" "models" "logs") do (
    if not exist "%%~D" mkdir "%%~D"
)
echo [OK] Directories ready.

:: 6. Create default .env if missing
if not exist ".env" (
    echo [..] Creating default .env configuration...
    (
        echo HOST=0.0.0.0
        echo PORT=8000
        echo ENFORCEMENT_DRY_RUN=true
        echo GEMINI_API_KEY=
        echo GEMINI_MODEL=gemini-2.0-flash
    ) > .env
    echo [OK] Created default .env ^(edit GEMINI_API_KEY if cloud XAI is desired^).
) else (
    echo [OK] Existing .env configuration preserved.
)

:: 7. Check Npcap for Windows Scapy packet capture
echo.
if exist "%SystemRoot%\System32\Npcap" (
    echo [OK] Npcap driver detected ^(live Scapy ARP/packet capture ready^).
) else (
    echo [WARN] Npcap not detected in %SystemRoot%\System32\Npcap.
    echo        Live packet sniffing and Scapy ARP require Npcap on Windows.
    echo        Download from: https://npcap.com/#download
    echo        ^(Enable "Install Npcap in WinPcap API-compatible Mode"^)
)

:: 8. Check ML model bundle
echo.
if exist "models\dsp_ml_bundle.joblib" (
    echo [OK] Pre-trained ML bundle found: models\dsp_ml_bundle.joblib
) else (
    echo [WARN] models\dsp_ml_bundle.joblib not found.
    if exist "data\datasets\UNSW_NB15_training-set.csv" (
        echo [..] UNSW-NB15 dataset detected. Training ML bundle now...
        "%VENV_PY%" -m backend.ml.train_and_evaluate
        if %errorlevel% neq 0 (
            echo [WARN] Model training exited with an error. You can retry later with:
            echo        .venv\Scripts\python.exe -m backend.ml.train_and_evaluate
        ) else (
            echo [OK] ML bundle trained and saved to models\dsp_ml_bundle.joblib.
        )
    ) else (
        echo [INFO] Place UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv
        echo        in data\datasets\ and run:
        echo        .venv\Scripts\python.exe -m backend.ml.train_and_evaluate
    )
)

:: 9. Verify core imports
echo.
echo [..] Verifying installed Python packages...
"%VENV_PY%" -c "import fastapi, uvicorn, pydantic, websockets, multipart, scapy, sklearn, numpy, pandas, joblib, psutil, requests, dotenv; print('[OK] Core Python imports verified successfully.')"
if %errorlevel% neq 0 (
    echo [ERROR] One or more required Python packages failed to import.
    pause
    exit /b 1
)

echo.
echo ========================================================================
echo   Setup Complete!
echo   To run DSP manually later:  .venv\Scripts\python.exe run.py
echo   Dashboard URL:              http://127.0.0.1:8000
echo ========================================================================
echo.

choice /C YN /N /M "Start Device Surveillance Platform (DSP) now? [Y/N]: "
if %errorlevel% equ 1 (
    "%VENV_PY%" run.py
)

endlocal
