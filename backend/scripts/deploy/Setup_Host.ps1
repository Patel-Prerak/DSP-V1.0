# ==============================================================================
# Setup_Host.ps1
# Host / Controller Machine Setup Script for DSP WinRM Remote Deployment
# Run in PowerShell as Administrator on the Host / Admin PC
# ==============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string]$SharePath = "",

    [Parameter(Mandatory=$false)]
    [string]$AdminUser = "deployadmin",

    [Parameter(Mandatory=$false)]
    [string]$AdminPassword = "Deploy@1234",

    [Parameter(Mandatory=$false)]
    [switch]$NoPause
)

# Auto-elevate to Administrator if not already elevated
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[*] Requesting Administrator privileges..." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($SharePath) { $argList += " -SharePath `"$SharePath`"" }
    if ($NoPause) { $argList += " -NoPause" }
    Start-Process powershell.exe -ArgumentList $argList -Verb RunAs
    exit
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "     CENTRALIZED REMOTE DEPLOYMENT - HOST SETUP WIZARD    " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Configuring this workstation as the Central Deployment Orchestrator..." -ForegroundColor Gray
Write-Host ""

# 1. Determine DeployShare Root Directory (D:\DeployShare or C:\DeployShare)
Write-Host "[1/7] Determining Deployment Hub Storage Location..." -ForegroundColor Yellow
if (-not $SharePath) {
    $SharePath = if (Test-Path "D:\") { "D:\DeployShare" } else { "C:\DeployShare" }
}
Write-Host "   [+] Using Deployment Hub: $SharePath" -ForegroundColor Green

$subDirs = @(
    $SharePath,
    "$SharePath\Software",
    "$SharePath\VMs",
    "$SharePath\Logs",
    "$SharePath\Manifests",
    "$SharePath\Scripts",
    "$SharePath\Clients"
)
foreach ($d in $subDirs) {
    if (-not (Test-Path $d)) {
        New-Item -Path $d -ItemType Directory -Force | Out-Null
    }
}
Write-Host "   [+] Hub directory structure verified at: $SharePath" -ForegroundColor Green

# 2. Configure Optional Read/Registration SMB Share (DeployShare) for Client Onboarding
Write-Host "[2/7] Configuring Client Registration Share (DeployShare)..." -ForegroundColor Yellow
try {
    $existingShare = Get-SmbShare -Name "DeployShare" -ErrorAction SilentlyContinue
    if (-not $existingShare) {
        New-SmbShare -Name "DeployShare" -Path $SharePath -FullAccess "Administrators" -ReadAccess "Everyone" -Description "Centralized Remote Deployment Repository" -ErrorAction Stop | Out-Null
        Write-Host "   [+] Created Share: \\$env:COMPUTERNAME\DeployShare" -ForegroundColor Green
    } else {
        Write-Host "   [*] Share 'DeployShare' already active -> $($existingShare.Path)" -ForegroundColor Gray
    }
    icacls.exe "$SharePath\Clients" /grant "Everyone:(OI)(CI)M" /T /Q 2>$null | Out-Null
} catch {
    Write-Host "   [!] Note on Share creation: $_" -ForegroundColor Yellow
}

# 3. Configure Dedicated Deployment Administrator Account
Write-Host "[3/7] Verifying Deployment Admin Account ($AdminUser)..." -ForegroundColor Yellow
$userAccount = Get-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue
$secPassword = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
if (-not $userAccount) {
    New-LocalUser -Name $AdminUser -Password $secPassword -FullName "Remote Deployment Administrator" -Description "Service account for centralized WinRM software orchestration" -PasswordNeverExpires -ErrorAction Stop | Out-Null
    Write-Host "   [+] Created local user: $AdminUser" -ForegroundColor Green
} else {
    Set-LocalUser -Name $AdminUser -Password $secPassword -PasswordNeverExpires $true -AccountNeverExpires $true -ErrorAction SilentlyContinue
    Enable-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue
    Write-Host "   [*] Local user '$AdminUser' already exists. Synchronized & enabled." -ForegroundColor Gray
}

try {
    Add-LocalGroupMember -Group "Administrators" -Member $AdminUser -ErrorAction SilentlyContinue
    Write-Host "   [+] Verified '$AdminUser' in local Administrators group." -ForegroundColor Green
} catch {
    net localgroup administrators $AdminUser /add 2>$null | Out-Null
}

# 4. Configure WinRM Client & Remote Shell Protocol
Write-Host "[4/7] Configuring WinRM Client for Outbound Orchestration..." -ForegroundColor Yellow
try {
    Set-Service -Name WinRM -StartupType Automatic
    Start-Service -Name WinRM -ErrorAction SilentlyContinue

    Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force | Out-Null
    winrm set winrm/config/client/auth '@{Basic="true";Negotiate="true"}' 2>$null | Out-Null
    winrm set winrm/config/client '@{AllowUnencrypted="true"}' 2>$null | Out-Null

    Restart-Service -Name WinRM -Force
    Write-Host "   [+] WinRM Client configured: TrustedHosts='*', Basic/Negotiate enabled." -ForegroundColor Green
} catch {
    Write-Host "   [!] Warning during WinRM client configuration: $_" -ForegroundColor Yellow
}

# 5. Open Host Firewall for WinRM, ICMP Ping & DSP Web Dashboard
Write-Host "[5/7] Configuring Windows Firewall Rules on Host..." -ForegroundColor Yellow
try {
    netsh advfirewall firewall set rule group="Windows Remote Management" new enable=yes 2>$null | Out-Null
    netsh advfirewall firewall add rule name="Allow-WinRM-HTTP-5985" dir=in action=allow protocol=TCP localport=5985 profile=any 2>$null | Out-Null
    netsh advfirewall firewall set rule name="File and Printer Sharing (Echo Request - ICMPv4-In)" new enable=yes 2>$null | Out-Null
    netsh advfirewall firewall add rule name="Allow-ICMPv4-Echo-Ping" dir=in action=allow protocol=icmpv4:8,any profile=any 2>$null | Out-Null
    netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=yes 2>$null | Out-Null
    netsh advfirewall firewall add rule name="Allow-DSP-Web-8000" dir=in action=allow protocol=TCP localport=8000 profile=any 2>$null | Out-Null
    Write-Host "   [+] Firewall rules enabled for WinRM (5985), Ping, File Sharing, and DSP (8000)." -ForegroundColor Green
} catch {
    Write-Host "   [!] Warning setting firewall rules: $_" -ForegroundColor Yellow
}

# 6. Verify Deployment Files and Initialize Targets / Manifest
Write-Host "[6/7] Initializing Manifest and Target Configurations..." -ForegroundColor Yellow
$manifestFile = "$SharePath\manifest.json"
if (-not (Test-Path $manifestFile)) {
    $defaultManifest = @"
{
  "Version": "1.0",
  "Description": "Central Deployment Manifest",
  "SoftwarePackages": [],
  "VirtualMachines": []
}
"@
    Set-Content -Path $manifestFile -Value $defaultManifest -Force
    Write-Host "   [+] Created default manifest: $manifestFile" -ForegroundColor Green
}

$targetsFile = "$SharePath\targets.json"
if (-not (Test-Path $targetsFile)) {
    $hostIps = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*"
    } | Select-Object -ExpandProperty IPAddress
    $primaryIp = if ($hostIps) { $hostIps[0] } else { "127.0.0.1" }

    $defaultTargets = @"
{
    "ShareServer": "$primaryIp",
    "ShareName": "DeployShare",
    "Targets": []
}
"@
    Set-Content -Path $targetsFile -Value $defaultTargets -Force
    Write-Host "   [+] Created default targets definition: $targetsFile" -ForegroundColor Green
}

# 7. Create Desktop Launcher (.bat)
Write-Host "[7/7] Verifying Desktop Launcher Batch File..." -ForegroundColor Yellow
$desktopDir = [Environment]::GetFolderPath("Desktop")
$launcherContent = @"
@echo off
title Remote Deployment Control Center
cd /d "$SharePath"

:: Start background HTTP streaming server if present
powershell.exe -NoProfile -Command "if ((Test-Path \"$SharePath\http_server.js\") -and -not (Get-CimInstance Win32_Process -Filter \"CommandLine LIKE '%%http_server.js%%'\")) { Start-Process node.exe -ArgumentList '\"$SharePath\http_server.js\"' -WindowStyle Hidden }" 2>nul

:: Launch the WPF GUI Control Center if present
if exist "$SharePath\Deploy-GUI.ps1" (
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "$SharePath\Deploy-GUI.ps1"
) else (
    echo [!] Deploy-GUI.ps1 not found in $SharePath. Use DSP Web Console at http://127.0.0.1:8000
    pause
)
"@

$launcherPath = "$desktopDir\Launch Remote Deployer.bat"
Set-Content -Path $launcherPath -Value $launcherContent -Force
Write-Host "   [+] Desktop launcher ready: '$launcherPath'" -ForegroundColor Green

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "          HOST ORCHESTRATOR SETUP COMPLETED!             " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green

if (-not $NoPause) {
    Write-Host "Press any key to exit..." -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}
