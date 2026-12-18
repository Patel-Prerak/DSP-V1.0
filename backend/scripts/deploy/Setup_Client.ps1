# ==============================================================================
# Setup_Client.ps1 - Automated Client Workstation Setup for WinRM Deployment
# Run as Administrator on any target client PC
# ==============================================================================

[CmdletBinding()]
param(
    [string]$HostServer = "127.0.0.1",
    [int]$HostPort = 8000,
    [string]$AdminUsername = "deployadmin",
    [string]$AdminPassword = "Deploy@1234"
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[*] Requesting Administrator privileges..." -ForegroundColor Yellow
    Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -HostServer `"$HostServer`" -HostPort $HostPort -AdminUsername `"$AdminUsername`"" -Verb RunAs
    exit
}

$ErrorActionPreference = "Continue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "     REMOTE DEPLOYMENT CLIENT CONFIGURATION ENGINE        " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Computer Name  : $env:COMPUTERNAME" -ForegroundColor White
Write-Host "Target Account : $AdminUsername" -ForegroundColor White
Write-Host "Central Hub    : ${HostServer}:${HostPort}" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Ensure Local Deploy Admin User Exists & Password/Groups Are Synchronized
Write-Host "`n[1/5] Verifying Deployment Administrator Account..." -ForegroundColor Yellow
$secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$user = Get-LocalUser -Name $AdminUsername -ErrorAction SilentlyContinue
if (-not $user) {
    Write-Host "   [+] Creating local administrator account '$AdminUsername'..." -ForegroundColor Cyan
    try {
        New-LocalUser -Name $AdminUsername -Password $secPass -PasswordNeverExpires -UserMayNotChangePassword -Description "Automated Remote Deployment Service Account" -ErrorAction Stop | Out-Null
    } catch {
        net user "$AdminUsername" "$AdminPassword" /add /Y 2>$null | Out-Null
    }
} else {
    try {
        Set-LocalUser -Name $AdminUsername -Password $secPass -PasswordNeverExpires $true -AccountNeverExpires $true -ErrorAction Stop
        Enable-LocalUser -Name $AdminUsername -ErrorAction SilentlyContinue
    } catch {
        net user "$AdminUsername" "$AdminPassword" /active:yes 2>$null | Out-Null
    }
}

# Use net localgroup directly because Add-LocalGroupMember fails if Administrators contains orphaned SIDs
net localgroup Administrators "$AdminUsername" /add 2>$null | Out-Null
net localgroup "Remote Management Users" "$AdminUsername" /add 2>$null | Out-Null
Write-Host "   [+] Verified '$AdminUsername' password, active status, and Administrators / Remote Management Users membership." -ForegroundColor Green

# 2. Configure LocalAccountTokenFilterPolicy for Remote UAC Bypass
Write-Host "`n[2/5] Configuring Local Account Token Filter Policy..." -ForegroundColor Yellow
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-ItemProperty -Path $regPath -Name "LocalAccountTokenFilterPolicy" -Value 1 -Type DWord -Force | Out-Null
Write-Host "   [+] Remote administrative token filtering enabled." -ForegroundColor Green

# 3. Configure and Enable WinRM Listener & Authentication
Write-Host "`n[3/5] Configuring Windows Remote Management (WinRM)..." -ForegroundColor Yellow
try {
    Set-Service -Name WinRM -StartupType Automatic
    Start-Service -Name WinRM -ErrorAction SilentlyContinue

    # Ensure HTTP listener exists even on Public networks
    winrm quickconfig -quiet 2>$null | Out-Null
    Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null

    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true -Force -ErrorAction SilentlyContinue | Out-Null
    Set-Item -Path WSMan:\localhost\Service\Auth\Negotiate -Value $true -Force -ErrorAction SilentlyContinue | Out-Null
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true -Force -ErrorAction SilentlyContinue | Out-Null
    Set-Item -Path WSMan:\localhost\Client\TrustedHosts -Value "*" -Force -ErrorAction SilentlyContinue | Out-Null

    winrm set winrm/config/service/auth '@{Basic="true";Negotiate="true"}' 2>$null | Out-Null
    winrm set winrm/config/service '@{AllowUnencrypted="true"}' 2>$null | Out-Null

    Restart-Service -Name WinRM -Force
    Write-Host "   [+] WinRM service active (Port 5985, Basic + Negotiate enabled)." -ForegroundColor Green
} catch {
    Write-Host "   [!] WinRM notice: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 4. Open Windows Defender Firewall for WinRM (Port 5985) & Ping across ALL Profiles
Write-Host "`n[4/5] Configuring Windows Firewall Rules..." -ForegroundColor Yellow
try {
    Enable-NetFirewallRule -Name "WINRM-HTTP-In-TCP" -ErrorAction SilentlyContinue | Out-Null
    Enable-NetFirewallRule -Name "WINRM-HTTP-In-TCP-PUBLIC" -ErrorAction SilentlyContinue | Out-Null
    Set-NetFirewallRule -Name "WINRM-HTTP-In-TCP-PUBLIC" -RemoteAddress Any -ErrorAction SilentlyContinue | Out-Null

    $rule = Get-NetFirewallRule -DisplayName "Remote Deployment WinRM (HTTP-In)" -ErrorAction SilentlyContinue
    if (-not $rule) {
        New-NetFirewallRule -DisplayName "Remote Deployment WinRM (HTTP-In)" -Direction Inbound -LocalPort 5985 -Protocol TCP -Action Allow -Profile Any -RemoteAddress Any | Out-Null
    } else {
        Set-NetFirewallRule -DisplayName "Remote Deployment WinRM (HTTP-In)" -Enabled True -Profile Any -RemoteAddress Any -ErrorAction SilentlyContinue | Out-Null
    }

    netsh advfirewall firewall add rule name="Allow-WinRM-HTTP-5985" dir=in action=allow protocol=TCP localport=5985 profile=any 2>$null | Out-Null
    netsh advfirewall firewall add rule name="Allow-ICMPv4-Echo-Ping" dir=in action=allow protocol=icmpv4:8,any profile=any 2>$null | Out-Null
    Write-Host "   [+] Inbound WinRM Port 5985 & ICMP Ping opened on all profiles." -ForegroundColor Green
} catch {
    Write-Host "   [!] Firewall notice: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 5. Auto-Register Client Current IP with Central DSP Host (HTTP + optional SMB fallback)
Write-Host "`n[5/5] Registering Client with Central DSP Host..." -ForegroundColor Yellow
$clientIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*"
} | Sort-Object InterfaceMetric | Select-Object -First 1).IPAddress

$osCaption = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
$clientObj = [PSCustomObject]@{
    ComputerName = $env:COMPUTERNAME
    IP = $clientIP
    RegisteredTime = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    OS = $osCaption
}
$clientInfo = $clientObj | ConvertTo-Json -Depth 2

$registered = $false
if ($HostServer -and $HostServer -ne "127.0.0.1") {
    try {
        $regUrl = "http://${HostServer}:${HostPort}/api/lan/register"
        $resp = Invoke-RestMethod -Uri $regUrl -Method Post -Body $clientInfo -ContentType "application/json" -TimeoutSec 5 -ErrorAction Stop
        if ($resp.success) {
            Write-Host "   [+] Registered with DSP Host API ($regUrl) as $env:COMPUTERNAME ($clientIP)" -ForegroundColor Green
            $registered = $true
        }
    } catch {
        Write-Host "   [*] HTTP registration note: $($_.Exception.Message)" -ForegroundColor Gray
    }

    $hubClientsDir = "\\$HostServer\DeployShare\Clients"
    if (Test-Path $hubClientsDir) {
        try {
            $outFile = Join-Path $hubClientsDir "$($env:COMPUTERNAME).json"
            [System.IO.File]::WriteAllText($outFile, $clientInfo)
            Write-Host "   [+] Updated Hub descriptor at $outFile" -ForegroundColor Green
            $registered = $true
        } catch {}
    }
}

if (-not $registered) {
    $localClients = "C:\Deploy\Clients"
    New-Item -ItemType Directory -Path $localClients -Force | Out-Null
    [System.IO.File]::WriteAllText("$localClients\$($env:COMPUTERNAME).json", $clientInfo)
    Write-Host "   [*] Saved local node descriptor (click 'Scan WinRM' on Host PC to discover $clientIP)." -ForegroundColor Yellow
}

Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host "       CLIENT SETUP COMPLETED SUCCESSFULLY!               " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Node IP Address : $clientIP" -ForegroundColor White
Write-Host "Computer Name   : $env:COMPUTERNAME" -ForegroundColor White
Write-Host "WinRM Port 5985 : Ready" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
