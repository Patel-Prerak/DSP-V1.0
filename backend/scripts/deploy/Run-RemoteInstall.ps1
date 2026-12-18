# ==============================================================================
# Run-RemoteInstall.ps1
# Dedicated Remote Installation Dispatcher via WinRM
# Executes Install-Only.ps1 across selected targets and streams live diagnostics
# ==============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string[]]$Targets,

    [Parameter(Mandatory=$false)]
    [string]$SourceDir = "D:\DeployShare",

    [Parameter(Mandatory=$false)]
    [string]$AdminUser = "",

    [Parameter(Mandatory=$false)]
    [string]$AdminPassword = "",

    [Parameter(Mandatory=$false)]
    [string]$AuthMode = "Basic",

    [Parameter(Mandatory=$false)]
    [int]$WinRMPort = 5985
)

$ErrorActionPreference = "Continue"

if (-not $AdminUser) { $AdminUser = if ($env:DSP_WINRM_USER) { $env:DSP_WINRM_USER } else { "deployadmin" } }
if (-not $AdminPassword) { $AdminPassword = if ($env:DSP_WINRM_PASS) { $env:DSP_WINRM_PASS } else { "Deploy@1234" } }

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "       STARTING CONCURRENT REMOTE INSTALLATION PIPELINE   " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not $Targets -or $Targets.Count -eq 0) {
    $tFile = Join-Path $SourceDir "targets.json"
    if (Test-Path $tFile) {
        $tObj = Get-Content $tFile -Raw | ConvertFrom-Json
        $Targets = $tObj.Targets | ForEach-Object { if ($_.IP) { $_.IP } else { $_ } }
    }
}

if (-not $Targets -or $Targets.Count -eq 0) {
    Write-Host "[ERROR] No target machines specified." -ForegroundColor Red
    exit 1
}

$secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ($AdminUser, $secPass)
$sessOpt = New-PSSessionOption -OperationTimeout 1800000 -IdleTimeout 7200000

$manifestPath = Join-Path $SourceDir "manifest.json"
$manifestContent = if (Test-Path $manifestPath) { [System.IO.File]::ReadAllText($manifestPath) } else { "{}" }

$installScriptPath = Join-Path $PSScriptRoot "Install-Only.ps1"
if (-not (Test-Path $installScriptPath)) {
    $installScriptPath = Join-Path $SourceDir "Install-Only.ps1"
}

$overallSuccess = $true

foreach ($ip in $Targets) {
    Write-Host "`n[$(Get-Date -f HH:mm:ss)] ===== Target: $ip =====" -ForegroundColor Yellow

    $online = Test-WSMan -ComputerName $ip -Port $WinRMPort -ErrorAction SilentlyContinue
    if (-not $online) {
        Write-Host "   [ERROR] $ip is OFFLINE or unreachable over WinRM ($WinRMPort)." -ForegroundColor Red
        $overallSuccess = $false
        continue
    }

    try {
        Write-Host "   [+] Syncing manifest.json to $ip..." -ForegroundColor Cyan
        Invoke-Command -ComputerName $ip -Port $WinRMPort -Credential $cred -Authentication $AuthMode -SessionOption $sessOpt -ErrorAction Stop -ScriptBlock {
            param($raw)
            New-Item -ItemType Directory -Path "C:\Deploy\Manifests" -Force | Out-Null
            [System.IO.File]::WriteAllText("C:\Deploy\Manifests\manifest.json", $raw)
        } -ArgumentList $manifestContent

        Write-Host "   [+] Executing Install-Only.ps1 on $ip..." -ForegroundColor Cyan
        $targetFailed = $false
        Invoke-Command -ComputerName $ip -Port $WinRMPort -Credential $cred -Authentication $AuthMode -SessionOption $sessOpt -ErrorAction Stop -FilePath $installScriptPath | ForEach-Object {
            $line = "$_"
            Write-Host "   $line"
            if ($line -match "\[ERROR\]|CRITICAL|FAILED") {
                $targetFailed = $true
            }
        }

        if ($targetFailed) {
            Write-Host "   [-] $ip : Installation pass completed with ERRORS." -ForegroundColor Red
            $overallSuccess = $false
        } else {
            Write-Host "   [SUCCESS] $ip : All installations completed successfully." -ForegroundColor Green
        }
    } catch {
        Write-Host "   [ERROR] $ip : Remote execution failed: $($_.Exception.Message)" -ForegroundColor Red
        $overallSuccess = $false
    }
}

if (-not $overallSuccess) { exit 1 }
