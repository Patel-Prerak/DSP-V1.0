# ==============================================================================
# Stage-Files.ps1
# Dedicated WinRM File Staging Engine for DSP Remote Deployment
# Streams software & VM payloads over WinRM PSSession with size deduplication
# ==============================================================================

[CmdletBinding()]
param (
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
Write-Host "       REMOTE FILE STAGING & SYNCHRONIZATION PIPELINE     " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$targetsFile = Join-Path $SourceDir "targets.json"
if (-not $Targets -or $Targets.Count -eq 0) {
    if (Test-Path $targetsFile) {
        $tCfg = Get-Content $targetsFile -Raw | ConvertFrom-Json
        $Targets = $tCfg.Targets | ForEach-Object { if ($_.IP) { $_.IP } else { $_ } }
    }
}

if (-not $Targets -or $Targets.Count -eq 0) {
    Write-Host "[ERROR] No target machines specified or found in targets.json." -ForegroundColor Red
    exit 1
}

$manifestPath = Join-Path $SourceDir "manifest.json"
if (-not (Test-Path $manifestPath)) {
    $manifestPath = Join-Path $SourceDir "Manifests\manifest.json"
}

if (-not (Test-Path $manifestPath)) {
    Write-Host "[ERROR] Manifest file not found at: $manifestPath" -ForegroundColor Red
    exit 1
}

$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
Write-Host "[+] Loaded Manifest: $($manifest.Description) (v$($manifest.Version))" -ForegroundColor Green

$secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ($AdminUser, $secPass)
$sessOpt = New-PSSessionOption -OperationTimeout 1800000 -IdleTimeout 7200000

$overallSuccess = $true

foreach ($target in $Targets) {
    Write-Host "`n----- Target: $target -----" -ForegroundColor Yellow

    $online = Test-WSMan -ComputerName $target -Port $WinRMPort -ErrorAction SilentlyContinue
    if (-not $online) {
        Write-Host "   [-] $target is OFFLINE or WinRM (Port $WinRMPort) is unreachable. Skipping." -ForegroundColor Red
        $overallSuccess = $false
        continue
    }

    $sess = $null
    try {
        $sess = New-PSSession -ComputerName $target -Port $WinRMPort -Credential $cred -Authentication $AuthMode -SessionOption $sessOpt -ErrorAction Stop
        Write-Host "   [+] Connected to $target via WinRM PSSession ($AuthMode)." -ForegroundColor Green
    } catch {
        Write-Host "   [-] Failed to establish PSSession to $($target): $_" -ForegroundColor Red
        $overallSuccess = $false
        continue
    }

    try {
        Invoke-Command -Session $sess -ScriptBlock {
            New-Item -ItemType Directory -Path "C:\Deploy\Software", "C:\Deploy\VMs", "C:\Deploy\Manifests", "C:\Deploy\Scripts", "C:\Deploy\Logs" -Force | Out-Null
        }

        Copy-Item -Path $manifestPath -Destination "C:\Deploy\Manifests\manifest.json" -ToSession $sess -Force
        Write-Host "   [+] Synchronized manifest.json" -ForegroundColor Green

        $installScript = Join-Path $PSScriptRoot "Install-Only.ps1"
        if (-not (Test-Path $installScript)) {
            $installScript = Join-Path $SourceDir "Install-Only.ps1"
        }
        if (Test-Path $installScript) {
            Copy-Item -Path $installScript -Destination "C:\Deploy\Scripts\Install-Only.ps1" -ToSession $sess -Force
            Write-Host "   [+] Synchronized Install-Only.ps1 engine" -ForegroundColor Green
        }

        if ($manifest.SoftwarePackages -and $manifest.SoftwarePackages.Count -gt 0) {
            foreach ($pkg in $manifest.SoftwarePackages) {
                $localPkg = Join-Path $SourceDir "Software\$($pkg.FileName)"
                if (-not (Test-Path $localPkg)) {
                    Write-Host "   [WARN] Installer '$($pkg.FileName)' not found at: $localPkg" -ForegroundColor Yellow
                    continue
                }

                $localSize = (Get-Item $localPkg).Length
                $localSizeMB = [math]::Round($localSize / 1MB, 2)
                $remoteFile = "C:\Deploy\Software\$($pkg.FileName)"
                $remoteSize = Invoke-Command -Session $sess -ScriptBlock {
                    param($p)
                    if (Test-Path $p) { (Get-Item $p).Length } else { -1 }
                } -ArgumentList $remoteFile

                if ($remoteSize -eq $localSize) {
                    Write-Host "   [*] $($pkg.Name) ($localSizeMB MB) is ALREADY STAGED on target. (Skipping transfer)" -ForegroundColor Green
                } else {
                    Write-Host "   [+] Streaming $($pkg.Name) ($localSizeMB MB) to $target ..." -ForegroundColor Cyan
                    $swTimer = [System.Diagnostics.Stopwatch]::StartNew()
                    Copy-Item -Path $localPkg -Destination $remoteFile -ToSession $sess -Force
                    $swTimer.Stop()
                    $seconds = [math]::Max([math]::Round($swTimer.Elapsed.TotalSeconds, 1), 0.1)
                    $rateMBs = [math]::Round($localSizeMB / $seconds, 2)
                    Write-Host "   [SUCCESS] Staged $($pkg.Name) ($localSizeMB MB in ${seconds}s @ ${rateMBs} MB/s)" -ForegroundColor Green
                }
            }
        }

        if ($manifest.VirtualMachines -and $manifest.VirtualMachines.Count -gt 0) {
            foreach ($vm in $manifest.VirtualMachines) {
                $localOva = Join-Path $SourceDir "VMs\$($vm.OvaFile)"
                if (-not (Test-Path $localOva)) {
                    Write-Host "   [WARN] VM Appliance '$($vm.OvaFile)' not found at: $localOva" -ForegroundColor Yellow
                    continue
                }

                $localSize = (Get-Item $localOva).Length
                $localSizeMB = [math]::Round($localSize / 1MB, 2)
                $remoteOva = "C:\Deploy\VMs\$($vm.OvaFile)"
                $remoteSize = Invoke-Command -Session $sess -ScriptBlock {
                    param($p)
                    if (Test-Path $p) { (Get-Item $p).Length } else { -1 }
                } -ArgumentList $remoteOva

                if ($remoteSize -eq $localSize) {
                    Write-Host "   [*] VM Appliance $($vm.OvaFile) ($localSizeMB MB) is ALREADY STAGED on target. (Skipping transfer)" -ForegroundColor Green
                } else {
                    Write-Host "   [+] Streaming VM Appliance $($vm.OvaFile) ($localSizeMB MB) to $target ..." -ForegroundColor Cyan
                    $swTimer = [System.Diagnostics.Stopwatch]::StartNew()
                    Copy-Item -Path $localOva -Destination $remoteOva -ToSession $sess -Force
                    $swTimer.Stop()
                    $seconds = [math]::Max([math]::Round($swTimer.Elapsed.TotalSeconds, 1), 0.1)
                    $rateMBs = [math]::Round($localSizeMB / $seconds, 2)
                    Write-Host "   [SUCCESS] Staged $($vm.OvaFile) ($localSizeMB MB in ${seconds}s @ ${rateMBs} MB/s)" -ForegroundColor Green
                }
            }
        }

        Write-Host "   [OK] Staging verification complete for $target." -ForegroundColor Green
    } catch {
        Write-Host "   [ERROR] Failed during staging on $($target): $_" -ForegroundColor Red
        $overallSuccess = $false
    } finally {
        if ($sess) {
            Remove-PSSession -Session $sess -ErrorAction SilentlyContinue
        }
    }
}

if (-not $overallSuccess) { exit 1 }
