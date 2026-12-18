# ==============================================================================
# Install-Only.ps1
# Production-Grade Silent Installation Engine for Remote Workstations
# Features:
# - Smart silent argument detection (MSI, Inno, NSIS, Omaha/Chromium)
# - Process timeout protection (prevents hanging on invisible Session 0 dialogs)
# - Accurate exit code validation & log capture
# - Post-installation registry verification
# - VirtualBox .ova import + multi-user VirtualBox.xml synchronization
# ==============================================================================

[CmdletBinding()]
param (
    [Parameter(Mandatory=$false)]
    [string]$PayloadDir = "C:\Deploy",

    [Parameter(Mandatory=$false)]
    [string]$ManifestFile = "manifest.json",

    [Parameter(Mandatory=$false)]
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = "Continue"
$LogFile = "C:\Deploy\Logs\Deploy-Install.log"

New-Item -ItemType Directory -Path "C:\Deploy\Logs" -Force | Out-Null

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $logEntry = "[$timestamp] [$Level] $Message"
    Add-Content -Path $LogFile -Value $logEntry -ErrorAction SilentlyContinue
    Write-Output $logEntry
}

Write-Log "=========================================================="
Write-Log "STARTING REMOTE INSTALL-ONLY ENGINE ON $env:COMPUTERNAME"
Write-Log "Payload Directory: $PayloadDir"
Write-Log "=========================================================="

$localManifest = Join-Path $PayloadDir "Manifests\$ManifestFile"
if (-not (Test-Path $localManifest)) {
    $localManifest = Join-Path $PayloadDir $ManifestFile
}

$manifest = $null
if (Test-Path $localManifest) {
    try {
        $manifest = Get-Content $localManifest -Raw | ConvertFrom-Json
        Write-Log "Manifest loaded: $($manifest.Description)" "SUCCESS"
    } catch {
        Write-Log "Failed to parse manifest: $_" "WARN"
    }
} else {
    Write-Log "Manifest not found at '$localManifest'. Proceeding with auto-discovery." "WARN"
}

function Get-SmartSilentArgs {
    param(
        [string]$FilePath,
        [string]$ConfiguredArgs
    )
    $fileName = [System.IO.Path]::GetFileName($FilePath).ToLower()

    if ($ConfiguredArgs -and $ConfiguredArgs.Trim() -ne "") {
        if ($fileName -match "brave|chrome|edge" -and $fileName -match "setup" -and $fileName -notmatch "standalone" -and $ConfiguredArgs -match "--install") {
            return "/silent /install"
        }
        return $ConfiguredArgs.Trim()
    }

    if ($fileName.EndsWith(".msi")) {
        $msiLog = "C:\Deploy\Logs\" + [System.IO.Path]::GetFileNameWithoutExtension($fileName) + "_msi.log"
        return "/qn /norestart /L*V `"$msiLog`""
    }

    if ($fileName -match "brave|chrome|edge") {
        if ($fileName -match "setup" -and $fileName -notmatch "standalone") {
            return "/silent /install"
        } else {
            return "--install --silent --system-level"
        }
    }

    try {
        $vi = (Get-Item $FilePath).VersionInfo
        if ($vi.Comments -match "Inno Setup" -or $vi.FileDescription -match "Inno Setup") {
            return "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"
        }
    } catch {}

    return "/S"
}

function Test-AppInstalled {
    param([string]$AppName)
    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($AppName)
    $splitName = $baseName -replace '([a-z])([A-Z])', '$1 $2' -replace '[-_\.]', ' '
    $tokens = ($splitName.Split(' ') | Where-Object {
        $_.Length -ge 3 -and $_ -notmatch '(?i)^(setup|installer|install|win|x64|x86|silent|standalone|package|v\d+|\d+)$'
    })

    foreach ($p in $regPaths) {
        $keys = Get-ItemProperty $p -ErrorAction SilentlyContinue
        foreach ($k in $keys) {
            $dispName = $k.DisplayName
            if ($dispName) {
                if ($dispName -match [regex]::Escape($baseName) -or $baseName -match [regex]::Escape($dispName)) {
                    return $dispName
                }
                foreach ($tok in $tokens) {
                    if ($dispName -match "(?i)\b$([regex]::Escape($tok))\b") {
                        return $dispName
                    }
                }
            }
        }
    }
    return $null
}

# --- SOFTWARE INSTALLATION ---
$packagesToInstall = [System.Collections.ArrayList]::new()

if ($manifest -and $manifest.SoftwarePackages -and $manifest.SoftwarePackages.Count -gt 0) {
    foreach ($pkg in $manifest.SoftwarePackages) {
        $packagesToInstall.Add([PSCustomObject]@{
            Name       = $pkg.Name
            FileName   = $pkg.FileName
            SilentArgs = $pkg.SilentArgs
        }) | Out-Null
    }
} else {
    $softwareDir = Join-Path $PayloadDir "Software"
    if (Test-Path $softwareDir) {
        $found = Get-ChildItem -Path $softwareDir -File | Where-Object { $_.Extension -match "\.(exe|msi)$" }
        foreach ($f in $found) {
            $packagesToInstall.Add([PSCustomObject]@{
                Name       = $f.Name
                FileName   = $f.Name
                SilentArgs = (Get-SmartSilentArgs -FilePath $f.FullName -ConfiguredArgs "")
            }) | Out-Null
        }
    }
}

$anyInstallFailed = $false

if ($packagesToInstall.Count -gt 0) {
    Write-Log "Processing $($packagesToInstall.Count) software package(s) for installation..."

    foreach ($pkg in $packagesToInstall) {
        $installer = Join-Path $PayloadDir "Software\$($pkg.FileName)"

        if (-not (Test-Path $installer)) {
            Write-Log "CRITICAL: Installer file is missing locally: $installer" "ERROR"
            Write-Log "Stage files via WinRM before running installation." "WARN"
            $anyInstallFailed = $true
            continue
        }

        $installerSize = (Get-Item $installer).Length
        $installerSizeMB = [math]::Round($installerSize / 1MB, 2)
        Write-Log "Found local installer: $($pkg.FileName) ($installerSizeMB MB)"

        if ($installerSize -lt 5MB -and $pkg.FileName -match "setup" -and $installer.EndsWith(".exe")) {
            Write-Log "[NOTE] Installer is under 5 MB. Web stubs require internet access; offline standalone installers are recommended." "WARN"
        }

        $silentArgs = Get-SmartSilentArgs -FilePath $installer -ConfiguredArgs $pkg.SilentArgs
        Write-Log "Executing $($pkg.Name) with arguments: $silentArgs ..."

        try {
            $proc = $null
            if ($installer.EndsWith(".msi")) {
                $argList = "/i `"$installer`" $silentArgs"
                $proc = Start-Process msiexec.exe -ArgumentList $argList -PassThru -NoNewWindow
            } else {
                $proc = Start-Process $installer -ArgumentList $silentArgs -PassThru -NoNewWindow
            }

            if (-not $proc) {
                Write-Log "Failed to spawn installer process for $($pkg.Name)." "ERROR"
                $anyInstallFailed = $true
                continue
            }

            Write-Log "Installer launched (PID: $($proc.Id)). Monitoring execution (Timeout: ${TimeoutSeconds}s)..."

            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $timedOut = $false

            while (-not $proc.HasExited) {
                Start-Sleep -Milliseconds 1500
                if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                    $timedOut = $true
                    break
                }
            }
            $stopwatch.Stop()

            if ($timedOut) {
                Write-Log "CRITICAL: Installer $($pkg.Name) (PID $($proc.Id)) HUNG and timed out after ${TimeoutSeconds}s!" "ERROR"
                try {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                    taskkill.exe /PID $proc.Id /T /F 2>$null | Out-Null
                } catch {}
                $anyInstallFailed = $true
                continue
            }

            try { [void]$proc.WaitForExit(5000) } catch {}
            $exitCode = $proc.ExitCode

            Start-Sleep -Seconds 2
            $verifiedApp = Test-AppInstalled -AppName $pkg.Name

            if ($verifiedApp) {
                Write-Log "[SUCCESS] [VERIFIED] '$verifiedApp' confirmed installed in Windows Applications!" "SUCCESS"
            } elseif ($exitCode -eq 0) {
                Write-Log "[SUCCESS] $($pkg.Name) finished successfully (Exit code: 0)." "SUCCESS"
            } elseif ($exitCode -eq 3010) {
                Write-Log "[SUCCESS] $($pkg.Name) installed successfully (Exit code: 3010 - Reboot scheduled/recommended)." "SUCCESS"
            } else {
                $dispCode = if ($null -ne $exitCode) { $exitCode } else { "None/Detached" }
                Write-Log "[ERROR] $($pkg.Name) installation FAILED with exit code: $dispCode." "ERROR"
                $anyInstallFailed = $true

                if ($exitCode -eq 2147747609 -or $exitCode -eq -2147219687) {
                    Write-Log "[DIAGNOSIS] Error 0x80040719 (OMAHA_NET_E_NO_NETWORK): Online web stub cannot download without internet." "WARN"
                } elseif ($exitCode -eq 1603) {
                    Write-Log "[DIAGNOSIS] MSI Error 1603 (Fatal error during installation)." "WARN"
                } elseif ($exitCode -eq 1618) {
                    Write-Log "[DIAGNOSIS] MSI Error 1618: Another installation is already in progress." "WARN"
                }

                $msiLog = "C:\Deploy\Logs\" + [System.IO.Path]::GetFileNameWithoutExtension($pkg.FileName) + "_msi.log"
                if (Test-Path $msiLog) {
                    $lastLines = Get-Content $msiLog -Tail 15 -ErrorAction SilentlyContinue
                    Write-Log "--- Last MSI Log Snippet ---`n$($lastLines -join "`n")" "WARN"
                }
                continue
            }
        } catch {
            Write-Log "Exception during execution of $($pkg.Name): $_" "ERROR"
            $anyInstallFailed = $true
        }
    }
} else {
    Write-Log "No software packages queued for installation." "INFO"
}

# --- VM IMPORT ---
$vmsToProcess = [System.Collections.ArrayList]::new()
if ($manifest -and $manifest.VirtualMachines -and $manifest.VirtualMachines.Count -gt 0) {
    foreach ($vm in $manifest.VirtualMachines) {
        $vmsToProcess.Add($vm) | Out-Null
    }
}

if ($vmsToProcess.Count -gt 0) {
    $vboxPath = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if (-not (Test-Path $vboxPath)) {
        Write-Log "Oracle VirtualBox not detected at '$vboxPath'. Skipping VM import." "WARN"
    } else {
        Write-Log "VirtualBox detected. Processing $($vmsToProcess.Count) VM appliance(s)..."
        foreach ($vm in $vmsToProcess) {
            $ovaPath = Join-Path $PayloadDir "VMs\$($vm.OvaFile)"
            if (-not (Test-Path $ovaPath)) {
                Write-Log "OVA file not present on target: $ovaPath. Skipping VM import." "ERROR"
                $anyInstallFailed = $true
                continue
            }

            $ovaItem = Get-Item $ovaPath
            if ($ovaItem.Length -lt 10MB) {
                Write-Log "OVA file '$($vm.OvaFile)' is incomplete ($([math]::Round($ovaItem.Length/1MB, 2)) MB)." "ERROR"
                $anyInstallFailed = $true
                continue
            }

            $vmsList = & $vboxPath list vms 2>&1 | Out-String
            if ($vmsList -match "`"$([regex]::Escape($vm.VmName))`"") {
                Write-Log "VM '$($vm.VmName)' is already registered in VirtualBox. Skipping import." "WARN"
                continue
            }

            Write-Log "Importing '$($vm.VmName)' from $ovaPath (CPUs: $($vm.CPUs), RAM: $($vm.MemoryMB) MB)..."
            $importArgs = @("import", "$ovaPath", "--vsys", "0", "--vmname", "$($vm.VmName)")
            if ($vm.CPUs)     { $importArgs += @("--cpus",   "$($vm.CPUs)") }
            if ($vm.MemoryMB) { $importArgs += @("--memory", "$($vm.MemoryMB)") }

            $prevEAP = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $out = & $vboxPath $importArgs 2>&1 | Out-String
                Write-Log "Import result: $out"
            } catch {
                Write-Log "Exception during VM import: $_" "ERROR"
                $anyInstallFailed = $true
            } finally {
                $ErrorActionPreference = $prevEAP
            }

            $check = & $vboxPath list vms 2>&1 | Out-String
            if ($check -match "`"$([regex]::Escape($vm.VmName))`"") {
                Write-Log "VM '$($vm.VmName)' imported and registered successfully!" "SUCCESS"
                try {
                    $vmInfo = & $vboxPath showvminfo "$($vm.VmName)" --machinereadable 2>&1 | Out-String
                    $vmUuid = if ($vmInfo -match 'UUID="([^"]+)"') { $Matches[1] } else { "" }
                    $vboxFilePath = if ($vmInfo -match 'CfgFile="([^"]+)"') { $Matches[1] } else { "" }

                    if ($vboxFilePath -and (Test-Path $vboxFilePath)) {
                        $vmFolder = Split-Path $vboxFilePath -Parent
                        icacls.exe $vmFolder /grant "Everyone:(OI)(CI)F" /T /Q 2>$null | Out-Null

                        $userProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
                            Where-Object { $_.Name -notin @('Public', 'Default', 'All Users') }

                        foreach ($up in $userProfiles) {
                            $uXml = Join-Path $up.FullName ".VirtualBox\VirtualBox.xml"
                            if (Test-Path $uXml) {
                                try {
                                    [xml]$vDoc = Get-Content $vboxFilePath
                                    $exactUuid = $vDoc.VirtualBox.Machine.uuid
                                    if (-not $exactUuid -and $vmUuid) { $exactUuid = "{$vmUuid}" }

                                    [xml]$uDoc = Get-Content $uXml
                                    $existingEntry = $uDoc.VirtualBox.Global.MachineRegistry.MachineEntry | Where-Object { $_.src -eq $vboxFilePath -or ($exactUuid -and $_.uuid -eq $exactUuid) }
                                    if ($existingEntry) {
                                        if ($existingEntry.uuid -ne $exactUuid -or $existingEntry.src -ne $vboxFilePath) {
                                            $existingEntry.SetAttribute("uuid", $exactUuid)
                                            $existingEntry.SetAttribute("src", $vboxFilePath)
                                            $uDoc.Save($uXml)
                                            Write-Log "Updated stale VM UUID for '$($vm.VmName)' in profile: $($up.Name)" "INFO"
                                        }
                                    } else {
                                        $entry = $uDoc.CreateElement("MachineEntry", $uDoc.DocumentElement.NamespaceURI)
                                        $entry.SetAttribute("uuid", $exactUuid)
                                        $entry.SetAttribute("src", $vboxFilePath)
                                        $uDoc.VirtualBox.Global.MachineRegistry.AppendChild($entry) | Out-Null
                                        $uDoc.Save($uXml)
                                        Write-Log "Synchronized VM '$($vm.VmName)' into profile: $($up.Name)" "INFO"
                                    }
                                } catch {}
                            }
                        }
                    }
                } catch {
                    Write-Log "Notice: User profile VM synchronization skipped: $_" "INFO"
                }
            } else {
                Write-Log "VM '$($vm.VmName)' import failed." "ERROR"
                $anyInstallFailed = $true
            }
        }
    }
}

Write-Log "=========================================================="
if ($anyInstallFailed) {
    Write-Log "Install pass finished with ERRORS on $env:COMPUTERNAME." "ERROR"
    return "FAILED"
} else {
    Write-Log "Install-Only pass completed SUCCESSFULLY on $env:COMPUTERNAME." "SUCCESS"
    return "SUCCESS"
}
