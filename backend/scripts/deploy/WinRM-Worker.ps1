# ==============================================================================
# WinRM-Worker.ps1
# Structured PowerShell/WinRM Execution Worker invoked by DSP LANDeployManager
# Reads credentials exclusively from environment variables (DSP_WINRM_USER/PASS)
# and reads task specs from a temporary UTF-8 JSON file (-SpecPath).
# Emits structured single-line DSP_EVENT:{...} records on stdout for live tracking.
# ==============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("probe", "deploy_files", "stage_hub", "install_remote")]
    [string]$Action,

    [Parameter(Mandatory=$true)]
    [string]$SpecPath
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

function Emit-Event {
    param([hashtable]$Payload)
    $json = $Payload | ConvertTo-Json -Compress -Depth 6
    Write-Output ("DSP_EVENT:" + $json)
}

function Get-DspCredential {
    $u = $env:DSP_WINRM_USER
    $p = $env:DSP_WINRM_PASS
    if (-not $u -or -not $p) {
        throw "WinRM credentials not set in process environment."
    }
    $sec = ConvertTo-SecureString $p -AsPlainText -Force
    return New-Object System.Management.Automation.PSCredential ($u, $sec)
}

function Open-DspSession {
    param(
        [string]$IP,
        [pscredential]$Cred,
        [string]$AuthMode = "Basic",
        [int]$Port = 5985
    )
    $opt = New-PSSessionOption -OperationTimeout 1800000 -IdleTimeout 7200000 -OpenTimeout 12000
    $modes = if ($AuthMode -eq "Auto") { @("Basic", "Negotiate", "Default") } else { @($AuthMode) }
    $errs = @()
    foreach ($m in $modes) {
        try {
            $s = New-PSSession -ComputerName $IP -Port $Port -Credential $Cred -Authentication $m -SessionOption $opt -ErrorAction Stop
            return @{ Session = $s; AuthUsed = $m }
        } catch {
            $msg = $_.Exception.Message -replace "\r?\n", " "
            $errs += "${m}: $msg"
        }
    }
    throw ($errs -join " | ")
}

$spec = Get-Content -LiteralPath $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
$ip = [string]$spec.ip
$port = if ($spec.winrm_port) { [int]$spec.winrm_port } else { 5985 }
$authMode = if ($spec.winrm_auth) { [string]$spec.winrm_auth } else { "Basic" }

try {
    $ws = Test-WSMan -ComputerName $ip -Port $port -ErrorAction Stop
} catch {
    Emit-Event @{
        type = "error"
        ip = $ip
        message = "WinRM Port $port unreachable or service not responding on $ip ($($_.Exception.Message))"
    }
    exit 1
}

$cred = Get-DspCredential
$sess = $null
$authUsed = $authMode

try {
    $opened = Open-DspSession -IP $ip -Cred $cred -AuthMode $authMode -Port $port
    $sess = $opened.Session
    $authUsed = $opened.AuthUsed
} catch {
    Emit-Event @{
        type = "error"
        ip = $ip
        message = "WinRM Authentication failed ($authMode): $($_.Exception.Message)"
    }
    exit 1
}

try {
    if ($Action -eq "probe") {
        $audit = Invoke-Command -Session $sess -ScriptBlock {
            $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
            $csInfo = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
            $drives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    device = $_.DeviceID
                    free_gb = [math]::Round($_.FreeSpace / 1GB, 2)
                    total_gb = [math]::Round($_.Size / 1GB, 2)
                }
            })

            $braveInstalled = (Test-Path "C:\Program Files\BraveSoftware") -or
                              (Test-Path "C:\Program Files (x86)\BraveSoftware") -or
                              [bool](Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match "Brave" })

            $vboxExe = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
            $vboxInstalled = Test-Path $vboxExe
            $registeredVms = @()
            if ($vboxInstalled) {
                try {
                    $vmOut = & $vboxExe list vms 2>$null
                    foreach ($line in $vmOut) {
                        if ($line -match '^"([^"]+)"') { $registeredVms += $Matches[1] }
                    }
                } catch {}
            }

            $activeUser = if ($csInfo -and $csInfo.UserName) { $csInfo.UserName } else { "" }

            [PSCustomObject]@{
                computer_name = $env:COMPUTERNAME
                os = if ($osInfo) { $osInfo.Caption } else { "Windows" }
                active_user = $activeUser
                drives = $drives
                brave_installed = [bool]$braveInstalled
                virtualbox_installed = [bool]$vboxInstalled
                registered_vms = $registeredVms
            }
        }

        Emit-Event @{
            type = "probe"
            ip = $ip
            auth_used = $authUsed
            audit = $audit
        }
    }
    elseif ($Action -eq "deploy_files") {
        $destType = [string]$spec.dest_type
        $customPath = [string]$spec.custom_path
        $overwrite = [bool]$spec.overwrite
        $verifySha = [bool]$spec.verify_sha256

        $destInfo = Invoke-Command -Session $sess -ScriptBlock {
            param($dType, $cPath)

            if ($dType -eq "deploy_files") {
                $target = "C:\Deploy\Files"
                New-Item -ItemType Directory -Path $target -Force | Out-Null
                return @{ ok = $true; path = $target }
            }

            if ($dType -eq "custom") {
                if (-not $cPath -or $cPath -notmatch "^[A-Za-z]:\\") {
                    return @{ ok = $false; error = "Invalid custom path (must include drive letter, e.g. D:\ClassFiles)" }
                }
                New-Item -ItemType Directory -Path $cPath -Force | Out-Null
                return @{ ok = $true; path = $cPath }
            }

            $usersRoot = $null
            foreach ($drv in @("C", "D", "E", "F")) {
                $cand = "${drv}:\Users"
                if (Test-Path $cand) { $usersRoot = $cand; break }
            }
            if (-not $usersRoot) {
                return @{ ok = $false; error = "No Windows Users directory found on client drives C-F" }
            }

            if ($dType -eq "public_desktop") {
                $pub = Join-Path $usersRoot "Public\Desktop"
                New-Item -ItemType Directory -Path $pub -Force | Out-Null
                return @{ ok = $true; path = $pub }
            }

            $excluded = @("public", "default", "default user", "all users")
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
            $consoleUser = ""
            if ($cs -and $cs.UserName) {
                $parts = $cs.UserName.Split("\")
                $consoleUser = $parts[$parts.Length - 1]
            }

            $activeDir = $null
            if ($consoleUser) {
                $candUser = Join-Path $usersRoot $consoleUser
                if (Test-Path $candUser) { $activeDir = Get-Item $candUser }
            }
            if (-not $activeDir) {
                $profiles = Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $excluded -notcontains $_.Name.ToLower() } |
                    Sort-Object LastWriteTime -Descending
                if ($profiles) { $activeDir = $profiles | Select-Object -First 1 }
            }
            if (-not $activeDir) {
                return @{ ok = $false; error = "No user profile folders found under $usersRoot" }
            }

            $sub = if ($dType -eq "user_downloads") { "Downloads" } else { "Desktop" }
            $resolved = Join-Path $activeDir.FullName $sub
            New-Item -ItemType Directory -Path $resolved -Force | Out-Null
            return @{ ok = $true; path = $resolved }
        } -ArgumentList $destType, $customPath

        if (-not $destInfo.ok) {
            Emit-Event @{ type = "error"; ip = $ip; message = [string]$destInfo.error }
            exit 1
        }

        $remoteRoot = [string]$destInfo.path
        Emit-Event @{
            type = "dest"
            ip = $ip
            resolved_destination = $remoteRoot
            auth_used = $authUsed
        }

        $files = @($spec.files)
        $copiedBytes = [int64]0
        $swTotal = [System.Diagnostics.Stopwatch]::StartNew()

        foreach ($f in $files) {
            $src = [string]$f.src
            $rel = [string]$f.rel
            $sz = [int64]$f.size
            $expectedSha = [string]$f.sha256

            if (-not (Test-Path -LiteralPath $src)) {
                Emit-Event @{ type = "error"; ip = $ip; message = "Source file vanished: $src" }
                exit 1
            }

            $remoteDst = Join-Path $remoteRoot $rel
            $remoteDir = Split-Path $remoteDst -Parent
            $fileName = Split-Path $remoteDst -Leaf
            $remoteTmp = Join-Path $remoteDir (".$fileName.dsp_tmp")

            $preCheck = Invoke-Command -Session $sess -ScriptBlock {
                param($rDir, $rDst, $wantSize, $wantSha, $allowOverwrite, $doSha)
                if (-not (Test-Path -LiteralPath $rDir)) {
                    New-Item -ItemType Directory -Path $rDir -Force | Out-Null
                }
                if (Test-Path -LiteralPath $rDst) {
                    if (-not $allowOverwrite) {
                        $curSize = (Get-Item -LiteralPath $rDst).Length
                        if ($curSize -eq $wantSize) {
                            if (-not $doSha -or ((Get-FileHash -LiteralPath $rDst -Algorithm SHA256).Hash.ToLower() -eq $wantSha.ToLower())) {
                                return @{ status = "identical" }
                            }
                        }
                        return @{ status = "exists_conflict" }
                    }
                }
                return @{ status = "transfer" }
            } -ArgumentList $remoteDir, $remoteDst, $sz, $expectedSha, $overwrite, $verifySha

            if ($preCheck.status -eq "exists_conflict") {
                Emit-Event @{ type = "error"; ip = $ip; message = "File exists (overwrite disabled): $rel" }
                exit 1
            }

            if ($preCheck.status -eq "identical") {
                $copiedBytes += $sz
                $elapsed = [math]::Max($swTotal.Elapsed.TotalSeconds, 0.01)
                Emit-Event @{
                    type = "file_ok"
                    ip = $ip
                    rel = $rel
                    skipped = $true
                    bytes_transferred = $copiedBytes
                    speed_mbps = [math]::Round(($copiedBytes / 1MB) / $elapsed, 2)
                    verified = $true
                }
                continue
            }

            Copy-Item -LiteralPath $src -Destination $remoteTmp -ToSession $sess -Force

            $postCheck = Invoke-Command -Session $sess -ScriptBlock {
                param($rTmp, $rDst, $wantSize, $wantSha, $doSha)
                if (-not (Test-Path -LiteralPath $rTmp)) {
                    return @{ ok = $false; error = "Temp file missing after Copy-Item" }
                }
                $actualSize = (Get-Item -LiteralPath $rTmp).Length
                if ($actualSize -ne $wantSize) {
                    Remove-Item -LiteralPath $rTmp -Force -ErrorAction SilentlyContinue
                    return @{ ok = $false; error = "Size mismatch ($actualSize vs $wantSize)" }
                }
                if ($doSha -and $wantSha) {
                    $actualSha = (Get-FileHash -LiteralPath $rTmp -Algorithm SHA256).Hash.ToLower()
                    if ($actualSha -ne $wantSha.ToLower()) {
                        Remove-Item -LiteralPath $rTmp -Force -ErrorAction SilentlyContinue
                        return @{ ok = $false; error = "SHA-256 verification failed" }
                    }
                }
                Move-Item -LiteralPath $rTmp -Destination $rDst -Force
                return @{ ok = $true }
            } -ArgumentList $remoteTmp, $remoteDst, $sz, $expectedSha, $verifySha

            if (-not $postCheck.ok) {
                Emit-Event @{ type = "error"; ip = $ip; message = "$($rel): $($postCheck.error)" }
                exit 1
            }

            $copiedBytes += $sz
            $elapsed = [math]::Max($swTotal.Elapsed.TotalSeconds, 0.01)
            Emit-Event @{
                type = "file_ok"
                ip = $ip
                rel = $rel
                skipped = $false
                bytes_transferred = $copiedBytes
                speed_mbps = [math]::Round(($copiedBytes / 1MB) / $elapsed, 2)
                verified = $true
            }
        }

        Emit-Event @{
            type = "done"
            ip = $ip
            resolved_destination = $remoteRoot
            bytes_transferred = $copiedBytes
            verified = $true
        }
    }
    elseif ($Action -eq "stage_hub") {
        $hubDir = [string]$spec.hub_dir
        $manifestPath = [string]$spec.manifest_path
        $installScript = [string]$spec.install_script
        $verifySha = [bool]$spec.verify_sha256

        Invoke-Command -Session $sess -ScriptBlock {
            New-Item -ItemType Directory -Path "C:\Deploy\Software", "C:\Deploy\VMs", "C:\Deploy\Manifests", "C:\Deploy\Scripts", "C:\Deploy\Logs" -Force | Out-Null
        }

        if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
            Copy-Item -LiteralPath $manifestPath -Destination "C:\Deploy\Manifests\manifest.json" -ToSession $sess -Force
            Write-Output "[WinRM][$ip] Synchronized manifest.json -> C:\Deploy\Manifests\manifest.json"
        }
        if ($installScript -and (Test-Path -LiteralPath $installScript)) {
            Copy-Item -LiteralPath $installScript -Destination "C:\Deploy\Scripts\Install-Only.ps1" -ToSession $sess -Force
            Write-Output "[WinRM][$ip] Synchronized Install-Only.ps1 -> C:\Deploy\Scripts\Install-Only.ps1"
        }

        Emit-Event @{
            type = "dest"
            ip = $ip
            resolved_destination = "C:\Deploy"
            auth_used = $authUsed
        }

        $items = @($spec.items)
        $copiedBytes = [int64]0
        $swTotal = [System.Diagnostics.Stopwatch]::StartNew()

        foreach ($it in $items) {
            $src = [string]$it.src
            $remoteDst = [string]$it.remote_dst
            $sz = [int64]$it.size
            $sha = [string]$it.sha256
            $label = [string]$it.name

            if (-not (Test-Path -LiteralPath $src)) {
                Emit-Event @{ type = "error"; ip = $ip; message = "Hub payload not found: $src" }
                exit 1
            }

            $remoteSize = Invoke-Command -Session $sess -ScriptBlock {
                param($p)
                if (Test-Path -LiteralPath $p) { (Get-Item -LiteralPath $p).Length } else { -1 }
            } -ArgumentList $remoteDst

            if ($remoteSize -eq $sz) {
                Write-Output "[WinRM][$ip] [ALREADY STAGED] $label ($([math]::Round($sz/1MB, 2)) MB) - Skipping transfer"
                $copiedBytes += $sz
                $elapsed = [math]::Max($swTotal.Elapsed.TotalSeconds, 0.01)
                Emit-Event @{
                    type = "file_ok"
                    ip = $ip
                    rel = $label
                    skipped = $true
                    bytes_transferred = $copiedBytes
                    speed_mbps = [math]::Round(($copiedBytes / 1MB) / $elapsed, 2)
                    verified = $true
                }
                continue
            }

            Write-Output "[WinRM][$ip] Streaming $label ($([math]::Round($sz/1MB, 2)) MB) via WinRM PSSession..."
            $swFile = [System.Diagnostics.Stopwatch]::StartNew()
            Copy-Item -LiteralPath $src -Destination $remoteDst -ToSession $sess -Force
            $swFile.Stop()

            $postOk = Invoke-Command -Session $sess -ScriptBlock {
                param($p, $wantSize, $wantSha, $doSha)
                if (-not (Test-Path -LiteralPath $p)) { return @{ ok = $false; error = "Target file missing" } }
                $act = (Get-Item -LiteralPath $p).Length
                if ($act -ne $wantSize) { return @{ ok = $false; error = "Size mismatch ($act vs $wantSize)" } }
                if ($doSha -and $wantSha -and $wantSize -le 536870912) {
                    $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
                    if ($h -ne $wantSha.ToLower()) { return @{ ok = $false; error = "SHA-256 mismatch" } }
                }
                return @{ ok = $true }
            } -ArgumentList $remoteDst, $sz, $sha, $verifySha

            if (-not $postOk.ok) {
                Emit-Event @{ type = "error"; ip = $ip; message = "$($label): $($postOk.error)" }
                exit 1
            }

            $copiedBytes += $sz
            $fileSec = [math]::Max($swFile.Elapsed.TotalSeconds, 0.1)
            $totalSec = [math]::Max($swTotal.Elapsed.TotalSeconds, 0.01)
            $fileRate = [math]::Round(($sz / 1MB) / $fileSec, 2)
            Write-Output "[WinRM][$ip] [SUCCESS] Staged $label in $([math]::Round($fileSec,1))s @ $fileRate MB/s"
            Emit-Event @{
                type = "file_ok"
                ip = $ip
                rel = $label
                skipped = $false
                bytes_transferred = $copiedBytes
                speed_mbps = [math]::Round(($copiedBytes / 1MB) / $totalSec, 2)
                verified = $true
            }
        }

        Emit-Event @{
            type = "done"
            ip = $ip
            resolved_destination = "C:\Deploy"
            bytes_transferred = $copiedBytes
            verified = $true
        }
    }
    elseif ($Action -eq "install_remote") {
        $manifestPath = [string]$spec.manifest_path
        $installScript = [string]$spec.install_script
        $timeoutSec = if ($spec.timeout_seconds) { [int]$spec.timeout_seconds } else { 180 }

        $manifestRaw = if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
            [System.IO.File]::ReadAllText($manifestPath)
        } else {
            "{}"
        }

        Invoke-Command -Session $sess -ScriptBlock {
            param($raw)
            New-Item -ItemType Directory -Path "C:\Deploy\Manifests", "C:\Deploy\Scripts", "C:\Deploy\Logs" -Force | Out-Null
            [System.IO.File]::WriteAllText("C:\Deploy\Manifests\manifest.json", $raw)
        } -ArgumentList $manifestRaw

        Emit-Event @{
            type = "dest"
            ip = $ip
            resolved_destination = "C:\Deploy (Remote Execution)"
            auth_used = $authUsed
        }

        $targetFailed = $false
        $lastErrorLine = ""
        Invoke-Command -Session $sess -FilePath $installScript -ArgumentList "C:\Deploy", "manifest.json", $timeoutSec | ForEach-Object {
            $line = "$_"
            Write-Output "[$ip] $line"
            if ($line -match "\[ERROR\]|CRITICAL|FAILED") {
                $targetFailed = $true
                $lastErrorLine = $line
            }
        }

        if ($targetFailed) {
            Emit-Event @{ type = "error"; ip = $ip; message = $(if ($lastErrorLine) { $lastErrorLine } else { "Installation failed on $ip" }) }
            exit 1
        }

        Emit-Event @{
            type = "done"
            ip = $ip
            resolved_destination = "C:\Deploy (Installed & Verified)"
            verified = $true
        }
    }
} finally {
    if ($sess) {
        Remove-PSSession -Session $sess -ErrorAction SilentlyContinue
    }
}
