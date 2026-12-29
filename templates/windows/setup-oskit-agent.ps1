#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs VirtIO drivers, registers the OSKitAgent native Windows service,
  and applies CI golden-image optimizations (disables Defender, animations, SysMain, hibernation).
#>
param(
    [string]$AgentSource = "",
    [string]$InstallDir = "C:\Program Files\OSKit",
    [switch]$ShutdownWhenDone
)

$ErrorActionPreference = "Stop"

function Write-OskitLog([string]$msg) {
    Write-Host "[oskit-setup] $msg"
    try {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("[oskit-setup] $msg`r`n")
        $port = New-Object System.IO.Ports.SerialPort("COM1", 115200)
        $port.Open()
        $port.Write($bytes, 0, $bytes.Length)
        $port.Close()
    } catch {}
}

Write-OskitLog "Preparing directories..."
New-Item -ItemType Directory -Force -Path $InstallDir, "C:\workspace", "C:\cache\cargo", "C:\cache\rustup" | Out-Null

# Locate oskit-agent.exe on installer media if not explicitly supplied.
if ([string]::IsNullOrWhiteSpace($AgentSource)) {
    foreach ($drive in @("C", "D", "E", "F", "G")) {
        $candidate = "${drive}:\oskit-agent.exe"
        if (Test-Path $candidate) {
            $AgentSource = $candidate
            break
        }
    }
}

# Install signed VirtIO drivers matching the guest OS and architecture if present on attached ISO.
$drvArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "ARM64" } else { "amd64" }
$osCaption = ""
try { $osCaption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption } catch {}
$preferredOsTag = if ($osCaption -match "2025") { "2k25" } elseif ($osCaption -match "2022") { "2k22" } else { "w11" }
foreach ($drive in @("C", "D", "E", "F", "G")) {
    $virtioRoot = "${drive}:\"
    if (Test-Path (Join-Path $virtioRoot "vioserial")) {
        Write-OskitLog "Installing VirtIO ($preferredOsTag/$drvArch) drivers from $virtioRoot ..."
        $coreDirs = @("viostor", "vioserial", "NetKVM", "viorng", "viofs", "Balloon", "vioscsi", "viosock", "fwcfg", "qemufwcfg")
        foreach ($sub in $coreDirs) {
            $subPath = Join-Path $virtioRoot $sub
            if (Test-Path $subPath) {
                $exact = Join-Path (Join-Path $subPath $preferredOsTag) $drvArch
                $fallbackW11 = Join-Path (Join-Path $subPath "w11") $drvArch
                $fallbackW10 = Join-Path (Join-Path $subPath "w10") $drvArch
                $pickDir = if (Test-Path $exact) { $exact } elseif (Test-Path $fallbackW11) { $fallbackW11 } elseif (Test-Path $fallbackW10) { $fallbackW10 } else { "" }
                if ($pickDir -ne "") {
                    Get-ChildItem -Path $pickDir -Filter "*.inf" -ErrorAction SilentlyContinue |
                        ForEach-Object {
                            & pnputil.exe /add-driver $_.FullName /install | Out-Null
                            $global:LASTEXITCODE = 0
                        }
                }
            }
        }
        break
    }
}

$agentFatal = $false
try {
    if (-not [string]::IsNullOrWhiteSpace($AgentSource) -and (Test-Path $AgentSource)) {
        $agentDest = Join-Path $InstallDir "oskit-agent.exe"
        Copy-Item -Force $AgentSource $agentDest
        Write-OskitLog "Registering OSKitAgent Windows service -> $agentDest ..."
        if (Get-Service -Name "OSKitAgent" -ErrorAction SilentlyContinue) {
            Stop-Service -Name "OSKitAgent" -Force -ErrorAction SilentlyContinue
            sc.exe delete OSKitAgent | Out-Null
            Start-Sleep -Milliseconds 300
        }
        $binCmd = '"' + $agentDest + '" --service'
        New-Service -Name "OSKitAgent" -BinaryPathName $binCmd -DisplayName "OSKit Guest Control Agent" -StartupType Automatic | Out-Null
        sc.exe failure OSKitAgent reset= 86400 actions= restart/1000/restart/1000/restart/5000 | Out-Null
        Start-Service -Name "OSKitAgent"
        $svcState = (Get-Service -Name "OSKitAgent").Status
        Write-OskitLog "OSKitAgent service state: $svcState"
        if ($svcState -ne "Running") {
            $agentFatal = $true
            Write-OskitLog "FATAL: OSKitAgent failed to reach Running state (got $svcState)"
        }
    } else {
        Write-OskitLog "WARNING: oskit-agent.exe not found; skipping service registration."
    }
} catch {
    $agentFatal = $true
    Write-OskitLog ("FATAL: OSKitAgent setup exception: " + $_.Exception.Message)
}

try {
    Write-Host "[oskit] Disabling Defender real-time protection and telemetry policies..."
    $defenderPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    New-Item -Path $defenderPolicy -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path $defenderPolicy -Name "DisableAntiSpyware" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    $rtPolicy = Join-Path $defenderPolicy "Real-Time Protection"
    New-Item -Path $rtPolicy -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path $rtPolicy -Name "DisableRealtimeMonitoring" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableBehaviorMonitoring" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableOnAccessProtection" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $rtPolicy -Name "DisableScanOnRealtimeEnable" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-MpPreference -DisableRealtimeMonitoring $true -DisableIOAVProtection $true -ErrorAction SilentlyContinue

    Write-Host "[oskit] Disabling SysMain, Windows Search indexing, telemetry, and hibernation..."
    foreach ($svc in @("SysMain", "WSearch", "DiagTrack", "dmwappushservice", "wuauserv")) {
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        }
    }
    powercfg.exe /hibernate off | Out-Null
    powercfg.exe /setactive SCHEME_MIN | Out-Null
    New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name "HiberbootEnabled" -Type DWord -Value 0 -ErrorAction SilentlyContinue
    netsh.exe advfirewall set allprofiles state off | Out-Null
    net.exe user Administrator /active:yes | Out-Null

    Write-Host "[oskit] Disabling desktop visual animations and first-logon delays..."
    New-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Type DWord -Value 2 -ErrorAction SilentlyContinue
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE" -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE" -Name "DisablePrivacyExperience" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableFirstLogonAnimation" -Type DWord -Value 0 -ErrorAction SilentlyContinue

    Write-Host "[oskit] Optimizing NTFS, syncing RTC to UTC, and disabling boot disk check wait..."
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" -Name "RealTimeIsUniversal" -Type DWord -Value 1 -ErrorAction SilentlyContinue
    fsutil.exe behavior set disablelastaccess 1 | Out-Null
    bcdedit.exe /set "{current}" bootstatuspolicy ignoreallfailures | Out-Null
    bcdedit.exe /timeout 0 | Out-Null

    Write-OskitLog "Trimming free space and completing setup..."
    Optimize-Volume -DriveLetter C -ReTrim -Verbose -ErrorAction SilentlyContinue
} catch {
    Write-OskitLog ("Non-fatal optimization warning: " + $_.Exception.Message)
} finally {
    if ($ShutdownWhenDone) {
        Write-OskitLog "Setup complete; powering off VM cleanly..."
        shutdown /s /t 5 /f
    }
}
