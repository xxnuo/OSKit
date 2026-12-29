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

Write-Host "[oskit] Preparing directories..."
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

# Install signed VirtIO drivers matching the guest architecture if present on attached ISO.
$drvArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "ARM64" } else { "amd64" }
foreach ($drive in @("C", "D", "E", "F", "G")) {
    $virtioRoot = "${drive}:\"
    if (Test-Path (Join-Path $virtioRoot "vioserial")) {
        Write-Host "[oskit] Installing VirtIO ($drvArch) drivers from $virtioRoot ..."
        Get-ChildItem -Path $virtioRoot -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "(w11|w10|2k22|2k25)[\\/]$drvArch([\\/]|$)" } |
            ForEach-Object {
                & pnputil.exe /add-driver $_.FullName /install | Out-Null
                $global:LASTEXITCODE = 0
            }
        break
    }
}

if (-not [string]::IsNullOrWhiteSpace($AgentSource) -and (Test-Path $AgentSource)) {
    $agentDest = Join-Path $InstallDir "oskit-agent.exe"
    Copy-Item -Force $AgentSource $agentDest
    Write-Host "[oskit] Registering OSKitAgent Windows service..."
    if (Get-Service -Name "OSKitAgent" -ErrorAction SilentlyContinue) {
        sc.exe stop OSKitAgent | Out-Null
        sc.exe delete OSKitAgent | Out-Null
    }
    sc.exe create OSKitAgent binPath= "`"$agentDest`" --service" start= auto DisplayName= "OSKit Guest Control Agent" | Out-Null
    sc.exe failure OSKitAgent reset= 86400 actions= restart/1000/restart/1000/restart/5000 | Out-Null
    sc.exe start OSKitAgent | Out-Null
} else {
    Write-Warning "[oskit] oskit-agent.exe not found; skipping service registration."
}

Write-Host "[oskit] Disabling Defender real-time protection and telemetry policies..."
$defenderPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
New-Item -Path $defenderPolicy -Force | Out-Null
Set-ItemProperty -Path $defenderPolicy -Name "DisableAntiSpyware" -Type DWord -Value 1
$rtPolicy = Join-Path $defenderPolicy "Real-Time Protection"
New-Item -Path $rtPolicy -Force | Out-Null
Set-ItemProperty -Path $rtPolicy -Name "DisableRealtimeMonitoring" -Type DWord -Value 1
Set-ItemProperty -Path $rtPolicy -Name "DisableBehaviorMonitoring" -Type DWord -Value 1
Set-ItemProperty -Path $rtPolicy -Name "DisableOnAccessProtection" -Type DWord -Value 1
Set-ItemProperty -Path $rtPolicy -Name "DisableScanOnRealtimeEnable" -Type DWord -Value 1
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -DisableIOAVProtection $true -ErrorAction SilentlyContinue
} catch {}

Write-Host "[oskit] Disabling SysMain, Windows Search indexing, telemetry, and hibernation..."
foreach ($svc in @("SysMain", "WSearch", "DiagTrack", "dmwappushservice", "wuauserv")) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
    }
}
powercfg.exe /hibernate off | Out-Null
powercfg.exe /setactive SCHEME_MIN | Out-Null

Write-Host "[oskit] Disabling desktop visual animations and first-logon delays..."
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Type DWord -Value 2 -ErrorAction SilentlyContinue
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE" -Name "DisablePrivacyExperience" -Type DWord -Value 1
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableFirstLogonAnimation" -Type DWord -Value 0

Write-Host "[oskit] Optimizing NTFS, syncing RTC to UTC, and disabling boot disk check wait..."
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" -Name "RealTimeIsUniversal" -Type DWord -Value 1
fsutil.exe behavior set disablelastaccess 1 | Out-Null
bcdedit.exe /set "{current}" bootstatuspolicy ignoreallfailures | Out-Null
bcdedit.exe /timeout 0 | Out-Null

Write-Host "[oskit] Trimming free space and completing setup..."
Optimize-Volume -DriveLetter C -ReTrim -Verbose -ErrorAction SilentlyContinue

if ($ShutdownWhenDone) {
    shutdown /s /t 5
}
