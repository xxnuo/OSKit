param(
  [string]$Version = $env:OSKIT_VERSION,
  [string]$InstallDir = $(if ($env:OSKIT_INSTALL_DIR) { $env:OSKIT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'OSKit\bin' }),
  [string]$RuntimeDir = $(if ($env:OSKIT_RUNTIME_DIR) { $env:OSKIT_RUNTIME_DIR } else { Join-Path $env:USERPROFILE '.oskit\runtime' }),
  [string]$Repo = $(if ($env:OSKIT_REPO) { $env:OSKIT_REPO } else { 'xxnuo/OSKit' }),
  [switch]$FromSource
)

$ErrorActionPreference = 'Stop'

# Detect native architecture even when running inside 32-bit/WOW64 PowerShell.
$NativeArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($NativeArch.ToUpperInvariant()) {
  'AMD64' { $Arch = 'amd64' }
  'ARM64' { $Arch = 'arm64' }
  default { throw "Unsupported Windows architecture: $NativeArch" }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$Dest = Join-Path $InstallDir 'oskit.exe'
$WorkDir = Join-Path $InstallDir (".oskit-install-$PID")
$TmpBin = Join-Path $InstallDir (".oskit.tmp.$PID.exe")

function Install-BinaryAtomic {
  param([string]$SourcePath)
  Copy-Item -Force -Path $SourcePath -Destination $TmpBin
  Move-Item -Force -Path $TmpBin -Destination $Dest
}

function Add-ToUserPath {
  param([string]$Dir)
  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $Parts = @()
  if ($UserPath) {
    $Parts = $UserPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }
  }
  $NormDir = $Dir.TrimEnd('\')
  $Exists = $false
  foreach ($P in $Parts) {
    if ($P.TrimEnd('\').Equals($NormDir, [System.StringComparison]::OrdinalIgnoreCase)) {
      $Exists = $true
      break
    }
  }
  if (-not $Exists) {
    $NewPath = if ($UserPath) { "$Dir;$UserPath" } else { $Dir }
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    Write-Output "Added $Dir to User PATH (open a new shell to pick it up)."
  }
}

try {
  $IsOskitRepo = (Test-Path 'Cargo.toml') -and (Test-Path 'crates\oskit\Cargo.toml') -and (Select-String -Path 'crates\oskit\Cargo.toml' -Pattern 'name\s*=\s*"oskit"' -Quiet)
  if ($FromSource -or ((-not $Version) -and $IsOskitRepo -and (Get-Command cargo -ErrorAction SilentlyContinue))) {
    if (-not $IsOskitRepo) {
      throw '-FromSource requires running inside an OSKit source checkout.'
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
      throw 'cargo is required to build OSKit from source.'
    }
    Write-Output 'Building oskit.exe from source...'
    $TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    & cargo build --release -p oskit
    if ($LASTEXITCODE -ne 0) {
      throw "cargo build failed with exit code $LASTEXITCODE"
    }
    Install-BinaryAtomic -SourcePath (Join-Path $TargetDir 'release\oskit.exe')
    Add-ToUserPath -Dir $InstallDir
    Write-Output "Installed: $Dest"
    return
  }

  New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

  if (-not $Version) {
    Write-Output "Resolving latest OSKit release from github.com/$Repo..."
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'oskit-installer' }
    $Tag = $Release.tag_name
    if (-not $Tag) {
      throw "Failed to resolve latest release tag for $Repo; pass -Version <tag> or -FromSource."
    }
  } else {
    $Tag = $Version
  }

  $VerNoV = $Tag.TrimStart('v')
  $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
  $Asset = "oskit-runtime-windows-$Arch-$VerNoV.zip"
  $AssetAlt = "oskit-runtime-windows-$Arch-$Tag.zip"
  $ExpectedSha = $null

  try {
    $SumsPath = Join-Path $WorkDir 'SHA256SUMS'
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing
    foreach ($Line in Get-Content -Path $SumsPath) {
      $Trimmed = $Line.Trim()
      if (-not $Trimmed) { continue }
      $Tokens = $Trimmed -split '\s+', 2
      if ($Tokens.Count -lt 2) { continue }
      $CandidateName = $Tokens[1].TrimStart('*')
      if ($CandidateName -eq $Asset) {
        $ExpectedSha = $Tokens[0].ToLowerInvariant()
        break
      }
      if ($CandidateName -eq $AssetAlt) {
        $Asset = $AssetAlt
        $ExpectedSha = $Tokens[0].ToLowerInvariant()
        break
      }
    }
  } catch {
    # Fallback to per-asset .sha256 below.
  }

  if (-not $ExpectedSha) {
    foreach ($Candidate in @($Asset, $AssetAlt)) {
      try {
        $ShaPath = Join-Path $WorkDir "$Candidate.sha256"
        Invoke-WebRequest -Uri "$BaseUrl/$Candidate.sha256" -OutFile $ShaPath -UseBasicParsing
        $FirstLine = (Get-Content -Path $ShaPath | Select-Object -First 1).Trim()
        if ($FirstLine) {
          $Asset = $Candidate
          $ExpectedSha = ($FirstLine -split '\s+')[0].ToLowerInvariant()
          break
        }
      } catch {
        continue
      }
    }
  }

  if (-not $ExpectedSha) {
    throw "Unable to fetch SHA256SUMS for $Asset from $BaseUrl"
  }

  $ArchivePath = Join-Path $WorkDir $Asset
  Write-Output "Downloading $BaseUrl/$Asset..."
  Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ArchivePath -UseBasicParsing

  $ActualSha = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLowerInvariant()
  if ($ActualSha -ne $ExpectedSha) {
    throw "SHA-256 checksum mismatch for $Asset! expected=$ExpectedSha actual=$ActualSha"
  }
  Write-Output "SHA-256 verified: $ActualSha"

  $ExtractDir = Join-Path $WorkDir 'extract'
  Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

  $BundleRoot = $ExtractDir
  $TopItems = @(Get-ChildItem -Path $ExtractDir)
  if ($TopItems.Count -eq 1 -and $TopItems[0].PSIsContainer) {
    $BundleRoot = $TopItems[0].FullName
  }

  $BinCandidate = $null
  if (Test-Path (Join-Path $BundleRoot 'bin\oskit.exe')) {
    $BinCandidate = Join-Path $BundleRoot 'bin\oskit.exe'
  } elseif (Test-Path (Join-Path $BundleRoot 'oskit.exe')) {
    $BinCandidate = Join-Path $BundleRoot 'oskit.exe'
  }
  if (-not $BinCandidate) {
    throw "Archive $Asset does not contain oskit.exe"
  }

  Install-BinaryAtomic -SourcePath $BinCandidate

  if ((Test-Path (Join-Path $BundleRoot 'qemu')) -or (Test-Path (Join-Path $BundleRoot 'firmware')) -or (Test-Path (Join-Path $BundleRoot 'agents')) -or (Test-Path (Join-Path $BundleRoot 'bin'))) {
    $RuntimeParent = Split-Path -Parent $RuntimeDir
    if ($RuntimeParent) {
      New-Item -ItemType Directory -Force -Path $RuntimeParent | Out-Null
    }
    $StagedRt = Join-Path $RuntimeParent (".oskit-runtime-stage-$PID")
    $BackupRt = Join-Path $RuntimeParent (".oskit-runtime-old-$PID")
    if (Test-Path $StagedRt) { Remove-Item -Recurse -Force $StagedRt }
    if (Test-Path $BackupRt) { Remove-Item -Recurse -Force $BackupRt }
    Copy-Item -Recurse -Force -Path $BundleRoot -Destination $StagedRt
    if (Test-Path $RuntimeDir) {
      Move-Item -Force -Path $RuntimeDir -Destination $BackupRt
    }
    try {
      Move-Item -Force -Path $StagedRt -Destination $RuntimeDir
      if (Test-Path $BackupRt) { Remove-Item -Recurse -Force $BackupRt }
    } catch {
      if ((Test-Path $BackupRt) -and (-not (Test-Path $RuntimeDir))) {
        Move-Item -Force -Path $BackupRt -Destination $RuntimeDir -ErrorAction SilentlyContinue
      }
      throw
    }
    Write-Output "Installed runtime bundle: $RuntimeDir"
  }

  Add-ToUserPath -Dir $InstallDir
  Write-Output "Installed: $Dest"
} finally {
  if (Test-Path $TmpBin) {
    Remove-Item -Force -ErrorAction SilentlyContinue $TmpBin
  }
  if (Test-Path $WorkDir) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $WorkDir
  }
}
