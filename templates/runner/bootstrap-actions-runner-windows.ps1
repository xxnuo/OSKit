<#
.SYNOPSIS
    Bootstrap an official GitHub Actions self-hosted runner inside an OSKit Windows image.
.DESCRIPTION
    Supports win-x64 and win-arm64 online download (with SHA-256 verification) or offline
    installation via -ZipPath, installs RunnerKit L2 cache preload & job hooks, prepares
    C:\cache L1 toolchain directories, and writes C:\actions-runner\oskit-runner-entrypoint.cmd.
#>

[CmdletBinding()]
param(
    [string]$Version = $(if ($env:RUNNER_VERSION) { $env:RUNNER_VERSION } else { '2.323.0' }),
    [string]$Arch = $(if ($env:RUNNER_ARCH) { $env:RUNNER_ARCH } else { '' }),
    [string]$ZipPath = $(if ($env:RUNNER_ZIP) { $env:RUNNER_ZIP } else { '' }),
    [string]$Sha256 = $(if ($env:RUNNER_SHA256) { $env:RUNNER_SHA256 } else { '' }),
    [string]$AllowUnverified = $(if ($env:RUNNER_ALLOW_UNVERIFIED) { $env:RUNNER_ALLOW_UNVERIFIED } else { '0' }),
    [string]$InstallDir = $(if ($env:RUNNER_INSTALL_DIR) { $env:RUNNER_INSTALL_DIR } else { 'C:\actions-runner' }),
    [string]$CacheDir = $(if ($env:RUNNER_CACHE_DIR) { $env:RUNNER_CACHE_DIR } else { 'C:\cache' }),
    [string]$WorkDir = $(if ($env:RUNNER_WORK_DIR) { $env:RUNNER_WORK_DIR } else { 'C:\workspace' }),
    [switch]$PrintUrl
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-RunnerLog {
    param([string]$Message)
    Write-Output "[oskit-runner-windows] $Message"
}

function Normalize-RunnerArch {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) {
        $Raw = $env:PROCESSOR_ARCHITECTURE
    }
    switch ($Raw.Trim().ToLowerInvariant()) {
        'x64'       { return 'x64' }
        'amd64'     { return 'x64' }
        'x86_64'    { return 'x64' }
        'win-x64'   { return 'x64' }
        'arm64'     { return 'arm64' }
        'aarch64'   { return 'arm64' }
        'win-arm64' { return 'arm64' }
        default     { throw "Unsupported architecture: '$Raw' (expected x64/amd64 or arm64/aarch64)" }
    }
}

$NormalizedArch = Normalize-RunnerArch -Raw $Arch
$NormalizedVersion = $Version.Trim().TrimStart('v', 'V')
if ([string]::IsNullOrWhiteSpace($NormalizedVersion)) {
    throw 'Runner version must not be empty'
}

$ArchiveName = "actions-runner-win-$NormalizedArch-$NormalizedVersion.zip"
$DownloadUrl = "https://github.com/actions/runner/releases/download/v$NormalizedVersion/$ArchiveName"
$ReleaseApiUrl = "https://api.github.com/repos/actions/runner/releases/tags/v$NormalizedVersion"
$ReleaseHtmlUrl = "https://github.com/actions/runner/releases/tag/v$NormalizedVersion"

if ($PrintUrl) {
    Write-Output $DownloadUrl
    exit 0
}

function Resolve-UpstreamSha256 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $headers = @{
            'Accept'     = 'application/vnd.github+json'
            'User-Agent' = 'oskit-runner-bootstrap'
        }
        $rel = Invoke-RestMethod -Uri $ReleaseApiUrl -Headers $headers -TimeoutSec 30
        if ($null -ne $rel.assets) {
            foreach ($asset in $rel.assets) {
                if ($asset.name -eq $ArchiveName -and -not [string]::IsNullOrWhiteSpace($asset.digest)) {
                    $d = $asset.digest.Trim() -replace '^sha256:', ''
                    if ($d -match '^[0-9a-fA-F]{64}$') {
                        return $d.ToLowerInvariant()
                    }
                }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($rel.body)) {
            $escaped = [regex]::Escape($ArchiveName)
            $m = [regex]::Match($rel.body, "([0-9a-fA-F]{64})\s+$escaped")
            if ($m.Success) {
                return $m.Groups[1].Value.ToLowerInvariant()
            }
        }
    } catch {
        # Fallback to HTML release notes below.
    }

    try {
        $html = (Invoke-WebRequest -Uri $ReleaseHtmlUrl -UseBasicParsing -TimeoutSec 30).Content
        $m = [regex]::Match($html, "BEGIN SHA win-$NormalizedArch[\s\S]{0,160}?([0-9a-fA-F]{64})")
        if ($m.Success) {
            return $m.Groups[1].Value.ToLowerInvariant()
        }
    } catch {
        # Caller handles missing upstream digest.
    }
    return ''
}

function Install-CacheHooks {
    $HookDir = 'C:\oskit-runner'
    $WinTemp = 'C:\Windows\Temp'
    New-Item -ItemType Directory -Force -Path $HookDir | Out-Null
    New-Item -ItemType Directory -Force -Path $WinTemp | Out-Null

    $HookCjs = @'
'use strict';
try {
  const u = process.env.RUNNERKIT_CACHE_URL;
  if (u) {
    const normalized = u.endsWith('/') ? u : u + '/';
    process.env.ACTIONS_CACHE_URL = normalized;
    process.env.ACTIONS_RESULTS_URL = normalized;
    if (process.env.RUNNERKIT_CACHE_TOKEN) {
      process.env.ACTIONS_RUNTIME_TOKEN = process.env.RUNNERKIT_CACHE_TOKEN;
    }
    if (process.env.ACTIONS_CACHE_SERVICE_V2 === undefined) {
      process.env.ACTIONS_CACHE_SERVICE_V2 = 'True';
    }
  }
} catch (_) {}
'@
    $StaticCjs = Join-Path $HookDir 'cache-redirect.cjs'
    $TempCjs = Join-Path $WinTemp 'rk-cache-hook.cjs'
    [System.IO.File]::WriteAllText($StaticCjs, $HookCjs, (New-Object System.Text.UTF8Encoding($false)))
    Copy-Item -Force -LiteralPath $StaticCjs -Destination $TempCjs

    $JobHookCmd = "@echo off`r`nif defined RUNNERKIT_CACHE_URL if defined GITHUB_ENV (`r`n  >>`"%GITHUB_ENV%`" echo RUNNERKIT_CACHE_URL=%RUNNERKIT_CACHE_URL%`r`n)`r`nexit /b 0`r`n"
    $StaticJobCmd = Join-Path $HookDir 'job-started-hook.cmd'
    $TempJobCmd = Join-Path $WinTemp 'rk-job-started.cmd'
    [System.IO.File]::WriteAllText($StaticJobCmd, $JobHookCmd, [System.Text.Encoding]::ASCII)
    Copy-Item -Force -LiteralPath $StaticJobCmd -Destination $TempJobCmd

    Write-RunnerLog "Installed RunnerKit L2 cache preload & job hooks in $HookDir"
}

function Write-Entrypoint {
    $EntryPath = Join-Path $InstallDir 'oskit-runner-entrypoint.cmd'
    $EntryLines = @(
        '@echo off'
        'setlocal EnableExtensions'
        "if not defined RUNNER_INSTALL_DIR set `"RUNNER_INSTALL_DIR=$InstallDir`""
        "if not defined RUNNER_CACHE_DIR set `"RUNNER_CACHE_DIR=$CacheDir`""
        'set "JIT_CONFIG=%RUNNERKIT_JIT_CONFIG%"'
        'set "EXTRA_ARGS="'
        ''
        ':parse_args'
        'if "%~1"=="" goto :args_done'
        'if /I "%~1"=="--jitconfig" ('
        '  if "%~2"=="" ('
        '    echo [oskit-runner-entrypoint] ERROR: --jitconfig requires a value 1>&2'
        '    exit /b 2'
        '  )'
        '  set "JIT_CONFIG=%~2"'
        '  shift'
        '  shift'
        '  goto :parse_args'
        ')'
        'set "_ARG=%~1"'
        'if /I "%_ARG:~0,12%"=="--jitconfig=" ('
        '  set "JIT_CONFIG=%_ARG:~12%"'
        '  shift'
        '  goto :parse_args'
        ')'
        'set "EXTRA_ARGS=%EXTRA_ARGS% "%~1""'
        'shift'
        'goto :parse_args'
        ''
        ':args_done'
        'if not defined JIT_CONFIG ('
        '  echo [oskit-runner-entrypoint] ERROR: missing --jitconfig or RUNNERKIT_JIT_CONFIG 1>&2'
        '  exit /b 2'
        ')'
        'if not exist "%RUNNER_INSTALL_DIR%\run.cmd" ('
        '  echo [oskit-runner-entrypoint] ERROR: "%RUNNER_INSTALL_DIR%\run.cmd" not found 1>&2'
        '  exit /b 1'
        ')'
        ''
        'for %%D in (toolcache cargo rustup gradle gomod gocache pnpm npm sccache uv homebrew) do ('
        '  if not exist "%RUNNER_CACHE_DIR%\%%D" mkdir "%RUNNER_CACHE_DIR%\%%D" 2>nul'
        ')'
        ''
        'if not exist "C:\Windows\Temp\rk-cache-hook.cjs" if exist "C:\oskit-runner\cache-redirect.cjs" ('
        '  copy /Y "C:\oskit-runner\cache-redirect.cjs" "C:\Windows\Temp\rk-cache-hook.cjs" >nul 2>nul'
        ')'
        'if not exist "C:\Windows\Temp\rk-job-started.cmd" if exist "C:\oskit-runner\job-started-hook.cmd" ('
        '  copy /Y "C:\oskit-runner\job-started-hook.cmd" "C:\Windows\Temp\rk-job-started.cmd" >nul 2>nul'
        ')'
        'if defined RUNNERKIT_CACHE_URL ('
        '  if not defined NODE_OPTIONS ('
        '    set "NODE_OPTIONS=--require C:\Windows\Temp\rk-cache-hook.cjs"'
        '  ) else ('
        '    echo(%NODE_OPTIONS%| findstr /I /C:"rk-cache-hook.cjs" >nul || set "NODE_OPTIONS=%NODE_OPTIONS% --require C:\Windows\Temp\rk-cache-hook.cjs"'
        '  )'
        '  if not defined ACTIONS_RUNNER_HOOK_JOB_STARTED set "ACTIONS_RUNNER_HOOK_JOB_STARTED=C:\Windows\Temp\rk-job-started.cmd"'
        ')'
        'set "RUNNERKIT_JIT_CONFIG="'
        ''
        'cd /d "%RUNNER_INSTALL_DIR%"'
        'call "%RUNNER_INSTALL_DIR%\run.cmd" --jitconfig "%JIT_CONFIG%" %EXTRA_ARGS%'
        'exit /b %ERRORLEVEL%'
    )
    [System.IO.File]::WriteAllText($EntryPath, ($EntryLines -join "`r`n") + "`r`n", [System.Text.Encoding]::ASCII)
    Write-RunnerLog "Installed entrypoint: $EntryPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
foreach ($sub in @('toolcache', 'cargo', 'rustup', 'gradle', 'gomod', 'gocache', 'pnpm', 'npm', 'sccache', 'uv', 'homebrew')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $CacheDir $sub) | Out-Null
}

$StagingDir = Join-Path ([System.IO.Path]::GetDirectoryName($InstallDir)) (".oskit-runner-stage-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null

try {
    $LocalArchive = ''
    $ExpectedDigest = $Sha256.Trim().ToLowerInvariant()
    $UnverifiedOk = ($AllowUnverified.Trim() -eq '1') -or ($AllowUnverified.Trim().ToLowerInvariant() -eq 'true')

    if (-not [string]::IsNullOrWhiteSpace($ZipPath)) {
        if (-not (Test-Path -LiteralPath $ZipPath)) {
            throw "Local zip archive not found: $ZipPath"
        }
        $LocalArchive = $ZipPath
        Write-RunnerLog "Using local runner archive: $LocalArchive"
        if ([string]::IsNullOrWhiteSpace($ExpectedDigest) -and (Test-Path -LiteralPath "$ZipPath.sha256")) {
            $ExpectedDigest = ((Get-Content -LiteralPath "$ZipPath.sha256" -TotalCount 1) -split '\s+')[0].Trim().ToLowerInvariant()
        }
    } else {
        $LocalArchive = Join-Path $StagingDir $ArchiveName
        Write-RunnerLog "Downloading $DownloadUrl"
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            & curl.exe -fsSL --retry 3 --retry-delay 2 -o $LocalArchive $DownloadUrl
            if ($LASTEXITCODE -ne 0) {
                throw "curl.exe failed downloading $DownloadUrl (exit $LASTEXITCODE)"
            }
        } else {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $DownloadUrl -OutFile $LocalArchive -UseBasicParsing
        }

        if ([string]::IsNullOrWhiteSpace($ExpectedDigest)) {
            $ExpectedDigest = Resolve-UpstreamSha256
            if (-not [string]::IsNullOrWhiteSpace($ExpectedDigest)) {
                Write-RunnerLog "Resolved upstream sha256: $ExpectedDigest"
            } elseif ($UnverifiedOk) {
                Write-RunnerLog 'Warning: upstream sha256 unavailable; continuing due to AllowUnverified'
            } else {
                throw "Could not resolve upstream sha256 for $ArchiveName; pass -Sha256 or -AllowUnverified 1"
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedDigest)) {
        if ($ExpectedDigest -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid SHA-256 digest: $ExpectedDigest"
        }
        $ActualDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $LocalArchive).Hash.ToLowerInvariant()
        if ($ActualDigest -ne $ExpectedDigest) {
            throw "SHA-256 mismatch for ${LocalArchive}: expected $ExpectedDigest, got $ActualDigest"
        }
        Write-RunnerLog "Verified sha256: $ActualDigest"
    }

    Write-RunnerLog "Extracting $ArchiveName into $InstallDir"
    if (Get-Command tar.exe -ErrorAction SilentlyContinue) {
        & tar.exe -xf $LocalArchive -C $InstallDir
        if ($LASTEXITCODE -ne 0) {
            Expand-Archive -LiteralPath $LocalArchive -DestinationPath $InstallDir -Force
        }
    } else {
        Expand-Archive -LiteralPath $LocalArchive -DestinationPath $InstallDir -Force
    }

    Install-CacheHooks
    Write-Entrypoint
    Write-RunnerLog "GitHub Actions runner v$NormalizedVersion (win-$NormalizedArch) ready in $InstallDir"
} finally {
    if (Test-Path -LiteralPath $StagingDir) {
        Remove-Item -LiteralPath $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
