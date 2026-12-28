<#
.SYNOPSIS
    Portable launcher for RateWatch AI on Windows (zero hardcoded paths).
.DESCRIPTION
    Works from ANY folder on ANY Windows machine. Automatically detects if .venv
    is missing or was moved from another folder, sets up dependencies, creates .env
    from .env.example if needed, and runs RateWatch AI.
.EXAMPLE
    .\start.ps1                      # Launches background scheduler + local Web UI
    .\start.ps1 list                 # Lists monitored sites and schedules
    .\start.ps1 doctor --check-api   # Runs security & live Gemini API check
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RateWatchArgs
)

$ErrorActionPreference = "Stop"

# Dynamically resolve the folder containing this script (never hardcoded)
$ProjectRoot = $PSScriptRoot
$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$PyVenvCfg = Join-Path $VenvDir "pyvenv.cfg"
$Requirements = Join-Path $ProjectRoot "requirements.txt"
$EnvFile = Join-Path $ProjectRoot ".env"
$EnvExample = Join-Path $ProjectRoot ".env.example"

# Detect if .venv is missing OR was moved from another directory (broken absolute paths in pyvenv.cfg)
$NeedsVenv = $false
if (-not (Test-Path $VenvPython)) {
    $NeedsVenv = $true
} elseif (Test-Path $PyVenvCfg) {
    $cfgText = Get-Content -Raw $PyVenvCfg
    if ($cfgText -match "(?m)^command\s*=\s*(.+)$") {
        $recordedCmd = $Matches[1]
        if ($recordedCmd -notlike "*$VenvDir*") {
            Write-Host "[RateWatch AI] Detected moved folder - rebuilding portable virtual environment..." -ForegroundColor Yellow
            Remove-Item -Recurse -Force $VenvDir
            $NeedsVenv = $true
        }
    }
}

if ($NeedsVenv) {
    $SysPython = Get-Command python -ErrorAction SilentlyContinue
    if (-not $SysPython) {
        Write-Error "Python 3.10+ was not found on PATH. Install Python and re-run .\start.ps1."
        exit 1
    }
    Write-Host "[RateWatch AI] Creating virtual environment in $VenvDir..." -ForegroundColor Cyan
    & $SysPython.Source -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[RateWatch AI] Installing free dependencies from requirements.txt..." -ForegroundColor Cyan
    & $VenvPython -m pip install -r $Requirements
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path $EnvFile) -and (Test-Path $EnvExample)) {
    Copy-Item $EnvExample $EnvFile
    Write-Host "[RateWatch AI] Created .env from .env.example." -ForegroundColor Yellow
    Write-Host "               Open .env and add your free GEMINI_API_KEY before running discovery." -ForegroundColor Yellow
}

if (-not $RateWatchArgs -or $RateWatchArgs.Count -eq 0) {
    $RateWatchArgs = @("daemon", "--with-ui")
}

# If starting the Web Dashboard, cleanly stop any stale RateWatch python process still holding the port
$LaunchingWeb = ($RateWatchArgs -contains "ui") -or (($RateWatchArgs -contains "daemon") -and ($RateWatchArgs -contains "--with-ui"))
if ($LaunchingWeb) {
    $WebPort = 8765
    if (Test-Path $EnvFile) {
        $portLine = Get-Content $EnvFile | Select-String -Pattern "^\s*WEB_PORT\s*=\s*(\d+)" | Select-Object -Last 1
        if ($portLine) { $WebPort = [int]$portLine.Matches[0].Groups[1].Value }
    }
    try {
        $listeners = Get-NetTCPConnection -LocalPort $WebPort -State Listen -ErrorAction SilentlyContinue
        foreach ($conn in $listeners) {
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $($conn.OwningProcess)" -ErrorAction SilentlyContinue
            if ($proc -and $proc.CommandLine -like "*ratewatch*") {
                Write-Host "[RateWatch AI] Stopping previous RateWatch instance (PID $($conn.OwningProcess)) on port $WebPort..." -ForegroundColor Yellow
                Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 400
            }
        }
    } catch {
        # Fallback cleanly if Get-NetTCPConnection is restricted by VM policy
    }
}

Push-Location $ProjectRoot
try {
    & $VenvPython -m ratewatch @RateWatchArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
