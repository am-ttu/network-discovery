<#
.SYNOPSIS
    Build netdiscover.exe as a self-contained Windows binary.

.DESCRIPTION
    One-click build script. Run from the project root on a Windows machine with
    Python 3.10+ installed. Produces dist\netdiscover.exe which can be copied to
    any Windows machine (no Python required on the target).

.NOTES
    Prerequisites on the BUILD machine:
      1. Python 3.10 or newer — https://www.python.org/downloads/
         (Check "Add Python to PATH" during install.)
      2. (Optional, strongly recommended) Visual C++ Build Tools.
         Only needed if impacket's dependencies need to compile a C extension.
         https://visualstudio.microsoft.com/visual-cpp-build-tools/

    Prerequisites on the RUN machine (wherever you copy netdiscover.exe):
      - Npcap — https://nmap.org/npcap/  (for ARP scans)
        Check "Install Npcap in WinPcap API-compatible Mode" during install.
      - Administrator privileges when running (needed for ARP + ICMP)
      - Nothing else. No Python required.

.EXAMPLE
    .\build-windows.ps1
    .\build-windows.ps1 -Clean       # wipe build/dist/venv before building
    .\build-windows.ps1 -SkipImpacket  # build without impacket (smaller exe)
#>

[CmdletBinding()]
param(
    [switch]$Clean,
    [switch]$SkipImpacket
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

function Write-Step { param($msg) Write-Host "`n[*] $msg" -ForegroundColor Cyan }
function Write-Ok   { param($msg) Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Warn { param($msg) Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Err  { param($msg) Write-Host "[-] $msg" -ForegroundColor Red }

# -----------------------------------------------------------------------------
# Pre-flight
# -----------------------------------------------------------------------------

Write-Step "Checking Python"
try {
    $pyVersion = & python --version 2>&1
    if ($LASTEXITCODE -ne 0) { throw "python not found" }
    Write-Ok "Found: $pyVersion"
} catch {
    Write-Err "Python 3.10+ not found in PATH. Install from https://python.org/downloads and re-run."
    exit 1
}

$pyMajorMinor = [version]((& python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"))
if ($pyMajorMinor -lt [version]"3.10") {
    Write-Err "Python $pyMajorMinor is too old. Need 3.10 or newer."
    exit 1
}

if ($Clean) {
    Write-Step "Cleaning previous build artifacts"
    foreach ($d in @('build', 'dist', 'venv', '__pycache__')) {
        if (Test-Path $d) {
            Remove-Item -Recurse -Force $d
            Write-Host "    removed $d"
        }
    }
}

# -----------------------------------------------------------------------------
# Virtual environment
# -----------------------------------------------------------------------------

Write-Step "Creating virtual environment"
if (-not (Test-Path 'venv')) {
    & python -m venv venv
    if ($LASTEXITCODE -ne 0) { Write-Err "venv creation failed"; exit 1 }
}
$pip = Join-Path $ProjectRoot 'venv\Scripts\pip.exe'
$py  = Join-Path $ProjectRoot 'venv\Scripts\python.exe'
$pyi = Join-Path $ProjectRoot 'venv\Scripts\pyinstaller.exe'

Write-Ok "venv ready"

# -----------------------------------------------------------------------------
# Dependencies
# -----------------------------------------------------------------------------

Write-Step "Upgrading pip"
& $py -m pip install --upgrade pip wheel setuptools | Out-Null

Write-Step "Installing runtime dependencies"
# Core + reporting + discovery + enumeration
$pkgs = @(
    "psutil>=5.9", "rich>=13.7", "requests>=2.31",
    "openpyxl>=3.1", "cryptography>=42",
    "scapy>=2.5",
    "ldap3>=2.9", "dnspython>=2.6",
    "mac-vendor-lookup>=0.1.12", "pysnmp>=4.4",
    "pywinrm>=0.4", "requests-ntlm>=1.2"
)
foreach ($p in $pkgs) {
    & $pip install $p
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Failed to install $p"
        exit 1
    }
}

if (-not $SkipImpacket) {
    Write-Step "Installing impacket (may take a minute)"
    & $pip install impacket
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "impacket failed to install. Re-run with -SkipImpacket to build without it."
        Write-Warn "You'll lose anonymous SMB share enumeration and WMI-over-DCOM credentialed probes,"
        Write-Warn "but every other feature still works."
        exit 1
    }
}

Write-Step "Installing PyInstaller"
& $pip install "pyinstaller>=6.0"
if ($LASTEXITCODE -ne 0) { Write-Err "PyInstaller install failed"; exit 1 }

# -----------------------------------------------------------------------------
# Build
# -----------------------------------------------------------------------------

Write-Step "Building netdiscover.exe (this takes 2-5 minutes)"
& $pyi --clean netdiscover.spec
if ($LASTEXITCODE -ne 0) {
    Write-Err "PyInstaller build failed. Check the output above."
    exit 1
}

# -----------------------------------------------------------------------------
# Verify
# -----------------------------------------------------------------------------

$exePath = Join-Path $ProjectRoot 'dist\netdiscover.exe'
if (-not (Test-Path $exePath)) {
    Write-Err "Build finished but $exePath is missing. Check the PyInstaller log."
    exit 1
}

$exeSize = [math]::Round((Get-Item $exePath).Length / 1MB, 1)
Write-Step "Verifying binary"
& $exePath --version
if ($LASTEXITCODE -ne 0) {
    Write-Err "Binary built but won't execute. Check antivirus quarantine first."
    exit 1
}

Write-Host ""
Write-Ok "============================================================"
Write-Ok "Build complete!"
Write-Ok "  File:  $exePath"
Write-Ok "  Size:  $exeSize MB"
Write-Ok "============================================================"
Write-Host ""
Write-Host "To use on a client site:" -ForegroundColor Cyan
Write-Host "  1. Install Npcap on the machine you'll run it from"
Write-Host "     (https://nmap.org/npcap/ — check 'WinPcap API-compatible Mode')"
Write-Host "  2. Copy netdiscover.exe to a USB stick"
Write-Host "  3. Run from an admin PowerShell/cmd:"
Write-Host "       netdiscover.exe"
Write-Host "       netdiscover.exe 192.168.1.0/24 --domain client.lan"
Write-Host "       netdiscover.exe 10.0.0.0/24 --creds svc_it:@ --exports"
Write-Host ""
Write-Host "Output lands in netdiscover-report\ beside the exe." -ForegroundColor Cyan
