<#
.SYNOPSIS
    Build the standalone one-file exe from iot-scanner.spec and print its
    SHA-256 (#12).

.DESCRIPTION
    Runs PyInstaller against iot-scanner.spec with --clean, then hashes
    dist\iot-scanner.exe and writes the hash to
    dist\iot-scanner.exe.sha256 in the "<hash>  <filename>" format, ready
    to attach to a GitHub Release next to the exe.

    This script only builds and hashes. It does not smoke-test the exe
    (see docs/SMOKE_TEST.md) and it never publishes anything: pushing,
    tagging and creating the GitHub Release are manual steps.

    Every build produces a different exe and therefore a different hash.
    The hash you publish must be the hash of the exact file you upload.

.PARAMETER PyInstaller
    Path to the PyInstaller executable. Defaults to the project venv's
    copy, which is the environment that has every bundled dependency
    (paramiko, cryptography, bcrypt, PyNaCl) installed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\release.ps1
#>

param(
    [string]$PyInstaller = "$PSScriptRoot\..\venv\Scripts\pyinstaller.exe"
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$spec = Join-Path $repoRoot 'iot-scanner.spec'
$exe = Join-Path $repoRoot 'dist\iot-scanner.exe'
$shaFile = "$exe.sha256"

if (-not (Test-Path $PyInstaller)) {
    Write-Error ("PyInstaller not found at $PyInstaller -- install it with " +
        "venv\Scripts\pip.exe install -r requirements-build.txt (see docs/packaging.md).")
    exit 1
}
if (-not (Test-Path $spec)) {
    Write-Error "Spec file not found at $spec."
    exit 1
}

# Remove the previous exe and hash first, so a build that fails part-way
# can never leave a stale exe behind to be hashed and shipped by mistake.
foreach ($stale in @($exe, $shaFile)) {
    if (Test-Path $stale) { Remove-Item $stale -Force }
}

Write-Host "Building $exe from iot-scanner.spec ..."
Push-Location $repoRoot
try {
    & $PyInstaller --clean --noconfirm $spec
    $buildExit = $LASTEXITCODE
} finally {
    Pop-Location
}

if ($buildExit -ne 0) {
    Write-Error "PyInstaller exited $buildExit -- build FAILED, nothing to hash."
    exit 1
}
if (-not (Test-Path $exe)) {
    Write-Error "PyInstaller exited 0 but $exe does not exist -- build FAILED."
    exit 1
}

$hash = (Get-FileHash -Path $exe -Algorithm SHA256).Hash.ToLower()
$sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 1)

# "<hash>  <filename>" (two spaces) is the sha256sum format, so the file
# can be checked with `sha256sum -c` as well as read by eye.
Set-Content -Path $shaFile -Value "$hash  iot-scanner.exe" -Encoding ASCII

Write-Host ""
Write-Host "Build OK"
Write-Host "  exe:     $exe ($sizeMb MB)"
Write-Host "  SHA-256: $hash"
Write-Host "  written: $shaFile"
Write-Host ""
Write-Host "Next: smoke-test this exact file (docs/SMOKE_TEST.md) before releasing it."
exit 0
