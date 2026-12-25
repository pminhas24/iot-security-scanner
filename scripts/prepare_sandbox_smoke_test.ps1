<#
.SYNOPSIS
    Generates a ready-to-run Windows Sandbox config for the TRUE #5
    verification: does the built exe run a real scan inside a genuinely
    Python-free OS.

.DESCRIPTION
    Windows Sandbox needs a GUI/interactive session to launch (double-
    click the .wsb file), so this script prepares everything but does
    not (can't) start the sandbox itself. Run this once per exe build,
    then follow the printed instructions.

    What it generates:
      - dist\sandbox_run.bat        -- runs inside the sandbox at logon,
                                        does the scan, writes a
                                        PASS/FAIL marker + the JSON
                                        output to the writable mapped
                                        folder.
      - scripts\sandbox-smoke-test.generated.wsb
                                     -- the Sandbox config, with real
                                        absolute host paths substituted
                                        in (Sandbox needs a literal
                                        path, not a template).

.EXAMPLE
    powershell -File scripts\prepare_sandbox_smoke_test.ps1
    # then double-click scripts\sandbox-smoke-test.generated.wsb
#>

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$distDir = Join-Path $repoRoot 'dist'
$outDir = Join-Path $distDir 'sandbox-out'

if (-not (Test-Path (Join-Path $distDir 'iot-scanner.exe'))) {
    Write-Error "dist\iot-scanner.exe not found -- build it first (see docs/packaging.md)."
    exit 1
}
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if (Test-Path (Join-Path $outDir 'RESULT.txt')) {
    Remove-Item (Join-Path $outDir 'RESULT.txt')
}

# Logon script run INSIDE the sandbox. Everything here executes on a
# clean Windows image with no Python, no nmap, no Npcap -- the whole
# point of this check.
$batContent = @'
@echo off
setlocal
set OUT=C:\scan-only-out
set EXE=C:\scan-only-build\iot-scanner.exe

echo Sandbox smoke test starting > %OUT%\RESULT.txt
where python >> %OUT%\RESULT.txt 2>&1
if %ERRORLEVEL% EQU 0 (
    echo FAIL: python is on PATH inside the sandbox -- this is not a clean-Python-free check >> %OUT%\RESULT.txt
    exit /b 1
)
echo Confirmed: no python on PATH inside sandbox >> %OUT%\RESULT.txt

rem A dry run never loads the SSH library (#22), so prove here that the exe can.
%EXE% --self-test > %OUT%\self-test.txt 2>&1
set SELFTEST=%ERRORLEVEL%
type %OUT%\self-test.txt >> %OUT%\RESULT.txt
if %SELFTEST% NEQ 0 (
    echo FAIL: --self-test exited nonzero, a bundled library does not load >> %OUT%\RESULT.txt
    exit /b 1
)
findstr /C:"Self-test passed" %OUT%\self-test.txt >nul
if %ERRORLEVEL% NEQ 0 (
    echo FAIL: --self-test did not report success >> %OUT%\RESULT.txt
    exit /b 1
)

%EXE% -t 127.0.0.1 -p --vuln-check --dry-run -o %OUT%\scan-result.json >> %OUT%\RESULT.txt 2>&1
set EXITCODE=%ERRORLEVEL%
echo exe exit code: %EXITCODE% >> %OUT%\RESULT.txt

if %EXITCODE% NEQ 0 (
    echo FAIL: exe exited nonzero >> %OUT%\RESULT.txt
    exit /b 1
)
if not exist %OUT%\scan-result.json (
    echo FAIL: no JSON output written >> %OUT%\RESULT.txt
    exit /b 1
)
findstr /C:"vulnerability_report" %OUT%\scan-result.json >nul
if %ERRORLEVEL% NEQ 0 (
    echo FAIL: no vulnerability_report in JSON output -- vuln-check did not run >> %OUT%\RESULT.txt
    exit /b 1
)
echo PASS >> %OUT%\RESULT.txt
'@
Set-Content -Path (Join-Path $distDir 'sandbox_run.bat') -Value $batContent -Encoding ASCII

$wsbContent = @"
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$distDir</HostFolder>
      <SandboxFolder>C:\scan-only-build</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$outDir</HostFolder>
      <SandboxFolder>C:\scan-only-out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd /c C:\scan-only-build\sandbox_run.bat</Command>
  </LogonCommand>
</Configuration>
"@
$wsbPath = Join-Path $PSScriptRoot 'sandbox-smoke-test.generated.wsb'
Set-Content -Path $wsbPath -Value $wsbContent -Encoding UTF8

Write-Host "Generated:"
Write-Host "  $($distDir)\sandbox_run.bat"
Write-Host "  $wsbPath"
Write-Host ""
Write-Host "Next (requires Windows Sandbox feature enabled + a GUI session):"
Write-Host "  1. Double-click $wsbPath"
Write-Host "  2. Wait for the sandbox desktop to appear and the logon command to finish (a few seconds)"
Write-Host "  3. Check $($outDir)\RESULT.txt on the HOST -- last line must be 'PASS'"
Write-Host "  4. Close the sandbox window (state does not persist between runs)"
