<#
.SYNOPSIS
    Fast local proxy for #5: run the built iot-scanner.exe with Python
    stripped from PATH/PYTHONHOME/PYTHONPATH, to catch anything that
    accidentally shells out to `python` or relies on it being importable
    from outside the frozen bundle.

.DESCRIPTION
    This is the FAST PROXY only, not the full #5 verification. The real
    criterion is running the exe inside a genuinely Python-free OS
    (Windows Sandbox) -- see docs/smoke-test.md for that procedure. This
    script only proves the exe doesn't reach for a `python`/`py` binary
    on PATH; it can't prove the exe carries every DLL/runtime dependency
    a truly clean OS would be missing (fresh VC++ redistributables,
    etc.) -- Sandbox is the only environment that actually tests that.

.PARAMETER ExePath
    Path to the built exe. Defaults to dist\iot-scanner.exe relative to
    the repo root.

.EXAMPLE
    powershell -File scripts\smoke_test_no_python.ps1
#>

param(
    [string]$ExePath = "$PSScriptRoot\..\dist\iot-scanner.exe"
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $ExePath)) {
    Write-Error "Exe not found at $ExePath -- build it first (see docs/packaging.md)."
    exit 1
}
$ExePath = (Resolve-Path $ExePath).Path

# Strip every PATH entry that contains a python/py launcher executable,
# and unset the two env vars that let Python resolve its stdlib/site
# packages from outside a frozen bundle.
$pythonBinNames = @('python.exe', 'python3.exe', 'py.exe')
$keptPaths = @()
foreach ($dir in ($env:Path -split ';')) {
    if ([string]::IsNullOrWhiteSpace($dir)) { continue }
    $hasPython = $false
    foreach ($name in $pythonBinNames) {
        if (Test-Path (Join-Path $dir $name)) { $hasPython = $true; break }
    }
    if (-not $hasPython) { $keptPaths += $dir }
}
$env:Path = ($keptPaths -join ';')
Remove-Item Env:\PYTHONHOME -ErrorAction SilentlyContinue
Remove-Item Env:\PYTHONPATH -ErrorAction SilentlyContinue

Write-Host "PATH scrubbed of python/py launchers. Confirming:"
foreach ($name in $pythonBinNames) {
    $found = Get-Command $name -ErrorAction SilentlyContinue
    if ($found) {
        Write-Error "$name is STILL resolvable on PATH at $($found.Source) -- scrub failed."
        exit 1
    }
}
Write-Host "  OK -- no python/py launcher resolvable on PATH."

# A dry run never loads the SSH library (#22), so prove here that the exe
# can. This opens no connection and attempts no login.
Write-Host "`nRunning: $ExePath --self-test"
$selfTest = & $ExePath --self-test
$selfTestExit = $LASTEXITCODE
$selfTest | Write-Host
if ($selfTestExit -ne 0 -or -not ($selfTest -match 'Self-test passed')) {
    Write-Error "--self-test exited $selfTestExit -- a bundled library does not load -- FAIL"
    exit 1
}

$outJson = Join-Path $PSScriptRoot '..\dist\smoke-test-no-python.json'
if (Test-Path $outJson) { Remove-Item $outJson }

Write-Host "`nRunning: $ExePath -t 127.0.0.1 -p --vuln-check --dry-run -o `"$outJson`""
& $ExePath -t 127.0.0.1 -p --vuln-check --dry-run -o $outJson
$exitCode = $LASTEXITCODE

if ($exitCode -ne 0) {
    Write-Error "exe exited $exitCode -- FAIL"
    exit 1
}
if (-not (Test-Path $outJson)) {
    Write-Error "no JSON output written at $outJson -- FAIL"
    exit 1
}

$data = Get-Content $outJson -Raw | ConvertFrom-Json
if (-not $data -or $data.Count -lt 1) {
    Write-Error "JSON output is empty/invalid -- FAIL"
    exit 1
}
if (-not $data[0].vulnerability_report) {
    Write-Error "no vulnerability_report in output -- --vuln-check --dry-run did not run -- FAIL"
    exit 1
}

Write-Host "`nPASS -- exe ran discovery + port scan + --vuln-check --dry-run with no python/py on PATH,"
Write-Host "        exit 0, and wrote valid JSON with a populated vulnerability_report."
exit 0
