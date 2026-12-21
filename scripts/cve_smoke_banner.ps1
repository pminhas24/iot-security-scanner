<#
.SYNOPSIS
    Pretend to be a known-vulnerable service on this machine, so the
    scanner's CVE lookup can be smoke-tested end to end without needing
    a real out-of-date device.

.DESCRIPTION
    Listens on 127.0.0.1 only (nothing on the network can reach it) and
    answers every connection with one line:

        Server: Apache/2.4.49

    The scanner reads that as "Apache 2.4.49", looks it up in the NVD
    database, and should report several CVEs as "may be affected (based
    on version)". Apache 2.4.49 is used because NVD lists many CVEs for
    it, including CRITICAL ones.

    No real Apache is involved and nothing here is vulnerable: it is a
    text banner and nothing else. The port is not one the scanner tests
    passwords on, so no logins are attempted against it.

    Leave this window running, run the scan from a second window (see
    docs/SMOKE_TEST.md), then press Ctrl+C here or wait for it to stop.

.PARAMETER Port
    TCP port to listen on. Default 8022.

.PARAMETER Seconds
    Stop by itself after this many seconds. Default 600.

.EXAMPLE
    powershell -File scripts\cve_smoke_banner.ps1
#>

param(
    [int]$Port = 8022,
    [int]$Seconds = 600
)

$ErrorActionPreference = 'Stop'

$banner = [System.Text.Encoding]::ASCII.GetBytes("Server: Apache/2.4.49`r`n")
$listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()

Write-Host "Fake 'Apache 2.4.49' banner on 127.0.0.1:$Port for $Seconds seconds."
Write-Host "In another window, run:"
Write-Host "  .\iot-scanner.exe -t 127.0.0.1 -p --ports $Port --vuln-check"
Write-Host "Press Ctrl+C to stop."

$deadline = (Get-Date).AddSeconds($Seconds)
$served = 0
try {
    while ((Get-Date) -lt $deadline) {
        if (-not $listener.Pending()) {
            Start-Sleep -Milliseconds 100
            continue
        }
        $client = $listener.AcceptTcpClient()
        try {
            $stream = $client.GetStream()
            $stream.Write($banner, 0, $banner.Length)
            $stream.Flush()
            $served++
            Write-Host "  connection $served answered"
        } catch {
            # The scanner's port probe connects and hangs up at once; a
            # failed write to that connection is expected and harmless.
        } finally {
            $client.Close()
        }
    }
} finally {
    $listener.Stop()
    Write-Host "Stopped after answering $served connection(s)."
}
