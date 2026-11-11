# IoT Security Scanner v0.1.0

First public release: a standalone Windows command-line scanner. Download one
file, `iot-scanner.exe`, and run it. No Python, Nmap, or driver installation is
needed, and it does not need administrator rights.

> **Only scan networks and devices you own or have written permission to test.**
> Unauthorized scanning is illegal in most places.

## What it does

`iot-scanner.exe` is the scan-only command-line tool. It can:

- **Find devices** on your network with a TCP sweep.
- **Scan ports** on each device (21, 22, 23, 80, 443, 554, 8080, 8443, 9000 by
  default) and flag risky ones such as Telnet, FTP and unencrypted HTTP.
- **Classify devices** (router, camera, printer, and so on) from hostnames,
  web server headers and open ports.
- **Check for default passwords** on SSH, Telnet and web logins. It tries at
  most 5 passwords per service, waits between attempts and stops after 3
  failures in a row, to reduce the risk of locking an account.
- **Score each device** from 0 to 100 and label it low, medium, high or critical.
- **Save results** to a JSON file or a local SQLite database.

**Not in the exe:** the web dashboard. `iot-scanner.exe --web` prints a "not
available" message and exits. The dashboard runs from source or Docker; see the
README.

## How to run it

1. Download `iot-scanner.exe` and `iot-scanner.exe.sha256` from the release page.
2. Verify the download (see [Verify the SHA-256](#verify-the-sha-256)).
3. Open **PowerShell** or **Command Prompt** in the folder you downloaded to.
   Run it from a terminal rather than double-clicking: it is a console program,
   and a double-clicked window closes as soon as the scan ends.
4. Run a scan:

```powershell
# Find devices on your network (auto-detects your subnet)
.\iot-scanner.exe

# Find devices, scan their ports and classify them
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint

# Full check, as a dry run: lists which password tests WOULD run, attempts no logins
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check --dry-run -o results.json

# Full check for real: attempts default-password logins on your devices
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check -o results.json

# One device only
.\iot-scanner.exe -t 192.168.1.1 -p --vuln-check --dry-run
```

Replace `192.168.1.0/24` with your own network range. Run
`.\iot-scanner.exe --help` for every option.

The first start takes a few seconds while the exe unpacks itself. A scan of a
whole home network (a /24 range, 254 addresses) is slow: every address is tried
in turn, so expect 10 minutes or more before results appear. Leave it running.
Scanning a single device with `-t` takes seconds.

### Windows SmartScreen

The exe is unsigned, so the first time you run it Windows may show a blue
**"Windows protected your PC"** window:

1. Click **More info**.
2. Check that the app name is `iot-scanner.exe`.
3. Click **Run anyway**.

Only do this after the SHA-256 check below has passed. If there is no
**Run anyway** button, or Windows blocks the file outright, right-click the
exe, choose **Properties**, tick **Unblock** at the bottom of the General tab,
and click **OK**.

### Verify the SHA-256

Checking the hash confirms that the file you downloaded is the file that was
published. In PowerShell, in the folder containing both downloads:

```powershell
Get-FileHash .\iot-scanner.exe -Algorithm SHA256
Get-Content .\iot-scanner.exe.sha256
```

The 64-character hash printed by the first command must match the hash in the
`.sha256` file (upper or lower case does not matter). To have PowerShell
compare them for you:

```powershell
(Get-FileHash .\iot-scanner.exe -Algorithm SHA256).Hash -eq ((Get-Content .\iot-scanner.exe.sha256) -split ' ')[0]
```

This prints `True` when they match. In Command Prompt,
`certutil -hashfile iot-scanner.exe SHA256` prints the same hash.

**If the hashes do not match, do not run the file.** Delete it and download it
again.

## Known limitations

- **The exe is unsigned.** Windows SmartScreen warns about it (steps above), and
  some antivirus products may flag or quarantine it, as they sometimes do with
  unsigned programs packaged this way.
- **No MAC address or vendor data.** Devices are found with a TCP sweep, not ARP,
  so the `MAC` and `Vendor` fields are always empty.
- **Quiet devices can be missed.** A device is only found if it answers on one of
  ports 80, 443, 22, 23 or 445. A device with all of those filtered will not
  appear.
- **No web dashboard in the exe** (see above).
- **No CVE lookup in the exe.** The NVD CVE lookup is part of the dashboard only.
  It is also not producing findings in this release, because the scanner does
  not yet detect service versions for it to match
  ([#13](https://github.com/pminhas24/iot-security-scanner/issues/13)).
  Findings in this release come from the default-password and risky-port checks.
- **No service version detection.** Open ports are named from a fixed port table;
  the product and version fields are empty.
- **Subnet auto-detection assumes a /24 network.** Pass `-r` for anything else.
- **SQLite only.** The `--db-type postgresql` option is not supported in the exe.
- **Windows only.** There is no macOS or Linux build.
