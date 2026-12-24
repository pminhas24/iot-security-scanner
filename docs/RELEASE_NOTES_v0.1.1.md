# IoT Security Scanner v0.1.1

A bug-fix release of the standalone Windows command-line scanner. A check that
failed or never ran no longer looks like a clean result, so if you used v0.1.0,
scan again with this version. Download one
file, `iot-scanner.exe`, and run it. No Python, Nmap, or driver installation is
needed, and it does not need administrator rights.

> **Only scan networks and devices you own or have written permission to test.**
> Unauthorized scanning is illegal in most places.

## What changed since v0.1.0

**Results you can trust**

- **Not assessed.** A device that did not answer, or whose checks failed or did
  not run, can now be marked "not assessed" with the reason, instead of LOW.
- **One odd device no longer stops the scan.** Its error is shown and the other
  devices are still checked. The JSON file is written before the database.
- Each device has a `Password check:` line that says what was tried, and the
  `CVE check:` line counts open ports that could not be identified.

**Known vulnerabilities**

- **OpenSSH for Windows** is recognised and looked up. v0.1.0 could wrongly say
  `no known CVEs found` for it.
- Software that gives its name but no version is reported as not checked.
- A CVE recorded only for another operating system is listed with lower
  confidence.

**Finding devices**

- Devices on your own network that answer on none of the tried ports can now be
  found through the computer's ARP table, without administrator rights.
- MAC addresses and maker names are filled in for devices on your own network.

**Default passwords**

- The scanner now tries `admin/admin`, `root/root` and `pi/raspberry`, and stops
  after **3 failed logins per device**, counted across all its services.
- A device that seems to accept any password is reported as inconclusive. v0.1.0
  could report a default password that did not work, mostly on Telnet.

**Safety**

- Requests to scanned devices never use this computer's proxy or saved logins,
  are limited in size and time, and do not follow a device to another address.
- Wrong `--ports` values are refused before the scan starts.
- `--self-test` checks that the download works on your computer. It opens no
  connection.
- In the dashboard (source and Docker): requests under an unknown host name are
  refused, and a failed settings save is shown.

## What it does

`iot-scanner.exe` is the scan-only command-line tool. It can:

- **Find devices** on your network with a TCP sweep and the computer's ARP table,
  with their MAC address and maker where these can be known.
- **Scan ports** on each device (21, 22, 23, 80, 443, 554, 8080, 8443, 9000 by
  default) and flag risky ones such as Telnet, FTP and unencrypted HTTP.
- **Classify devices** (router, camera, printer, and so on) from hostnames,
  web server headers and open ports.
- **Check for default passwords** on SSH, Telnet and HTTP Basic logins. It waits
  between attempts and stops after 3 failed logins per device, to reduce the
  risk of locking an account. Login forms on web pages are not tested.
- **Check for known vulnerabilities (CVEs).** It reads what software and version
  each open port announces (SSH, FTP and plain-HTTP web servers) and looks it up
  in the public NVD vulnerability database. See
  [Known-vulnerability check](#known-vulnerability-cve-check).
- **Score each device** from 0 to 100 and label it low, medium, high or critical,
  or "not assessed" if it could not be checked. A device with any critical finding is
  rated at least high (lower-confidence CVE findings excepted, see below).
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
# and looks up known vulnerabilities (needs internet access)
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check -o results.json

# The same, but without the known-vulnerability lookup (nothing leaves your network)
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check --no-cve-lookup

# One device only
.\iot-scanner.exe -t 192.168.1.1 -p --vuln-check --dry-run
```

Replace `192.168.1.0/24` with your own network range. Run
`.\iot-scanner.exe --help` for every option.

### How long it takes

The first start takes a few seconds while the exe unpacks itself.

A scan of a whole home network (a /24 range, 254 addresses) is slow, because
every address is tried in turn:

- **Finding devices: about 10 minutes.** The scanner prints progress as it goes,
  for example `64/254 addresses checked, 3 device(s) found`, and names each
  device as soon as it finds it.
- **Checking the devices it found: a few more minutes.** Port scans, password
  tests and the known-vulnerability lookup each take a few seconds per device.
  The lookup adds about 6 seconds for each different piece of software found.
- **In total, expect roughly 10 to 20 minutes.** Leave it running.

Scanning a single device with `-t` takes well under a minute. These times are
worked out from the scanner's timeouts, not measured on your network.

### Known-vulnerability (CVE) check

When you run `-p --vuln-check` (and not `--dry-run`), the scanner looks up each
piece of software it identifies in the public
[NVD](https://nvd.nist.gov/) vulnerability database.

**What leaves your network:** only the product name and version of each
identified service, for example `OpenSSH 8.9p1`, sent to
`services.nvd.nist.gov`. No addresses or device names. Add `--no-cve-lookup`
to switch it off.

**Reading the result.** Each device shows a `CVE check:` line, and the same
text is saved as `cve_check` in the JSON file. Read it before trusting an empty
list: it tells you whether the device was actually looked up. Even a lookup
that finds nothing is not a clean bill of health (see
[Known limitations](#known-limitations)):

| The line says | It means |
|---|---|
| `... checked, may be affected by M CVE(s)` | Known vulnerabilities are recorded for the software version the device announced. They are listed under the device as `cve_match` or `cve_possible`. |
| `... checked, no known CVEs found` | The lookup worked and the database listed nothing for those versions. It does **not** prove the device is safe. |
| `INCOMPLETE - lookup unavailable ...` | The database could not be reached, was too busy, or has no record of that exact version. Those services were **not** checked. Run the scan again later (a version the database does not list will stay unchecked). |
| `N open port(s) not identified, so NOT checked` | Those ports did not say what software runs on them, so there was nothing to look up. This can follow one of the lines above. |
| `skipped (...)` | You ran with `--dry-run` or `--no-cve-lookup`. |
| `not run - no port scan (add -p)` | You used `--vuln-check` without `-p`. Add `-p`. |

If the lookup was unavailable, the device also shows a line beginning
`[INFO] cve_lookup_unavailable`, and the summary at the end says
`CVE lookup unavailable: N device(s)`. A low risk score on such a device is not
a pass.

**How sure is a match?** The scanner compares version numbers; it never tries
to exploit anything. So every finding reads "may be affected":

- `cve_match` - `may be affected (based on version)`: the database's version
  rules for that software cover the version the device announced. A CRITICAL
  one rates the device at least HIGH.
- `cve_possible` - lower confidence. Either the device runs a distribution
  build (Ubuntu, Debian and similar, shown as `(Ubuntu build)`), which may
  already be patched without a new version number
  (`may be affected - Ubuntu may have backported fixes`), or the match is a
  loose one. These add little to the risk score and never rate a device HIGH
  by themselves; a CRITICAL version match on a distribution build rates it at least MEDIUM.

At most 5 CVEs are listed per port (version matches before lower-confidence
ones, then the most severe first), with a `+N more`
note saying how many others exist.
Either kind means "check this device", not proof of a problem.

### Password check

Each device also shows a `Password check:` line (`password_check` in the JSON
file). It says for each login service whether the passwords were refused, or why
it was not tested. Because of the limit of 3 failed logins, a device with SSH
usually has only SSH tested, and its Telnet or web login is listed as not
tested. On Telnet and HTTP one of the 3 is a made-up login, which shows whether
the device refuses wrong passwords at all, so `pi/raspberry` is only tried on SSH.

### Windows SmartScreen

The exe is unsigned, so the first time you run it Windows may show a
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

The SHA-256 of the published `iot-scanner.exe` is:

```
SHA-256-PLACEHOLDER
```

**If the hashes do not match, do not run the file.** Delete it and download it
again.

## Known limitations

- **The exe is unsigned.** Windows SmartScreen warns about it (steps above), and
  some antivirus products may flag or quarantine it, as they sometimes do with
  unsigned programs packaged this way.
- **MAC addresses and makers are only known on your own network**, not for devices
  behind another router. Phones often use a random address, which has no maker.
- **Some devices can still be missed**: ones that are asleep, on another subnet, or
  behind a Wi-Fi extender that answers for them.
- **The default-password check is narrow.** Three pairs, at most 3 failed logins
  per device, and only SSH, Telnet and HTTP Basic logins.
- **Only TCP ports are checked**, and only the ones listed above unless you pass
  `--ports`.
- **No web dashboard in the exe** (see above).
- **The known-vulnerability check is partial.** It only covers software that
  announces its name and version: SSH, FTP and plain-HTTP web servers. Anything
  behind encryption (ports 443 and 8443) is not identified and not checked. A
  match is a version comparison only, so a patched device can still be
  listed; distribution builds are only recognised when the banner names the
  distribution. "No known CVEs found" does not mean a device is safe.
- **CVEs for OpenSSH for Windows are lower confidence.** They are looked up under
  the general OpenSSH product, and Microsoft numbers and patches its own builds.
- **The known-vulnerability check needs internet access.** Without it, devices
  are marked `CVE lookup unavailable` rather than clean.
- **Scans are slow.** About 10 minutes to find the devices on a /24 network (see
  [How long it takes](#how-long-it-takes)).
- **Subnet auto-detection assumes a /24 network.** Pass `-r` for anything else.
- **SQLite only.** The `--db-type postgresql` option is not supported in the exe.
- **Windows only.** There is no macOS or Linux build.
