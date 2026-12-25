# IoT Security Scanner v0.2.0

Double-click `iot-scanner.exe` and scan your home network from a page in your
browser. No commands, and no Python, Nmap, driver or administrator rights needed.

> **Only scan networks and devices you own or have written permission to test.**
> Unauthorized scanning is illegal in most places.

## Download and run

1. Download `iot-scanner.exe` from this page.
2. Double-click it. If Windows says "Windows protected your PC", click
   **More info**, then **Run anyway**. It does this because the program is not
   signed. How to check the download first is described under "Verify the SHA-256".
3. A small window opens, and then the dashboard in your browser. Keep the small
   window open while you use it.
4. Check that the network shown is yours, press **Scan My Network**, tick that you
   own the network or have permission to scan it, and press **Start Scan**.
5. To stop the program, close the small window.

The scan finds your devices and their open ports, and looks up known flaws in the
software it recognises. For that it sends the names and versions of the software,
nothing else, to the public NVD database (nvd.nist.gov). To avoid that, untick
**Check known CVEs** in **Settings**.

It tries no passwords, so "low" does not mean that a device is safe. For that
check as well, tick **Try default passwords** in Settings. A Full scan then tries
well-known factory passwords on your devices, at most 3 wrong ones for each, and
asks you first every time. The results always say which checks did not run.

## What changed since v0.1.0

**The dashboard is in the exe**

- **Started without any option, the program now opens the dashboard.** v0.1.0
  searched your network from the command line instead. If you have a shortcut or
  script that relies on that, add `-r` with your range. With an
  option it is still the command-line tool; what changed there is listed below.
- Only this computer can open the dashboard. If port 5000 is taken, it uses
  another one. Starting the program again opens the page that is already running.
- It asks once for each network whether you may scan it, and refuses addresses
  on the public internet. The question also says whether passwords will be tried
  and whether anything is sent to nvd.nist.gov.
- **Try default passwords** and **Check known CVEs** are separate settings. They
  replace **Dry Run**, which switched both off. If you used the dashboard from
  source or Docker before: no passwords are tried until you turn that on, whatever
  your saved settings say, and the CVE check runs unless you had unticked it. On
  the command line, `--dry-run` still means no logins and no CVE lookup.
- The pages have a new design that also fits a phone. They list what to fix first
  and load nothing from other websites.
- Results and settings are kept in `%LOCALAPPDATA%\IoTScanner`. `--save-db`
  uses that folder too, instead of the folder you are in. To keep using an older
  database, name it with `--db-path`.

**Faster**

- Finding devices on a home network takes about 20 seconds instead of about 10
  minutes, on a simulated network with 254 addresses. Password checks are as slow
  and careful as before.

**Results you can trust**

- **Not assessed.** A device that did not answer, or whose checks failed or did
  not run, is marked "not assessed" with the reason, instead of LOW. If you used
  v0.1.0, scan again: its LOW ratings are not trusted.
- One odd device no longer stops the scan. Its error is shown and the other
  devices are still checked. The JSON file is written before the database.
- Each device has a `Password check:` line that says what was tried, and the
  `CVE check:` line counts open ports that could not be identified.
- The last finished scan stays on the page while a new one runs or if it fails.
  A scan that was killed no longer blocks new ones.
- Half a check never replaces a worse result: if a scan is stopped, the problems
  already known for a device stay listed, and new serious ones are named on the
  main page.
- Ctrl+C on the command line keeps the results so far, marked as incomplete.
  The exit code is then 130; it was 0.
- A port is only rated lower for being normal on a kind of device if the kind is
  reasonably certain. A laptop called "cameron-laptop" is no longer a camera.
- Two scans never test passwords at the same time, so the limit of 3 wrong tries
  per device holds.
- Text from devices can no longer change what your console shows.
- `-q` lists the open ports it found, also without `-p`.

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

- The scanner tries `admin/admin`, `root/root` and `pi/raspberry`, and stops
  after **3 failed logins per device**, counted across all its services.
- A device that seems to accept any password is reported as inconclusive. v0.1.0
  could report a default password that did not work, mostly on Telnet.

**Safety**

- Requests to scanned devices never use this computer's proxy or saved logins,
  are limited in size and time, and do not follow a device to another address.
- Wrong `--ports` values are refused before the scan starts.
- `--self-test` checks that the download works on your computer. It opens no
  connection.
- The dashboard refuses requests under an unknown host name, and shows when
  settings could not be saved.

**Removed**

- The PostgreSQL options (`--db-type`, `--db-host` and the like), which never
  worked properly. Results are kept in SQLite.

## Using the command line

Open PowerShell in the folder with the exe:

```powershell
# Find devices, scan their ports and classify them
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint

# Full check, as a dry run: lists which password tests would run, attempts no logins
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check --dry-run -o results.json

# Full check for real: tries default passwords and looks up known vulnerabilities
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check -o results.json

# One device only
.\iot-scanner.exe -t 192.168.1.1 -p --vuln-check --dry-run
```

Replace `192.168.1.0/24` with your own network range. `--help` lists every option.

## How long it takes

The first start takes a few seconds while the exe unpacks itself. On a home
network, finding the devices takes less than a minute. Checking them takes a few
seconds each, or longer for devices with several services. The CVE check adds about
6 seconds for each different piece of software, and nothing for one it looked up in
the last 7 days. Only the 20 seconds above were measured, and on a simulated network.

## Reading the results

In the dashboard, each device's page lists its problems, what to do about them, and
under **Not checked** what could not be checked. The rest of this section is about
the command line and its JSON file.

### Known-vulnerability (CVE) check

Unless you switch it off (on the command line: with `-p --vuln-check` and without
`--dry-run`), the scanner looks up each piece of software it identifies in the public
[NVD](https://nvd.nist.gov/) vulnerability database.

**What leaves your network:** only the product name and version of each
identified service, for example `OpenSSH 8.9p1`, sent to
`services.nvd.nist.gov`. No addresses or device names. To switch it off, untick
**Check known CVEs** in Settings, or add `--no-cve-lookup`.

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
| `skipped (...)` | You ran with `--dry-run` or `--no-cve-lookup`, or it is turned off in Settings. |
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
usually has only SSH tested, and its Telnet or HTTP login is listed as not
tested. On Telnet and HTTP one of the 3 is a made-up login, which shows whether
the device refuses wrong passwords at all, so `pi/raspberry` is only tried on SSH.

## Safety of the download

### Windows SmartScreen

The exe is unsigned, so the first time you run it Windows may show a
**"Windows protected your PC"** window. After you have checked the SHA-256 below:

1. Click **More info**.
2. Check that the app name is `iot-scanner.exe`.
3. Click **Run anyway**.

If there is no **Run anyway** button, or Windows blocks the file outright,
right-click the exe, choose **Properties**, tick **Unblock** at the bottom of the
General tab, and click **OK**.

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

- **The exe is unsigned.** Windows SmartScreen warns about it, and some antivirus
  products may flag or quarantine it.
- **The dashboard has no login.** Anyone who uses this computer while it is
  running can open it.
- **The question about permission is asked once per range.** Another network that
  uses the same addresses, such as 192.168.1.0/24, is not asked about again unless
  the scan will try passwords.
- **MAC addresses and makers are only known on your own network.** Phones often
  use a random address, which has no maker.
- **Some devices can still be missed**: ones that are asleep, on another network,
  or behind a Wi-Fi extender that answers for them.
- **The default-password check is narrow.** Three pairs, at most 3 failed logins
  per device, and only SSH, Telnet and HTTP Basic logins. Login forms on web pages
  are not tested.
- **Only TCP ports are checked**: 21, 22, 23, 80, 443, 554, 8080, 8443 and 9000,
  unless you choose others.
- **The known-vulnerability check is partial.** It only covers software that
  announces its name and version: SSH, FTP and plain-HTTP web servers. A match
  compares version numbers only. "No known CVEs found" does not mean a device is
  safe. It needs internet access. Matches for OpenSSH for Windows are lower
  confidence, because Microsoft numbers its own builds.
- **Subnet detection assumes a /24 network.** Enter any other range in Settings.
- **Windows only.** There is no macOS or Linux build; use Docker or the source.
