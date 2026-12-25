# IoT Security Scanner

> An active network security scanner that discovers, fingerprints, and assesses IoT devices on a local network — producing a prioritized risk report from a single CLI command or web dashboard.

A modular, automated security assessment platform for discovering and auditing IoT devices on local networks. Designed for home network auditing, enterprise IoT visibility, and cybersecurity portfolio demonstrations.

---

## Download and Run (Windows)

No Python, no installation, no commands.

1. Download `iot-scanner.exe` from the [Releases page](https://github.com/pminhas24/iot-security-scanner/releases) and double-click it. (The dashboard is in the exe from v0.2.0 on.)
2. If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**. It does this because the program is not signed. [Check the download](#more-about-the-exe) first if you want to be sure.
3. The dashboard opens in your browser. Check that the network it shows is yours and press **Scan My Network**. Tick that you own it or have permission, and press **Start Scan**.
4. To stop, close the small window that opened with it.

The first scan finds your devices and looks up known flaws (CVEs) in their software, for which it sends the names and versions of that software to nvd.nist.gov. It tries **no passwords**, so a low rating is not the full picture: turn on **Try default passwords** in **Settings** for the full check. Only scan a network you own or have permission to test.

---

## Description

IoT Security Scanner performs end-to-end security assessment of network-connected devices through a six-phase pipeline: host discovery, port scanning, device fingerprinting, vulnerability detection, database persistence, and a live web dashboard. It identifies exposed services, classifies device types, tests for default credentials, and produces a prioritized risk report — all from a unified CLI or browser interface.

---

## Features

- **Host Discovery** — TCP sweep (no ICMP) of any subnet, with auto-detected network CIDR, plus the operating system's ARP table to find devices that did not answer and to read MAC addresses and vendors
- **Port Scanning** — TCP-connect port scan that flags dangerous protocols. During a vulnerability check it also reads each open port's banner to identify the software and version running there (SSH, FTP and plain-HTTP servers)
- **Device Fingerprinting** — Layered classification (hostname patterns, MAC vendor, HTTP headers, UPnP/SSDP, port profiles) covering 12 device types (11 plus "unknown") and 130+ signatures (78 vendor, 23 hostname, 14 HTTP server, 18 port hints)
- **Vulnerability Detection** — Default credential testing (SSH, Telnet, HTTP Basic Auth) with rate limiting and dry-run safety mode
- **CVE Lookup** — Identified services are checked against the NVD database of known vulnerabilities. On by default with the vulnerability check in the CLI, the exe and the dashboard; see [CVE Lookup](#cve-lookup) for what it sends, how to read the result, and its limits
- **Risk Scoring** — 0–100 composite score per device with CRITICAL / HIGH / MEDIUM / LOW levels
- **Database Persistence** — SQLite (zero-config) backend with full scan history
- **Web Dashboard** — Flask + HTMX dashboard with REST API, live scan progress, risk summary, and device drill-down
- **Safe Scanning** — Attempt limits, 2-second inter-request delays, lockout thresholds, and `--dry-run` preview mode

---

## Tech Stack

| Area | Technology |
|---|---|
| Network Scanning | Python stdlib `socket` (TCP connect scan — no nmap, no scapy) |
| SSH Auth Testing | `paramiko` |
| HTTP Probing | `requests` |
| CVE Lookup | NVD API 2.0 via `requests` |
| Web Framework | `Flask`, `Werkzeug` |
| Database | `sqlite3` (built-in) |
| CLI | `argparse` (stdlib) |

---

## How It Works

```
Phase 1: Network Discovery
  └─ Stdlib TCP ping sweep → active hosts, hostnames (reverse DNS)
     then the system's ARP table → silent devices, MAC addresses, vendors (no admin rights)

Phase 2: Port Scanning
  └─ Stdlib TCP-connect scan → open ports, dangerous port flags
     (service name comes from a static port table; during a vulnerability check the
      banner on each open port is also read to identify product and version)

Phase 3: Device Fingerprinting
  └─ Hostname regex → MAC vendor → HTTP Server header + HTML title → UPnP/SSDP M-SEARCH → port-profile heuristic → device type + confidence

Phase 4: Vulnerability Detection
  └─ Default credential tests (SSH / Telnet / HTTP Basic Auth)
  └─ Dangerous port flagging with device-type-aware severity
  └─ Known-CVE lookup for each identified service (NVD; on by default, can be switched off)
  └─ Risk score accumulation (CRITICAL +25, HIGH +15, MEDIUM +8, LOW +3)

Phase 5: Database Storage
  └─ Writes scan metadata, devices, ports, and vulnerabilities to SQLite

Phase 6: Web Dashboard
  └─ Flask serves live risk summary, device table (highest risk first), and REST API
```

---

## Risk Scoring Model

Each device receives a composite risk score on a **0–100 scale**, accumulated from the vulnerabilities found during Phase 4.

**Score accumulation:**

| Severity | Points Added |
|---|---|
| CRITICAL | +25 |
| HIGH | +15 |
| MEDIUM | +8 |
| LOW | +3 |
| INFO | +0 |

Scores are capped at 100. The final score maps to a risk level:

| Score Range | Risk Level |
|---|---|
| 70 – 100 | Critical |
| 50 – 69 | High |
| 30 – 49 | Medium |
| 0 – 29 | Low |
| (none) | **Not assessed** |

**Not assessed** (`not_assessed` in JSON and the API) means the scan cannot say whether the device is safe, and it is never shown as Low. It is used when the device did not answer on any port, when only discovery or a port scan was run, when a check broke off with an error, and when the device has a login service but no password test gave an answer. The reason is shown next to it. A problem that *was* found keeps its rating. A web page without an HTTP Basic login, and an SSH server that only takes keys, do not count as failed tests; nor do the checks that your settings, a Quick scan or `--dry-run` leave out on purpose, or a CVE lookup that NVD did not answer: the rating then covers the checks that did run, and the missing ones are listed next to it. Devices rated Low by v0.1.0 are shown as not assessed too, because v0.1.0 did not record whether they had been checked.

**Context-aware severity:** Severity is not applied uniformly. If a port is expected for the identified device type (e.g., port 554/RTSP on a camera, port 80/HTTP on a router), the severity is downgraded — preventing false inflation of risk scores for properly configured devices. Unexpected dangerous ports on the same device type receive full severity weight.

> **Note:** A device with at least one CRITICAL finding is always rated at least High: if its points add up to less than 50, the score is raised to 50. This applies to the number as well as the label, so one critical finding is never diluted by otherwise clean ports. The one exception is a lower-confidence CVE finding (`cve_possible`, see [CVE Lookup](#cve-lookup)), which is not strong enough evidence to rate a device High by itself; a CRITICAL version match on a distribution build rates the device at least Medium (score 30).

---

## What the password check tries

A device that locks after a few wrong passwords must not be locked by a scan, so the limits come first:

- At most **3 failed logins per device**, counted across SSH, Telnet and HTTP Basic logins, with 2 seconds between attempts.
- The pairs are `admin/admin`, `root/root` and `pi/raspberry`, in that order. Services are tested in the order SSH, Telnet, HTTP.
- On Telnet and HTTP a **made-up login** goes first and counts as one of the 3. A service that accepts it would accept anything, so it is reported as inconclusive and not as a default password. That leaves room for the first two pairs. After any accepted pair, the same user name is sent with a random password, and the pair is reported only if that is refused.
- SSH that only takes keys, and a web server that answers 403, 423 (locked) or 429 (too many requests), are left alone at once.

Each device gets a `Password check:` line on the console, in the JSON output (`password_check`) and on its dashboard page. It names every login service and says whether the pairs were refused, or why the service was not tested.

So a device with SSH open usually has only SSH tested: its three failed logins use up the limit. `--dry-run` shows how many pairs each service would get.

---

## CVE Lookup

During a vulnerability check, the scanner identifies the software and version behind each open port and looks it up in the [NVD](https://nvd.nist.gov/developers/vulnerabilities) database of known vulnerabilities (CVEs).

**When it runs**

| Where | On by default? | How to switch it off |
|---|---|---|
| CLI and standalone exe | Yes, whenever you pass `--vuln-check` together with `-p` | Add `--no-cve-lookup` |
| Web dashboard | Yes, for Quick and Full scans, whether or not passwords are tried | Untick **Settings → "Check known CVEs (NVD)"** |

It is always skipped with `--dry-run`. A dashboard settings file that was saved earlier with the box unticked stays off.

**What it sends.** For each identified service, only its product name and version (for example `OpenSSH 8.9p1`) are sent to `services.nvd.nist.gov`. No addresses, hostnames or anything else about your network leave your machine. It needs internet access.

**How a service is identified.** The scanner opens one extra connection to each open port and reads the banner. It recognises SSH banners, FTP greetings and the `Server:` header of plain-HTTP web servers on ports 80 and 8080. Anything else, including web servers on other ports and services behind TLS (ports 443 and 8443), is usually not identified and so is not looked up.

**How the lookup works**

- For software the scanner knows how to name in NVD's catalogue (OpenSSH, Dropbear, Apache httpd, nginx, lighttpd, vsftpd, ProFTPD and about a dozen other embedded web, SSH and FTP servers), it asks NVD which CVEs apply to that exact product and version (a CPE name such as `cpe:2.3:a:openbsd:openssh:8.9:p1`). NVD applies its own version *ranges* ("everything before 9.6"), which is how most CVEs are recorded.
- For any other product (or a version it cannot translate, or one NVD has no CPE entry for) it falls back to a keyword search (`<product> <version>`) and keeps only CVEs that list that exact version. These results are labelled lower confidence. If nothing is left, the service is reported as **not checked**, because this search misses CVEs recorded as version ranges.
- Software that gives its name but no version (`SSH-2.0-dropbear`, `Server: nginx`) is reported as not checked. Nothing is sent to NVD for it.
- Microsoft's OpenSSH for Windows (`OpenSSH_for_Windows_10.4`) is looked up as OpenSSH of the same version. Microsoft numbers its own builds, so its matches are lower confidence. NVD may also record flaws in Microsoft's build under Windows itself, which this lookup does not cover.
- At most 5 CVEs are reported per port, version matches first, then CRITICAL before HIGH and highest CVSS score first; a `+N more` note says how many more NVD lists. Severity comes from the CVSS score. CVEs together add at most 30 points to a device's risk score, of which lower-confidence findings add at most 15.
- Requests are spaced to respect NVD's limits: about one every 6 seconds, or one every 0.6 seconds with a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) set in the `NVD_API_KEY` environment variable.
- Answers are cached for 7 days so the same service is not looked up twice. The dashboard, and the CLI with `--save-db`, keep the cache in the scan database; otherwise the CLI keeps it only for that run.

### Reading the result

Every device that had a vulnerability check gets a `CVE check:` line on the console and a `cve_check` field in the JSON output. **Read this line before trusting an empty CVE list:** it tells you whether the device was actually looked up. Even then, a lookup that finds nothing is not a clean bill of health (see [Limits](#limits)).

| `CVE check:` line | What it means |
|---|---|
| `N service(s) checked, may be affected by M CVE(s)` | The lookup ran. The CVEs are listed as `cve_match` or `cve_possible` findings. `(K lower confidence)` is added when some are `cve_possible`. |
| `N service(s) checked, no known CVEs found` | The lookup ran and NVD listed nothing for those versions. It does **not** prove the device is safe (see [Limits](#limits)). |
| `INCOMPLETE - lookup unavailable for K of N service(s) ...` | NVD could not be reached, timed out, or rate-limited the request, or NVD has no record of that exact version (`NVD does not list ...`), or the software did not say which version it is. Those services were **not** checked. Scan again later if NVD was the problem; the other two will stay unchecked. |
| `N open port(s) not identified, so NOT checked` | Those ports did not say what software runs on them, so there was nothing to look up. This can stand alone or follow one of the lines above. |
| `skipped (dry run)` / `skipped (--no-cve-lookup)` / `skipped (turned off in Settings)` | You turned it off. |
| `not run - no port scan (add -p)` | `--vuln-check` was used without `-p`. |

**Confidence.** A CVE finding is based on the version number the device announced, nothing more, so it is always worded "may be affected" and never as proof.

| Finding | Wording | Meaning |
|---|---|---|
| `cve_match` | `may be affected (based on version)` | NVD's version rules for this product cover the version seen. A CRITICAL one rates the device at least High. |
| `cve_possible` | `may be affected - <distro> may have backported fixes (based on version)` | The banner shows a distribution build (Ubuntu, Debian, Raspbian, Red Hat and similar; shown as `(Ubuntu build)` next to the port). Distributions fix vulnerabilities without changing the version number, so the device may already be patched. |
| `cve_possible` | `may be affected - Microsoft's version numbers differ from upstream OpenSSH's (based on version)` | The device runs OpenSSH for Windows. |
| `cve_possible` | `may be affected (lower confidence: ...)` | NVD lists the CVE against every version of the product with no bounds, or only for another platform (a Linux-only CVE on a Windows build), or the match came from the keyword fallback. |

`cve_possible` findings add at most 15 points and never trigger the "at least High" rule, so a patched Ubuntu machine is not rated High on its version number alone. A CRITICAL match on a distribution build or on OpenSSH for Windows does rate the device at least Medium (unless the CVE is for another platform), because an old, unmaintained Debian or Raspbian device shows the same kind of banner. Check such a device's update status by hand. Medium is a deliberate choice (#33): High would flag most up-to-date Ubuntu and Debian machines, and warnings that are usually wrong get ignored.

A failed lookup also appears as a `cve_lookup_unavailable` finding naming the service, the port and the reason, and the summary at the end of the scan counts the affected devices. It adds nothing to the risk score, so do not read a low score on such a device as a pass. In the dashboard, the device list shows **CVE check incomplete** for the device and the device page lists the finding under **Not checked**.

A failed lookup is never cached, so the next scan asks again. After 3 failed lookups in a row the scanner stops asking NVD for the rest of that scan, so an outage does not add a 30-second timeout for every service; services already in the cache are still reported.

### Limits

- **"No known CVEs found" does not mean the device is safe.** It means NVD lists nothing for the versions the scanner could read. Services that hide their version are not checked at all.
- **A match is a version comparison, not a test.** The scanner never tries to exploit anything. A device can match a CVE and not be affected (patched by its distribution, or the affected feature is switched off). Treat every match as "check this device".
- **Distribution builds are only recognised when the banner says so.** Ubuntu and Debian SSH banners and stock web server headers (`Apache/2.4.52 (Ubuntu)`) do; a server configured to hide that detail does not, so a patched distribution build can be reported as an ordinary `cve_match`.
- **Old software produces long lists.** Checked against the live database on 2026-11-12: Apache 2.4.49 returned 88 CVEs (2 before range matching), OpenSSH 7.4 45 (0), OpenSSH 8.9p1 36 (0), nginx 1.18.0 6 (0), vsFTPd 2.3.4 3 (1), lighttpd 1.4.35 3 (0). Only the 5 most relevant per port are shown.
- Only services that announce a product and version in their banner can be checked (see above).
- The dashboard's summary counts treat a device with an unavailable lookup as "low"; only the device list and device page flag it.

---

## Active vs Passive Scanning

The scanner operates primarily in **active mode**, where it directly probes targets and generates network traffic. No passive scanning (e.g., ARP monitoring) is currently implemented.

| Technique | Mode | Details |
|---|---|---|
| TCP ping sweep | Active | Stdlib `socket` connect/RST probes against a handful of common ports enumerate live hosts — no ICMP, no elevated privileges |
| ARP table | Local | After the sweep, reads this computer's own table (`arp -a` on Windows, `/proc/net/arp` on Linux) for devices that did not answer a probe. Sends nothing itself. A MAC address listed for more than one address is ignored, because that is a router or Wi-Fi extender answering for others |
| TCP connect scan | Active | Stdlib `socket` full TCP handshake per port; the only port-scan technique (no SYN scan) |
| Banner-based service/version fingerprinting | Active | Runs with the vulnerability check (CLI `--vuln-check`, dashboard Quick and Full scans). Opens one extra connection per open port and reads the banner; on ports 80, 443, 8080 and 8443 it first sends a minimal `GET / HTTP/1.0` request |
| CVE lookup | Outbound to the internet | Sends each identified product name and version to `services.nvd.nist.gov`; nothing is sent to the scanned devices |
| HTTP banner grabbing | Active | `requests` fetches `Server` header and page `<title>` from web ports |
| UPnP/SSDP enumeration | Active | Sends a unicast M-SEARCH to the device and parses the returned device description XML; attempted only when port 49152, 1900 or 5000 is found open (none are in the default port list) |
| Default credential testing | Active | Paramiko (SSH), raw sockets (Telnet), `requests` (HTTP Basic Auth) |
| Passive ARP monitoring | — | Not implemented; listed as a future improvement |

---

## Scan Workflow Example

A realistic end-to-end audit of a home network:

```bash
# Step 1: Discover all live hosts on the subnet
python src/cli.py -r 192.168.1.0/24 -v

# Output: Found 14 active devices

# Step 2: Full assessment — port scan + fingerprinting + vuln checks, save to DB and JSON
python src/cli.py -r 192.168.1.0/24 -p --fingerprint --vuln-check --save-db -o results.json

# Step 3: Launch the dashboard to review and triage results
python src/cli.py --web
# Open http://localhost:5000 in a browser

# Step 4: Query for critical vulnerabilities via the REST API
curl http://localhost:5000/api/vulnerabilities?severity=critical

# Step 5: Re-audit a single device after remediation
python src/cli.py -t 192.168.1.23 -p --fingerprint --vuln-check -v
```

**Typical findings on a home network:**

- Router with Telnet (port 23) open → CRITICAL: default credentials accepted
- IP camera with unencrypted HTTP (port 80) and RTSP (port 554) → LOW + MEDIUM (both are expected on a camera, so each is downgraded one level from MEDIUM + HIGH)
- Smart TV with no dangerous ports → risk score 0, level: low
- NAS device with FTP (port 21) exposed → HIGH

---

## Real-World Use Cases

**Home network auditing** — Run a full sweep to identify which consumer IoT devices (cameras, smart speakers, routers) expose dangerous services or accept default credentials before a security incident occurs.

**Enterprise IoT visibility** — Enumerate unmanaged or shadow IoT devices joined to a corporate network segment; persist results to SQLite for historical tracking and compliance evidence.

**Pre-deployment device assessment** — Scan a new device in isolation (`-t <ip>`) to baseline its attack surface before adding it to a production network.

**Security awareness demonstrations** — Use `--dry-run` to show stakeholders what a real attacker would test, without attempting any logins or triggering lockouts (discovery and port scanning still run).

**Incident triage support** — Filter stored findings by severity through the REST API, or query the SQLite database directly (for example, for every device with a specific open port) to quickly scope exposure during an active incident.

---

## Performance and Concurrency

- **TCP connect scan** is the only port-scan technique — no SYN scan, no elevated privileges required. Per-connection timeout is configurable (default 0.5s).
- **Devices are looked for concurrently, and checked one at a time.** The search for devices checks up to 32 addresses at once, but never opens more than one connection to the same address, so no single device gets more traffic. Port scans and password checks then handle one device after the other, so that small IoT devices are not overwhelmed. The devices and their order are the same as when every address is tried in turn.
- **Expected scan time.** These figures are worked out from the timeouts, not benchmarked:
  - *Finding devices:* an address with nothing on it takes about 2.5 seconds (5 probe ports × 0.5 s). With 32 at a time, a full /24 (254 addresses) takes about 20 seconds, plus some time for looking up names. `python scripts/measure_sweep.py` measures this on a simulated network. The CLI prints progress (`64/254 addresses checked, 3 device(s) found`) and each device as it is found.
  - *Port scan:* up to about 4.5 seconds per device with the default 9 ports.
  - *Identifying services:* one extra connection per open port, up to about 1 second for a port that sends nothing.
  - *Default-password tests:* a few seconds per SSH, Telnet or HTTP Basic login service, by design.
  - *CVE lookup:* about 6 seconds per distinct service without an NVD API key, under 1 second with one. If NVD is unreachable, up to 30 seconds for each of the first 3 failed lookups, then no more.
  - *Overall:* a full check of a typical home /24 takes a few minutes, mostly spent on the devices it finds. Scanning one device with `-t` takes well under a minute.
- **Web dashboard scan triggers** dispatch scans as a **daemon background thread**, returning immediately with a "started" response. A lock file next to the database prevents overlapping scans (a second start request gets HTTP 409), and a second lock makes sure that only one scan at a time, from the dashboard or the command line, tests passwords.
- **Credential testing** is deliberately rate-limited (2-second delay between attempts, 5-attempt cap and 3-failure lockout per service, and at most 3 failed logins per device across all its services) to protect target devices from accidental denial of service.

---

## Safety and Ethical Use

> **This tool is intended for use on networks and devices you own or have explicit written authorization to test. Unauthorized scanning is illegal in most jurisdictions.**

- Only run this scanner against networks and devices you control or have been given written permission to assess.
- Use `--dry-run` to see which credential tests would run without attempting any logins. It also skips the CVE lookup. Discovery, port scanning and banner reading still connect to the target.
- The CVE lookup sends identified product names and versions to `services.nvd.nist.gov`. Use `--no-cve-lookup` (or untick the dashboard setting) to keep a scan entirely on your own network.
- The credential tester includes hard limits (`max_attempts=5`, `lockout_threshold=3`, `max_failed_logins=3`) specifically to avoid triggering account lockouts on target devices. Do not modify these values carelessly.
- Web requests to scanned devices never use this computer's proxy settings or `.netrc` logins, stop after 512 KB or 10 seconds, and never leave the device that was asked: redirects and UPnP addresses that point elsewhere are ignored. The CVE lookup is different on purpose. It does use the proxy and certificate settings (`HTTPS_PROXY`, `REQUESTS_CA_BUNDLE`), because some networks need them to reach the internet, but it never sends a `.netrc` login and follows no redirects.
- Telnet probing uses raw socket I/O with built-in delays to avoid overwhelming resource-constrained firmware.
- Scan activity is logged to the console; pass `--log-file scan.log` to also keep a file for audit trail purposes.
- Results stored in the database may contain sensitive device and credential information — restrict access to the `iot_scanner.db` file accordingly.

---

## More About the Exe

The [Releases page](https://github.com/pminhas24/iot-security-scanner/releases) also has `iot-scanner.exe.sha256`. To check that the download is the published file, compare the two hashes in PowerShell:

```powershell
Get-FileHash .\iot-scanner.exe -Algorithm SHA256
Get-Content .\iot-scanner.exe.sha256
```

**Without options it opens the dashboard** (from v0.2.0 on; before, it searched your network from the command line). The dashboard can only be opened on this computer. It uses port 5000, or another one if that is taken, and starting the exe again opens the page that is already running.

**With any option it is the command-line tool** described under [Usage](#usage). Use `.\iot-scanner.exe` instead of `python src/cli.py`:

```powershell
.\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check --dry-run -o results.json
```

**Results and settings** are in `%LOCALAPPDATA%\IoTScanner`, also for `--save-db` without `--db-path`. Delete that folder to remove them.

---

## Installation

To run from source instead:

**Prerequisites:** Python 3.11+. No Nmap and no elevated privileges required — scanning is pure-Python `socket` calls.

```bash
# Clone the repository
git clone https://github.com/pminhas24/iot-security-scanner.git
cd iot-security-scanner

# Install dependencies
pip install -r requirements.txt

# Optional: run the test suite
pip install -r requirements-dev.txt
pip install -e .
pytest tests/
```

---

## Usage

All functionality is exposed through the unified CLI entry point `src/cli.py`. Run the commands below from the repository root.

### Network Discovery

```bash
# Discover all active hosts on a subnet
python src/cli.py -r 192.168.1.0/24

# Scan a single device
python src/cli.py -t 192.168.1.100

# Quick scan (discovery + ports in one pass)
python src/cli.py -q -r 192.168.1.0/24
```

**Stopping a scan with Ctrl+C** keeps what was found so far: it is printed, and saved if you used `-o` or `--save-db`, marked as incomplete (`"scan_incomplete": true` on every device in the JSON file). Devices that were not fully checked are listed as not assessed, unless a problem was already found. The exit code is 130. The dashboard goes on showing the last completed scan and says that a later one was stopped.

### Full Assessment Pipeline

```bash
# Discovery + ports + fingerprinting + vulnerability checks
python src/cli.py -r 192.168.1.0/24 -p --fingerprint --vuln-check

# Preview which password tests would run, without attempting any logins (dry run)
python src/cli.py -r 192.168.1.0/24 -p --vuln-check --dry-run

# Vulnerability check without the NVD CVE lookup (nothing leaves your network)
python src/cli.py -r 192.168.1.0/24 -p --vuln-check --no-cve-lookup

# Custom port list
python src/cli.py -t 192.168.1.1 -p --ports 22,23,80,443,554,8080
```

### Output and Storage

```bash
# Save results to JSON
python src/cli.py -r 192.168.1.0/24 -p --fingerprint -o results.json

# Save to SQLite database
python src/cli.py -r 192.168.1.0/24 -p --fingerprint --vuln-check --save-db

```

### Web Dashboard

```bash
# Launch dashboard at http://localhost:5000
python src/cli.py --web

# Custom port
python src/cli.py --web --web-port 8080

# Let other devices on your network open it
python src/cli.py --web --web-host 0.0.0.0
```

**Who can open it.** The dashboard listens on `127.0.0.1` (this computer only) unless you opt in to network access with `--web-host`. It has no login, so anyone who can reach it can read results and start scans. The Docker setup is local-only too; `docker-compose.yml` shows how to opt in.

**Which address to use.** To stop other websites from reaching the dashboard through your browser (DNS rebinding), it only answers to `localhost`, `127.0.0.1` and `[::1]` on its own port, plus the `--web-host` address. With `--web-host 0.0.0.0` it also answers to IP addresses, but not to names. If you open it through a proxy, a hostname or a forwarded port, list that address in the environment variable `SCANNER_ALLOWED_HOSTS`, for example `SCANNER_ALLOWED_HOSTS=scanner.example,localhost:8080`.

**Try default passwords is off by default** in Settings, and stays off if the settings file is missing or unreadable. It replaces Dry Run. A settings file from an older version never turns it on, not even one saved with Dry Run off: v0.1.0 saved it that way without asking.

**Check known CVEs is a separate setting**, on by default. It works whether or not passwords are tried. The CLI's `--dry-run` skips both.

**Quick or Full.** Both check the same ports and look up CVEs. A Quick scan never tries passwords, whatever the settings. A Full scan does once you turn that on; the dashboard warns you in Settings and asks before every such scan.

**The question before a scan** comes up the first time you scan a network, and before every scan that tries passwords. It says whether passwords will be tried, and whether names and versions of software are sent to nvd.nist.gov.

**Works offline.** The pages load their styles, fonts and scripts from this app only, never from another website.

#### Changing the dashboard's styles

Running the app needs no build step: the built stylesheet, `src/frontend/static/app.css`, is committed. To change it, edit `src/frontend/styles/app.css` and rebuild with the [Tailwind CSS standalone CLI](https://github.com/tailwindlabs/tailwindcss/releases/tag/v4.3.5) (v4.3.5, a single program that does not need Node), then commit both files:

```bash
tailwindcss -i src/frontend/styles/app.css -o src/frontend/static/app.css --minify
```

### Global Flags

| Flag | Description |
|---|---|
| `-v, --verbose` | Enable debug output |
| `-o, --output FILE` | Write results to JSON file |
| `--log-file FILE` | Write logs to file |
| `--self-test` | Check that every library a scan needs is present and works, then exit. Opens no connection |
| `--dry-run` | List the credential tests that would run without attempting any logins; also skips the CVE lookup |
| `--no-cve-lookup` | With `--vuln-check`, skip the NVD CVE lookup |

---

## Example Output

**JSON result for a scanned device** (illustrative and abridged — some fields are omitted, and four more `cve_match` findings and the `cve_truncated` note for port 80 are left out):

```json
{
  "ip_address": "192.168.1.145",
  "hostname": "nest-cam-living",
  "mac_address": "",
  "vendor": "",
  "state": "up",
  "risk_level": "medium",
  "port_scan": {
    "open_ports": [
      { "port": 80, "service": "http", "product": "nginx", "version": "1.18.0", "cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "distro": "", "is_dangerous": true, "severity": "medium" },
      { "port": 554, "service": "rtsp", "product": "", "version": "", "cpe": null, "is_dangerous": true, "severity": "high" }
    ]
  },
  "fingerprint": {
    "device_type": "camera",
    "manufacturer": "",
    "model": "",
    "classification_confidence": 0.95
  },
  "vulnerability_report": {
    "risk_score": 41,
    "risk_level": "medium",
    "vulnerabilities": [
      {
        "type": "dangerous_port",
        "severity": "low",
        "details": "HTTP - unencrypted web interface, credentials may be exposed (common for camera devices, downgraded from medium)",
        "remediation": "Consider disabling port 80 (http) if not needed. Use encrypted alternatives where possible.",
        "port": 80
      },
      {
        "type": "dangerous_port",
        "severity": "medium",
        "details": "RTSP - camera streaming protocol, often unauthenticated (common for camera devices, downgraded from high)",
        "remediation": "Consider disabling port 554 (rtsp) if not needed. Use encrypted alternatives where possible.",
        "port": 554
      },
      {
        "type": "cve_match",
        "severity": "high",
        "details": "CVE-2021-23017: may be affected (based on version): A security issue in nginx resolver was identified, which might allow an attacker ...",
        "port": 80
      }
    ]
  },
  "cve_check": "CVE check: 1 service(s) checked, may be affected by 5 CVE(s); 1 open port(s) not identified, so NOT checked",
  "password_check": "Password check: HTTP port 80: nothing to test (no page asks for an HTTP Basic login; login forms on web pages are not tested)"
}
```

**REST API endpoints:**

```bash
curl http://localhost:5000/api/devices
curl http://localhost:5000/api/vulnerabilities?severity=critical

# Findings from each device's latest scan by default; add earlier scans with
curl http://localhost:5000/api/vulnerabilities?history=1
curl http://localhost:5000/api/risk-summary
curl -X POST -H "Content-Type: application/json" -d '{}' http://localhost:5000/api/scan/start
```

---

## Supported Protocols / Devices

**Protocols scanned or probed:**

| Protocol | Port(s) | Purpose |
|---|---|---|
| TCP ping sweep | 80, 443, 22, 23, 445 | Host discovery (no ICMP) |
| TCP | All configured | Port scanning |
| SSH | 22 | Default credential testing via Paramiko |
| Telnet | 23 | Default credential testing via raw socket |
| HTTP | 80, 8080, 8000, 8888 | Banner grabbing for device fingerprinting |
| HTTP Basic Auth | 80, 8080, 8443 | Default credential testing (8443 over HTTPS) |
| HTTPS | 443, 8443 | Encrypted service detection |
| RTSP | 554 | Camera stream port detection |
| UPnP / SSDP | 1900 | Device description XML parsing |
| FTP | 21 | Dangerous service flagging |
| MQTT | 1883 | Port-hint classification |
| CoAP | 5683 | Port-hint classification |
| SMB / RDP / AFP | 445, 3389, 548 | Computer/NAS classification hints |

**Recognized Device Types:**

Router, Camera, Printer, Smart Speaker, Smart Display, Smart Home Hub, Smart Appliance, Media Player, Phone, Computer, Network Storage (NAS), Unknown

---

## Project Structure

```
iot-security-scanner/
├── src/
│   ├── cli.py                        # Unified CLI entry point
│   ├── launcher.py                   # Started without options: opens the dashboard
│   ├── app_paths.py                  # Where results and settings are kept
│   ├── file_lock.py                  # One scan, and one dashboard, at a time
│   ├── self_test.py                  # --self-test: do the bundled libraries work?
│   ├── scanner/
│   │   ├── network_discovery.py      # Phase 1: stdlib TCP ping sweep, host enumeration
│   │   ├── tcp_probe.py              # Shared TCP probe (open / closed / refused) and banner reader
│   │   ├── arp_table.py              # Reads the system's ARP table; MAC address → vendor
│   │   ├── mac_vendors.txt.gz        # IEEE's public list of MAC prefixes (June 2026)
│   │   ├── port_scanner.py           # Phase 2: TCP-connect scan, dangerous port classification
│   │   ├── service_signatures.py     # Banner → product/version parser, used by the vulnerability check
│   │   ├── device_fingerprinting.py  # Phase 3: layered device classification
│   │   ├── signatures.py             # Vendor/hostname/HTTP/port signature tables (130+ entries)
│   │   ├── vulnerability_checker.py  # Phase 4: Credential tests, risk scoring
│   │   ├── device_http.py            # Limited HTTP requests to scanned devices
│   │   ├── cpe_map.py                # Product name → NVD product name
│   │   ├── cve_status.py             # The `CVE check:` line
│   │   ├── cve_lookup.py             # NVD API 2.0 lookup
│   │   ├── cve_cache.py              # Database-backed cache in front of the NVD lookup
│   │   └── models.py                 # Dataclasses: PortInfo, VulnerabilityReport, etc.
│   ├── database/
│   │   └── db_manager.py             # Phase 5: SQLite CRUD + query methods
│   ├── api/
│   │   ├── app.py                    # Phase 6: Flask routes (HTML + REST API)
│   │   ├── host_guard.py             # Refuses requests under an unknown host name
│   │   ├── network_range.py          # Only private ranges may be scanned
│   │   ├── presentation.py           # Dashboard wording and ordering of findings
│   │   └── config.py                 # Dashboard settings (JSON file)
│   └── frontend/
│       ├── static/                   # app.js, built app.css, bundled fonts and htmx
│       ├── styles/app.css            # Stylesheet source (Tailwind)
│       └── templates/                # Jinja2 templates
├── tests/                            # pytest test suite
├── scripts/                          # Helper scripts for the standalone exe, plus a results SQL query
├── docs/                             # Packaging and smoke-test docs
├── dev_run.py                        # Seeds demo data, starts dev server
├── iot-scanner.spec                  # PyInstaller spec for the standalone exe
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
├── requirements-dev.txt              # Adds pytest and flake8
└── requirements.txt
```

---

## Security Capabilities

| Capability | Details |
|---|---|
| Default Credential Testing | Tries `admin/admin`, `root/root` and `pi/raspberry`, in that order, on SSH, Telnet and HTTP Basic Auth, and stops at 3 failed logins per device. See [What the password check tries](#what-the-password-check-tries) |
| Dangerous Protocol Detection | Flags Telnet (CRITICAL), FTP (HIGH), RTSP (HIGH), HTTP (MEDIUM) |
| Context-Aware Severity | Telnet is never downgraded. For other ports, severity downgraded when a port is expected for the identified device type, if that type has a confidence of at least 0.7 (never when only the MAC vendor suggests it) |
| Banner Grabbing | HTTP `Server` headers and page titles extracted for fingerprinting |
| UPnP Enumeration | Unicast M-SEARCH to the device and device description XML parsing, when a UPnP port is found open |
| Service Version Detection | Product and version read from SSH, FTP and plain-HTTP banners during a vulnerability check |
| CVE Lookup | Identified services checked against NVD by default, with a 7-day cache and an explicit "lookup unavailable" result when NVD cannot be reached; see [CVE Lookup](#cve-lookup) |
| Risk Scoring | 0–100 per-device composite score drives prioritized remediation output |
| Scan History | Full historical records, queryable by device IP and by finding severity |

---

## Limitations

- MAC addresses and vendors are only known for devices on the same local network as the scanner, and not on macOS or inside Docker Desktop. Phones and laptops that use a random MAC address show no vendor
- A device that answers no probe is only found through the ARP table, so on another subnet it can still be missed
- Subnet detection assumes a /24 mask; non-standard CIDRs require manual `-r` input
- The default-password check is narrow: three pairs, and at most 3 failed logins per device, so a device with several services has only the first ones tested. Web login forms are not tested, only HTTP Basic Auth
- Service versions are only identified for SSH, FTP and plain-HTTP servers that announce them; services behind TLS are not identified
- CVE matching compares version numbers only: a match means "may be affected", and distribution-patched software is only recognised when its banner names the distribution (see [CVE Lookup](#cve-lookup))
- Devices are checked one at a time, so a network with many devices takes several minutes
- UPnP/SSDP probing only runs when port 49152, 1900 or 5000 is found open, and none of those are in the default port list — add them with `--ports` to use it
- Web dashboard scan triggers use background threads with no persistent job queue
- MQTT and CoAP payloads are not actively probed — only port presence is noted

---

## Future Improvements

- Identify services behind TLS and on non-standard ports, so more of a device can be checked against CVEs
- MQTT broker interaction testing (unauthenticated subscribe/publish checks)
- CoAP active probing (`GET /.well-known/core` resource discovery)
- Scheduled recurring scans with change-detection alerts
- Export to PDF / CSV for audit reporting
- Passive scanning mode (ARP monitoring) to reduce active traffic footprint
- Plugin interface for custom vulnerability checks and device signatures

---


## License

MIT License — see [LICENSE](LICENSE) for details.
