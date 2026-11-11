# IoT Security Scanner

> An active network security scanner that discovers, fingerprints, and assesses IoT devices on a local network — producing a prioritized risk report from a single CLI command or web dashboard.

A modular, automated security assessment platform for discovering and auditing IoT devices on local networks. Designed for home network auditing, enterprise IoT visibility, and cybersecurity portfolio demonstrations.

---

## Description

IoT Security Scanner performs end-to-end security assessment of network-connected devices through a six-phase pipeline: host discovery, port scanning, device fingerprinting, vulnerability detection, database persistence, and a live web dashboard. It identifies exposed services, classifies device types, tests for default credentials, and produces a prioritized risk report — all from a unified CLI or browser interface.

---

## Features

- **Host Discovery** — Ping-sweep any subnet with auto-detected network CIDR
- **Port Scanning** — TCP-connect port scan that flags dangerous protocols. Banner-based service/version fingerprinting is implemented in `port_scanner.py` but no entry point enables it yet ([#13](https://github.com/pminhas24/iot-security-scanner/issues/13))
- **Device Fingerprinting** — Layered classification (hostname patterns, HTTP headers, UPnP/SSDP, port profiles) covering 12 device types (11 plus "unknown") and 130+ signatures (76 vendor, 23 hostname, 14 HTTP server, 18 port hints); the vendor table is keyed on MAC vendor and never fires, since host discovery no longer learns MAC addresses
- **Vulnerability Detection** — Default credential testing (SSH, Telnet, HTTP Basic Auth) with rate limiting and dry-run safety mode
- **CVE Lookup** — Opt-in NVD lookup with a database-backed cache, switched on from the dashboard settings; see [CVE Lookup](#cve-lookup) for what it does and its current limits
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
     (no MACs or vendors — that needed the ARP sweep, dropped so discovery runs unprivileged)

Phase 2: Port Scanning
  └─ Stdlib TCP-connect scan → open ports, dangerous port flags
     (service name comes from a static port table; product/version stay empty, because
      the banner-fingerprinting option in port_scanner.py is not enabled by the CLI or dashboard)

Phase 3: Device Fingerprinting
  └─ Hostname regex → (MAC vendor table — dormant, no MAC is ever populated) → HTTP Server
     header + HTML title → UPnP/SSDP M-SEARCH → port-profile heuristic → device type + confidence

Phase 4: Vulnerability Detection
  └─ Default credential tests (SSH / Telnet / HTTP Basic Auth)
  └─ Dangerous port flagging with device-type-aware severity
  └─ Optional NVD CVE lookup (dashboard setting, off by default)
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

**Context-aware severity:** Severity is not applied uniformly. If a port is expected for the identified device type (e.g., port 554/RTSP on a camera, port 23/Telnet on a router), the severity is downgraded — preventing false inflation of risk scores for properly configured devices. Unexpected dangerous ports on the same device type receive full severity weight.

> **Note:** A device with at least one CRITICAL finding is never rated Low: if its score would put it in the Low band, it is raised to High. (A score already in the Medium band stays Medium.)

---

## CVE Lookup

The scanner can match identified services against known CVEs from the [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities).

- **Opt-in.** It is off by default. Turn it on in the web dashboard under **Settings → "Check known CVEs (NVD)"**. It is skipped in dry-run mode.
- **Lookup strategy.** If a port has a CPE, NVD is queried by CPE (`virtualMatchString`). With no CPE, it falls back to a keyword search on `<product> <version>` and keeps only CVEs whose configurations reference that exact version, to cut keyword false positives. With no CPE and no product + version, nothing is queried.
- **Database-backed cache.** Results are stored in the scan database (`cve_cache` table) and reused for 7 days, so repeat scans don't re-query NVD for the same service.
- **Rate limiting.** Requests are spaced to respect NVD's limits: about one every 6 seconds without an API key, one every 0.6 seconds with `NVD_API_KEY` set in the environment.
- **Reporting.** Each match is a `cve_match` finding with severity taken from its CVSS base score. At most 5 CVEs are reported per port (most severe first), and CVEs together add at most 30 points to a device's risk score.
- **Failure handling.** A failed or empty NVD response never fails a scan; the device simply gets no CVE findings.

**Current limits — read before relying on it:**

- The lookup needs a product and version for each open port. Those only come from banner fingerprinting, which no entry point currently enables, and the scanner never builds a CPE. As shipped, switching the setting on therefore produces no CVE findings ([#13](https://github.com/pminhas24/iot-security-scanner/issues/13)). The lookup, cache, and keyword fallback are exercised by the test suite, not yet by a real scan.
- It is wired into dashboard scans only. The CLI and the standalone exe have no CVE lookup.

---

## Active vs Passive Scanning

The scanner operates primarily in **active mode**, where it directly probes targets and generates network traffic. No passive scanning (e.g., ARP monitoring) is currently implemented.

| Technique | Mode | Details |
|---|---|---|
| TCP ping sweep | Active | Stdlib `socket` connect/RST probes against a handful of common ports enumerate live hosts — no ICMP, no elevated privileges |
| TCP connect scan | Active | Stdlib `socket` full TCP handshake per port; the only port-scan technique (no SYN scan) |
| Banner-based service/version fingerprinting | Active | Implemented (`PortScanner(fingerprint=True)`) but not enabled by the CLI or dashboard; when on, reads bytes from an already-open TCP connection and parses product/version from the banner |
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
- **Per-device port scans** are executed sequentially in the CLI pipeline. No thread pool is used for the scanning phases; parallelism was traded for simplicity and to avoid overwhelming constrained IoT devices.
- **Web dashboard scan triggers** dispatch scans as a **daemon background thread**, returning immediately with a "started" response. A running-scan record in the database prevents concurrent overlapping scans (a second start request gets HTTP 409).
- **Credential testing** is deliberately rate-limited (2-second delay between attempts, 5-attempt cap per service, 3-consecutive-failure lockout) to protect target devices from accidental denial of service.

---

## Safety and Ethical Use

> **This tool is intended for use on networks and devices you own or have explicit written authorization to test. Unauthorized scanning is illegal in most jurisdictions.**

- Only run this scanner against networks and devices you control or have been given written permission to assess.
- Use `--dry-run` to see which credential tests would run without attempting any logins. Discovery and port scanning still connect to the target.
- The credential tester includes hard limits (`max_attempts=5`, `lockout_threshold=3`) specifically to avoid triggering account lockouts on target devices. Do not modify these values carelessly.
- Telnet probing uses raw socket I/O with built-in delays to avoid overwhelming resource-constrained firmware.
- Scan activity is logged to the console; pass `--log-file scan.log` to also keep a file for audit trail purposes.
- Results stored in the database may contain sensitive device and credential information — restrict access to the `iot_scanner.db` file accordingly.

---

## Download and Run (Windows, no Python needed)

A standalone `iot-scanner.exe` is published on the [Releases page](https://github.com/pminhas24/iot-security-scanner/releases). It is the scan-only command-line tool: everything in [Usage](#usage) except the web dashboard (`--web`) and the PostgreSQL option.

1. Download `iot-scanner.exe` and `iot-scanner.exe.sha256` from the latest release.
2. Verify the download in PowerShell — the two hashes must match:
   ```powershell
   Get-FileHash .\iot-scanner.exe -Algorithm SHA256
   Get-Content .\iot-scanner.exe.sha256
   ```
3. Run it from PowerShell or Command Prompt, using the same flags as `python src/cli.py`:
   ```powershell
   .\iot-scanner.exe -r 192.168.1.0/24 -p --fingerprint --vuln-check --dry-run -o results.json
   ```

The exe is unsigned, so Windows SmartScreen may show "Windows protected your PC" on first run: click **More info**, then **Run anyway**. The release notes list the known limitations.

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

# Optional: install the project itself (needed to run the test suite)
pip install -e .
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

### Full Assessment Pipeline

```bash
# Discovery + ports + fingerprinting + vulnerability checks
python src/cli.py -r 192.168.1.0/24 -p --fingerprint --vuln-check

# Preview vulnerability checks without connecting (dry run)
python src/cli.py -r 192.168.1.0/24 -p --vuln-check --dry-run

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
```

### Global Flags

| Flag | Description |
|---|---|
| `-v, --verbose` | Enable debug output |
| `-o, --output FILE` | Write results to JSON file |
| `--log-file FILE` | Write logs to file |
| `--dry-run` | Preview vulnerability checks without connecting |

---

## Example Output

**JSON result for a scanned device** (illustrative and abridged — some fields are omitted):

```json
{
  "ip_address": "192.168.1.145",
  "hostname": "nest-cam-living",
  "mac_address": "",
  "vendor": "",
  "state": "up",
  "port_scan": {
    "open_ports": [
      { "port": 80, "service": "http", "product": "", "version": "", "cpe": null, "is_dangerous": true, "severity": "medium" },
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
    "risk_score": 11,
    "risk_level": "low",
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
      }
    ]
  }
}
```

**REST API endpoints:**

```bash
curl http://localhost:5000/api/devices
curl http://localhost:5000/api/vulnerabilities?severity=critical
curl http://localhost:5000/api/risk-summary
curl -X POST http://localhost:5000/api/scan/start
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
│   ├── scanner/
│   │   ├── network_discovery.py      # Phase 1: stdlib TCP ping sweep, host enumeration
│   │   ├── tcp_probe.py              # Shared TCP probe (open / closed / refused) and banner reader
│   │   ├── port_scanner.py           # Phase 2: TCP-connect scan, dangerous port classification
│   │   ├── service_signatures.py     # Banner → product/version parser (not yet enabled by an entry point)
│   │   ├── device_fingerprinting.py  # Phase 3: layered device classification (MAC-vendor layer dormant)
│   │   ├── signatures.py             # Vendor/hostname/HTTP/port signature tables (130+ entries)
│   │   ├── vulnerability_checker.py  # Phase 4: Credential tests, risk scoring
│   │   ├── cve_lookup.py             # NVD API 2.0 lookup
│   │   ├── cve_cache.py              # Database-backed cache in front of the NVD lookup
│   │   └── models.py                 # Dataclasses: PortInfo, VulnerabilityReport, etc.
│   ├── database/
│   │   └── db_manager.py             # Phase 5: SQLite CRUD + query methods
│   ├── api/
│   │   ├── app.py                    # Phase 6: Flask routes (HTML + REST API)
│   │   └── config.py                 # Dashboard settings (JSON file)
│   └── frontend/
│       ├── static/app.js             # HTMX + Tailwind frontend
│       └── templates/                # Jinja2 templates
├── tests/                            # pytest test suite
├── scripts/                          # Helper scripts for the standalone exe, plus a results SQL query
├── docs/                             # Packaging and smoke-test docs
├── dev_run.py                        # Seeds demo data, starts dev server
├── iot-scanner.spec                  # PyInstaller spec for the standalone exe
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## Security Capabilities

| Capability | Details |
|---|---|
| Default Credential Testing | A built-in list of 17 username/password pairs for SSH, Telnet, and HTTP Basic Auth; at most 5 are tried per service |
| Dangerous Protocol Detection | Flags Telnet (CRITICAL), FTP (HIGH), RTSP (HIGH), HTTP (MEDIUM) |
| Context-Aware Severity | Severity downgraded when a port is expected for the identified device type |
| Banner Grabbing | HTTP `Server` headers and page titles extracted for fingerprinting |
| UPnP Enumeration | Unicast M-SEARCH to the device and device description XML parsing, when a UPnP port is found open |
| Service Version Detection | Banner-based product/version parsing exists in code but is not enabled by the CLI or dashboard ([#13](https://github.com/pminhas24/iot-security-scanner/issues/13)) |
| CVE Lookup | Opt-in NVD lookup with a 7-day database cache; see [CVE Lookup](#cve-lookup) for current limits |
| Risk Scoring | 0–100 per-device composite score drives prioritized remediation output |
| Scan History | Full historical records, queryable by device IP and by finding severity |

---

## Limitations

- No MAC address or vendor detection — host discovery uses a TCP sweep, not ARP, so those fields are always empty
- Subnet detection assumes a /24 mask; non-standard CIDRs require manual `-r` input
- Default credential list covers common IoT defaults only — not a full brute-force tool
- No service version detection from a real scan — banner fingerprinting is not enabled by any entry point, so product/version are always empty
- CVE lookup is dashboard-only and, because of the point above, does not produce findings yet; in practice detection is still rule-based (see [CVE Lookup](#cve-lookup))
- SQLite is the only supported database; the `--db-type postgresql` option is known to be broken
- UPnP/SSDP probing only runs when port 49152, 1900 or 5000 is found open, and none of those are in the default port list — add them with `--ports` to use it
- Web dashboard scan triggers use background threads with no persistent job queue
- MQTT and CoAP payloads are not actively probed — only port presence is noted

---

## Future Improvements

- Enable banner fingerprinting from the CLI and dashboard so CVE lookup has product/version data to match on
- MQTT broker interaction testing (unauthenticated subscribe/publish checks)
- CoAP active probing (`GET /.well-known/core` resource discovery)
- Scheduled recurring scans with change-detection alerts
- Export to PDF / CSV for audit reporting
- Docker image with pre-configured PostgreSQL backend
- Passive scanning mode (ARP monitoring) to reduce active traffic footprint
- Plugin interface for custom vulnerability checks and device signatures

---


## License

MIT License — see [LICENSE](LICENSE) for details.
