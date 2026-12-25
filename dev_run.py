#!/usr/bin/env python
"""
dev_run.py — Run the IoT Scanner dashboard locally without Docker.

Seeds a local SQLite database with realistic demo IoT devices so the full
dashboard (risk counts, device table, detail pages, settings panel) can be
used and tested immediately.

Usage:
    python dev_run.py                 # Seed demo data and start dashboard
    python dev_run.py --port 8080     # Use a different port
    python dev_run.py --reseed        # Drop and recreate demo data, then start
    python dev_run.py --no-seed       # Start with whatever data is already in DB
    python dev_run.py --test          # Run the test suite and exit
    python dev_run.py --test -v       # Run tests with verbose output
"""

import argparse
import os
import sqlite3
import subprocess
import sys

DEMO_DB = os.path.join(os.path.dirname(__file__), "demo.db")

# ---------------------------------------------------------------------------
# Schema (mirrors DatabaseManager.SQLITE_SCHEMA)
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_timestamp  TEXT DEFAULT (datetime('now')),
    network_range   TEXT NOT NULL,
    scan_type       TEXT NOT NULL,
    devices_found   INTEGER DEFAULT 0,
    duration_sec    REAL DEFAULT 0,
    status          TEXT DEFAULT 'completed',
    progress        TEXT DEFAULT '',
    started_at      TEXT DEFAULT (datetime('now')),
    finished_at     TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    device_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    ip_address      TEXT NOT NULL,
    hostname        TEXT DEFAULT '',
    mac_address     TEXT DEFAULT '',
    vendor          TEXT DEFAULT '',
    state           TEXT DEFAULT 'unknown',
    os_guess        TEXT DEFAULT '',
    device_type     TEXT DEFAULT 'unknown',
    manufacturer    TEXT DEFAULT '',
    model           TEXT DEFAULT '',
    firmware_version TEXT DEFAULT '',
    risk_score      INTEGER DEFAULT 0,
    risk_level      TEXT DEFAULT 'not_assessed',
    not_assessed_reason TEXT DEFAULT '',
    password_check  TEXT DEFAULT '',
    cve_check       TEXT DEFAULT '',
    first_seen      TEXT DEFAULT (datetime('now')),
    last_seen       TEXT DEFAULT (datetime('now')),
    UNIQUE(scan_id, ip_address)
);

CREATE TABLE IF NOT EXISTS open_ports (
    port_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    port            INTEGER NOT NULL,
    protocol        TEXT DEFAULT 'tcp',
    service         TEXT DEFAULT 'unknown',
    product         TEXT DEFAULT '',
    version         TEXT DEFAULT '',
    is_dangerous    INTEGER DEFAULT 0,
    danger_reason   TEXT DEFAULT '',
    severity        TEXT DEFAULT 'info'
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       INTEGER NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    vuln_type       TEXT NOT NULL,
    severity        TEXT NOT NULL,
    details         TEXT DEFAULT '',
    remediation     TEXT DEFAULT '',
    port            INTEGER,
    discovered_at   TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_devices_scan_id ON devices(scan_id);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address);
CREATE INDEX IF NOT EXISTS idx_open_ports_device ON open_ports(device_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_device ON vulnerabilities(device_id);
"""

# ---------------------------------------------------------------------------
# Demo data
# ---------------------------------------------------------------------------

# What a full scan with Dry Run off would report for six made-up devices. The
# ports, wording, ratings and scores follow the scanner's own rules (checked by
# tests/test_demo_data.py), and the CVEs are real NVD entries for nginx 1.18.0.
# MAC addresses and vendors are left out, as for devices on another subnet.
DEMO_DEVICES = [
    {
        "ip": "192.168.1.42",
        "hostname": "ipcam-front-door",
        "device_type": "camera",
        "risk_score": 76,
        "risk_level": "critical",
        "ports": [
            (23, "tcp", "telnet", "", "", 1,
             "Telnet - unencrypted remote shell, credentials sent in plaintext", "critical"),
            (80, "tcp", "http", "", "", 1,
             "HTTP - unencrypted web interface, credentials may be exposed", "medium"),
            (554, "tcp", "rtsp", "", "", 1,
             "RTSP - camera streaming protocol, often unauthenticated", "high"),
        ],
        "vulns": [
            ("insecure_protocol", "high",
             "Telnet service is running on port 23. Telnet transmits all data including "
             "credentials in plaintext.",
             "Disable Telnet and use SSH instead for remote administration.", 23),
            ("default_credentials", "critical",
             "HTTP accessible with default credentials admin/admin at "
             "http://192.168.1.42:80/",
             "Change the password for user 'admin' immediately. Consider enabling "
             "HTTPS and restricting admin access.", 80),
            ("dangerous_port", "critical",
             "Telnet - unencrypted remote shell, credentials sent in plaintext "
             "(unexpected for camera devices)",
             "Consider disabling port 23 (telnet) if not needed. Use encrypted "
             "alternatives where possible.", 23),
            ("dangerous_port", "low",
             "HTTP - unencrypted web interface, credentials may be exposed (common for "
             "camera devices, downgraded from medium)",
             "Consider disabling port 80 (http) if not needed. Use encrypted alternatives"
             " where possible.", 80),
            ("dangerous_port", "medium",
             "RTSP - camera streaming protocol, often unauthenticated (common for camera "
             "devices, downgraded from high)",
             "Consider disabling port 554 (rtsp) if not needed. Use encrypted "
             "alternatives where possible.", 554),
        ],
    },
    {
        "ip": "192.168.1.1",
        "hostname": "router.home",
        "device_type": "router",
        "risk_score": 33,
        "risk_level": "medium",
        "ports": [
            (22, "tcp", "ssh", "dropbear", "2019.78", 0,
             "", "info"),
            (80, "tcp", "http", "nginx", "1.18.0", 1,
             "HTTP - unencrypted web interface, credentials may be exposed", "medium"),
            (443, "tcp", "https", "", "", 0,
             "", "info"),
        ],
        "vulns": [
            ("dangerous_port", "low",
             "HTTP - unencrypted web interface, credentials may be exposed (common for "
             "router devices, downgraded from medium)",
             "Consider disabling port 80 (http) if not needed. Use encrypted alternatives"
             " where possible.", 80),
            ("cve_match", "high",
             "CVE-2021-23017: may be affected (based on version): A security issue in "
             "nginx resolver was identified, which might allow an attacker who is able to"
             " forge UDP packets from the DNS server to cause 1-byte memory overwrite, "
             "resulting in worker process crash or potential other impact.",
             "Check whether this device's software has been updated past the versions "
             "listed for CVE-2021-23017, and update it if not.", 80),
            ("cve_match", "high",
             "CVE-2023-44487: may be affected (based on version): The HTTP/2 protocol "
             "allows a denial of service (server resource consumption) because request "
             "cancellation can reset many streams quickly, as exploited in the wild in "
             "August through October 2023.",
             "Check whether this device's software has been updated past the versions "
             "listed for CVE-2023-44487, and update it if not.", 80),
            ("cve_match", "high",
             "CVE-2021-3618: may be affected (based on version): ALPACA is an application"
             " layer protocol content confusion attack, exploiting TLS servers "
             "implementing different protocols but using compatible certificates, such as"
             " multi-domain or wildcard certificates. A MiTM attacker having access to "
             "victim's traffic at the TCP/IP layer can redirect traffic from one "
             "subdomain to another, resulting in a valid TLS session. This breaks the "
             "authentication of TLS and cross-protocol attacks may be possible where the "
             "behavior of one protocol service may compromise the other at the "
             "application layer.",
             "Check whether this device's software has been updated past the versions "
             "listed for CVE-2021-3618, and update it if not.", 80),
            ("cve_match", "high",
             "CVE-2022-41742: may be affected (based on version): NGINX Open Source "
             "before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before "
             "versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 "
             "have a vulnerability in the module ngx_http_mp4_module that might allow a "
             "local attacker to cause a worker process crash, or might result in worker "
             "process memory disclosure by using a specially crafted audio or video file."
             " The issue affects only NGINX products that are built with the module "
             "ngx_http_mp4_module, when the mp4 directive is used in the configuration "
             "file. Further, the attack is possible only if an attacker can trigger "
             "processing of a specially crafted audio or video file with the module "
             "ngx_http_mp4_module.",
             "Check whether this device's software has been updated past the versions "
             "listed for CVE-2022-41742, and update it if not.", 80),
            ("cve_match", "high",
             "CVE-2022-41741: may be affected (based on version): NGINX Open Source "
             "before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before "
             "versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 "
             "have a vulnerability in the module ngx_http_mp4_module that might allow a "
             "local attacker to corrupt NGINX worker memory, resulting in its termination"
             " or potential other impact using a specially crafted audio or video file. "
             "The issue affects only NGINX products that are built with the "
             "ngx_http_mp4_module, when the mp4 directive is used in the configuration "
             "file. Further, the attack is possible only if an attacker can trigger "
             "processing of a specially crafted audio or video file with the module "
             "ngx_http_mp4_module.",
             "Check whether this device's software has been updated past the versions "
             "listed for CVE-2022-41741, and update it if not.", 80),
            ("cve_truncated", "info",
             "+1 more: 5 of 6 CVEs shown for port 80 (version matches first, then highest"
             " CVSS score).",
             "", 80),
        ],
    },
    {
        "ip": "192.168.1.78",
        "hostname": "hp-laserjet",
        "device_type": "printer",
        "risk_score": 26,
        "risk_level": "low",
        "ports": [
            (21, "tcp", "ftp", "", "", 1,
             "FTP - unencrypted file transfer protocol, often allows anonymous access", "high"),
            (80, "tcp", "http", "lighttpd", "1.4.55", 1,
             "HTTP - unencrypted web interface, credentials may be exposed", "medium"),
            (443, "tcp", "https", "", "", 0,
             "", "info"),
            (8080, "tcp", "http-alt", "", "", 1,
             "HTTP-Alt - often an admin or debug interface left exposed", "medium"),
        ],
        "vulns": [
            ("dangerous_port", "high",
             "FTP - unencrypted file transfer protocol, often allows anonymous access "
             "(unexpected for printer devices)",
             "Consider disabling port 21 (ftp) if not needed. Use encrypted alternatives "
             "where possible.", 21),
            ("dangerous_port", "low",
             "HTTP - unencrypted web interface, credentials may be exposed (common for "
             "printer devices, downgraded from medium)",
             "Consider disabling port 80 (http) if not needed. Use encrypted alternatives"
             " where possible.", 80),
            ("dangerous_port", "medium",
             "HTTP-Alt - often an admin or debug interface left exposed (unexpected for "
             "printer devices)",
             "Consider disabling port 8080 (http-alt) if not needed. Use encrypted "
             "alternatives where possible.", 8080),
            ("cve_lookup_unavailable", "info",
             "CVE lookup unavailable for lighttpd 1.4.55 on port 80 (NVD request timed "
             "out). This service was NOT checked against known CVEs.",
             "Run the scan again later. If it keeps failing, check that this machine can "
             "reach services.nvd.nist.gov.", 80),
        ],
    },
    {
        "ip": "192.168.1.55",
        "hostname": "roku-living-room",
        "device_type": "media_player",
        "risk_score": 0,
        "risk_level": "low",
        "ports": [],
        "vulns": [],
    },
    {
        "ip": "192.168.1.101",
        "hostname": "macbook-pro",
        "device_type": "computer",
        "risk_score": 0,
        "risk_level": "low",
        "ports": [],
        "vulns": [],
    },
    {
        "ip": "192.168.1.120",
        "hostname": "nest-thermostat",
        "device_type": "smart_appliance",
        "risk_score": 0,
        "risk_level": "low",
        "ports": [
            (443, "tcp", "https", "", "", 0,
             "", "info"),
        ],
        "vulns": [],
    },
]


# ---------------------------------------------------------------------------
# Seed logic
# ---------------------------------------------------------------------------

def seed_demo_data(db_path: str, reseed: bool = False) -> None:
    """Create schema and insert demo devices. Skips if data already exists."""
    if reseed and os.path.exists(db_path):
        os.remove(db_path)
        print(f"  Removed existing DB: {db_path}")

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)

    cursor = conn.cursor()

    # Skip if data already seeded
    cursor.execute("SELECT COUNT(*) FROM scans")
    if cursor.fetchone()[0] > 0 and not reseed:
        print(f"  Demo data already present in {db_path} — skipping seed.")
        conn.close()
        return

    # Insert a scan
    cursor.execute(
        "INSERT INTO scans (network_range, scan_type, devices_found, duration_sec, scan_timestamp) "
        "VALUES (?, ?, ?, ?, datetime('now'))",
        ("192.168.1.0/24", "full", len(DEMO_DEVICES), 41.7),
    )
    scan_id = cursor.lastrowid

    for d in DEMO_DEVICES:
        cursor.execute(
            """INSERT INTO devices
               (scan_id, ip_address, hostname, state, device_type,
                risk_score, risk_level)
               VALUES (?, ?, ?, 'up', ?, ?, ?)""",
            (scan_id, d["ip"], d["hostname"], d["device_type"],
             d["risk_score"], d["risk_level"]),
        )
        device_id = cursor.lastrowid

        for port in d["ports"]:
            cursor.execute(
                """INSERT INTO open_ports
                   (device_id, port, protocol, service, product, version,
                    is_dangerous, danger_reason, severity)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (device_id, *port),
            )

        for vuln in d["vulns"]:
            cursor.execute(
                """INSERT INTO vulnerabilities
                   (device_id, vuln_type, severity, details, remediation, port)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (device_id, *vuln),
            )

    conn.commit()
    conn.close()
    print(f"  Seeded {len(DEMO_DEVICES)} demo devices into {db_path}")


# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------

def run_server(db_path: str, port: int) -> None:
    from api.app import create_app

    app = create_app({"db_type": "sqlite", "db_path": db_path})
    print(f"\n  Open http://localhost:{port}/ in your browser")
    print("  Press Ctrl+C to stop\n")
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)


def run_tests(extra_args: list) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/"] + extra_args,
    )
    sys.exit(result.returncode)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run IoT Scanner dashboard locally with demo data",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--port", type=int, default=5000, help="HTTP port (default: 5000)")
    parser.add_argument("--db", default=DEMO_DB, help="SQLite database path")
    parser.add_argument("--reseed", action="store_true", help="Drop and recreate demo data")
    parser.add_argument("--no-seed", action="store_true", help="Skip seeding — use existing DB")
    parser.add_argument("--test", action="store_true", help="Run test suite instead of server")
    args, remaining = parser.parse_known_args()

    if args.test:
        print("Running test suite...\n")
        run_tests(remaining)
        return

    print("\nIoT Scanner — local dev mode")
    print("=" * 40)

    if not args.no_seed:
        seed_demo_data(args.db, reseed=args.reseed)

    run_server(args.db, args.port)


if __name__ == "__main__":
    main()
