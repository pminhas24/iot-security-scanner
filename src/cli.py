"""
Unified CLI Entry Point for the IoT Security Scanner.

Orchestrates the full scan pipeline:
  1. Network discovery (host detection)
  2. Port scanning & service detection       (--scan-ports / -p)
  3. Device fingerprinting & classification  (--fingerprint)
  4. Vulnerability detection                 (--vuln-check)
  5. Database storage                        (--save-db)
  6. Web dashboard                           (--web / -w)

Started without any argument, for example with a double-click, it opens the
dashboard instead (see launcher.py).
"""

import argparse
import errno
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional

import app_paths
from scanner.network_discovery import (
    NetworkDiscovery,
    SWEEP_WORKERS,
    NetworkScanError,
    plain,
    setup_logging,
)
from scanner.cve_status import cve_check_line, cve_counts
from scanner.port_scanner import PortScanner, parse_ports
from scanner.models import NOT_ASSESSED, DeviceScanResult, Severity

if TYPE_CHECKING:
    from database.db_manager import DatabaseManager
    from scanner.cve_cache import CveCache


# Exit code after Ctrl+C, as shells use it.
STOPPED = 130


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all flags across phases."""
    parser = argparse.ArgumentParser(
        description="IoT Security Scanner - Discover, scan, and assess IoT devices",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Without any option, the dashboard opens in your browser.

Examples:
  %(prog)s -r 192.168.1.0/24                    # Host discovery only
  %(prog)s -r 192.168.1.0/24 -p                 # Discovery + port scan
  %(prog)s -t 192.168.1.87 -p -v                # Scan single device, verbose
  %(prog)s -r 192.168.1.0/24 -p --fingerprint   # Discovery + ports + fingerprint
  %(prog)s -q -p --vuln-check                   # Quick scan + ports + vulns
  %(prog)s --web                                 # Start web dashboard
""",
    )

    # === Original flags (backward compatible) ===
    parser.add_argument(
        "-r", "--range",
        help="Network range to scan in CIDR notation (e.g., 192.168.1.0/24)",
    )
    parser.add_argument(
        "-t", "--target",
        help="Specific IP address to scan",
    )
    parser.add_argument(
        "-q", "--quick",
        action="store_true",
        help="Perform quick scan with port detection (uses NetworkDiscovery.quick_scan)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose/debug output",
    )
    parser.add_argument(
        "-o", "--output",
        help="Output file path for JSON results",
    )
    parser.add_argument(
        "--log-file",
        help="Log file path",
    )

    # === Phase 2: Port Scanning ===
    phase2 = parser.add_argument_group("Port Scanning (Phase 2)")
    phase2.add_argument(
        "-p", "--scan-ports",
        action="store_true",
        help="Enable detailed port scanning and service detection",
    )
    phase2.add_argument(
        "--ports",
        help="Comma-separated list of ports to scan (default: 21,22,23,80,443,554,8080,8443,9000)",
    )

    # === Phase 3: Fingerprinting (placeholder for next phase) ===
    phase3 = parser.add_argument_group("Device Fingerprinting (Phase 3)")
    phase3.add_argument(
        "--fingerprint",
        action="store_true",
        help="Enable device fingerprinting and classification",
    )

    # === Phase 4: Vulnerability Detection (placeholder) ===
    phase4 = parser.add_argument_group("Vulnerability Detection (Phase 4)")
    phase4.add_argument(
        "--vuln-check",
        action="store_true",
        help=(
            "Enable vulnerability detection: default credentials, dangerous "
            "ports, and known CVEs a device may be affected by. Also identifies "
            "service versions from banners and looks them up in the NVD CVE "
            "database"
        ),
    )
    phase4.add_argument(
        "--no-cve-lookup",
        action="store_true",
        help=(
            "With --vuln-check, skip the NVD CVE lookup (no service names "
            "or versions are sent to nvd.nist.gov; works offline)"
        ),
    )
    phase4.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Report which credential tests would run without attempting any "
            "logins, and skip the CVE lookup (discovery and port scanning "
            "still connect to the target)"
        ),
    )

    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Check that every library a scan needs is present and works, then "
            "exit. Opens no connection and attempts no login"
        ),
    )

    # === Phase 5: Database (placeholder) ===
    phase5 = parser.add_argument_group("Database Storage (Phase 5)")
    phase5.add_argument(
        "--save-db",
        action="store_true",
        help="Save scan results to database",
    )
    phase5.add_argument(
        "--db-path",
        default=str(app_paths.database_file()),
        help="SQLite database file path (default: %(default)s)",
    )

    # === Phase 6: Web Dashboard (placeholder) ===
    phase6 = parser.add_argument_group("Web Dashboard (Phase 6)")
    phase6.add_argument(
        "-w", "--web",
        action="store_true",
        help="Start the web dashboard server",
    )
    phase6.add_argument(
        "--web-port",
        type=int,
        default=5000,
        help="Web dashboard port (default: 5000)",
    )
    phase6.add_argument(
        "--web-host",
        default="127.0.0.1",
        help=(
            "Address the web dashboard listens on (default: 127.0.0.1, this "
            "computer only). 0.0.0.0 lets other devices on your network open "
            "it; the dashboard has no login, so they can read results and "
            "start scans"
        ),
    )

    return parser


def main() -> None:
    """Main entry point: the dashboard without arguments, or else the CLI."""
    # A console may not have every character, such as those in a device's name;
    # showing them must not stop the program (#54).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    if len(sys.argv) == 1:
        import launcher
        sys.exit(launcher.run())

    parser = build_parser()
    args = parser.parse_args()
    try:
        custom_ports = parse_ports(args.ports) if args.ports else None
    except ValueError as e:
        parser.error(f"--ports: {e}")

    if args.self_test:
        import self_test
        sys.exit(0 if self_test.run() else 1)

    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    setup_logging(level=log_level, log_file=args.log_file)

    # --- Phase 6: Web Dashboard (early exit) ---
    if args.web:
        try:
            from api.app import create_app

            db_config = _build_db_config(args)
            app = create_app(db_config=db_config, web_host=args.web_host)
            print(f"\nStarting IoT Security Scanner Web Dashboard on port {args.web_port}...")
            print(f"Open http://localhost:{args.web_port}/ in your browser\n")
            if args.web_host not in ("127.0.0.1", "localhost", "::1"):
                print(f"WARNING: listening on {args.web_host}. The dashboard "
                      f"has no login: anyone who can reach it can read "
                      f"results and start scans.\n")
            # Never debug=True: Flask's debugger can run code sent to it.
            app.run(host=args.web_host, port=args.web_port, debug=False)
        except ImportError as e:
            print(f"Error: the web dashboard could not start: {e}")
            sys.exit(1)
        return

    # --- Scan Pipeline ---
    not_saved = False
    lock = app_paths.password_lock()
    if args.vuln_check and not args.dry_run:
        # Two scans at once would add up their attempts on the same device.
        try:
            free = lock.acquire()
        except OSError as e:
            print(f"Error: cannot make sure that no other scan is testing "
                  f"passwords: {e}")
            sys.exit(1)
        if not free:
            print("Error: Another scan is testing passwords, from the dashboard "
                  "or another window. Wait until it has finished, or use "
                  "--dry-run.")
            sys.exit(1)
    try:
        scan_start = time.time()

        # Step 1: Network Discovery
        print("\n" + "=" * 60)
        print("  IoT Security Scanner")
        print("=" * 60)

        nd = NetworkDiscovery()
        results: list[DeviceScanResult] = []
        stopped = False
        try:
            _run_steps(args, nd, custom_ports, results)
        except KeyboardInterrupt:
            stopped = True
            print("\n\n[!] Stopping. Keeping what was found so far...")
            if not results:
                results = [DeviceScanResult(device=d) for d in nd.found_so_far]
            for r in results:
                if args.vuln_check and r.vulnerability_report is None:
                    r.stopped = True
            if not results:
                print("Scan cancelled before any device was found; "
                      "nothing was saved.")
                sys.exit(STOPPED)

        scan_duration = time.time() - scan_start
        if args.vuln_check:
            for r in results:
                r.cve_check = cve_check_line(r, _cve_status(args))

        # --- Output --- (before the database, which may fail; see #40)
        _print_results(results, cve_status=_cve_status(args), incomplete=stopped)

        if args.output:
            try:
                _save_json(results, args.output,
                           cve_status=_cve_status(args), incomplete=stopped)
            except OSError as e:
                not_saved = True
                print(f"[!] Could not write {args.output}: {e}")

        # Step 5: Database Storage (Phase 5)
        if args.save_db and results:
            try:
                from database.db_manager import DatabaseManager

                db_config = _build_db_config(args)
                print(f"\n[*] Saving results to {args.db_path}...")
                with DatabaseManager(**db_config) as db:
                    db.initialize_schema()
                    network_range = args.range or nd.get_network_range()
                    scan_type = (
                        "targeted" if args.target
                        else "full" if args.vuln_check
                        else "quick" if args.quick else "discovery")
                    scan_id = db.save_scan(
                        network_range=network_range,
                        scan_type=scan_type,
                        results=results,
                        duration_sec=scan_duration,
                        incomplete=stopped,
                    )
                    print(f"[+] Results saved (scan_id: {scan_id})")
            except Exception as e:
                not_saved = True
                print(f"[!] Could not save to the database: {e}")

        # Summary
        print(f"\n{'=' * 60}")
        if stopped:
            print(f"  INCOMPLETE: the scan was stopped after {scan_duration:.1f}s."
                  f"\n  There may be more devices and problems than listed here.")
        else:
            print(f"  Scan completed in {scan_duration:.1f}s")
        print(f"  Devices found: {len(results)}")
        if args.scan_ports:
            total_open = sum(
                len(r.port_scan.open_ports) for r in results if r.port_scan
            )
            total_dangerous = sum(
                len(r.port_scan.dangerous_ports) for r in results if r.port_scan
            )
            print(f"  Open ports: {total_open}")
            print(f"  Dangerous ports: {total_dangerous}")
        if args.vuln_check:
            critical = sum(
                1 for r in results
                if r.vulnerability_report
                and r.vulnerability_report.risk_level == "critical"
            )
            high = sum(
                1 for r in results
                if r.vulnerability_report
                and r.vulnerability_report.risk_level == "high"
            )
            if critical or high:
                print(f"  Critical risk devices: {critical}")
                print(f"  High risk devices: {high}")
            unknown = sum(1 for r in results if r.risk_level == NOT_ASSESSED)
            if unknown:
                print(f"  NOT ASSESSED: {unknown} device(s) - this scan cannot "
                      f"say whether they are safe")
            unchecked = sum(1 for r in results if cve_counts(r)[2])
            if unchecked:
                print(f"  CVE lookup unavailable: {unchecked} device(s) "
                      f"- NOT checked against known CVEs, scan again later")
        print(f"{'=' * 60}\n")

    except NetworkScanError as e:
        print(f"\nScan Error: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\nScan cancelled by user.")
        sys.exit(STOPPED)
    finally:
        lock.release()

    if not_saved:
        sys.exit(1)
    if stopped:
        sys.exit(STOPPED)


def _run_steps(
    args: argparse.Namespace,
    nd: NetworkDiscovery,
    custom_ports: Optional[list[int]],
    results: list[DeviceScanResult],
) -> None:
    """
    Find the devices and run the chosen checks on them.

    Fills in "results" as it goes, so that they survive Ctrl+C.
    """
    sweep = _SweepPrinter()

    if args.target:
        print(f"\n[*] Scanning target device: {args.target}")
        devices = [nd.scan_device(args.target)]
    elif args.quick:
        print("\n[*] Running quick scan...")
        devices = nd.quick_scan(args.range, progress=sweep)
    else:
        print("\n[*] Discovering hosts on network...")
        devices = nd.discover_hosts(args.range, progress=sweep)

    silent = 0 if args.target else len(devices) - sweep.found
    if silent > 0:
        print(f"    {silent} more found in this computer's ARP table "
              f"(on the network, but they answered no probe)")
    print(f"[+] Found {len(devices)} device(s)")

    # Step 2: Port Scanning (Phase 2)
    results += [DeviceScanResult(device=d) for d in devices]
    if args.scan_ports and devices:
        print(f"\n[*] Scanning ports on {len(devices)} device(s)...")
        # The vulnerability check needs to know what is running on each
        # open port (product + version) to look it up in the CVE
        # database, so it switches banner fingerprinting on.
        port_scanner = PortScanner(fingerprint=args.vuln_check)
        for i, r in enumerate(results, 1):
            ip = r.device.ip_address
            print(f"  [{i}/{len(results)}] Scanning {ip}...")
            r.port_scan = r.attempt(
                "port scan",
                lambda: port_scanner.scan_device(ip, ports=custom_ports))

        total_open = sum(
            len(r.port_scan.open_ports) for r in results if r.port_scan
        )
        total_dangerous = sum(
            len(r.port_scan.dangerous_ports) for r in results if r.port_scan
        )
        print(f"[+] Port scan complete: {total_open} open ports, "
              f"{total_dangerous} dangerous")

    # Step 3: Device Fingerprinting (Phase 3)
    if args.fingerprint and results:
        try:
            from scanner.device_fingerprinting import DeviceFingerprinter

            print(f"\n[*] Fingerprinting {len(results)} device(s)...")
            fingerprinter = DeviceFingerprinter()
            for r in results:
                r.fingerprint = r.attempt(
                    "fingerprinting",
                    lambda: fingerprinter.fingerprint(
                        r.device, port_scan=r.port_scan))
            print("[+] Fingerprinting complete")
        except ImportError as e:
            print(f"[!] Fingerprinting could not run: {e}")

    # Step 4: Vulnerability Detection (Phase 4)
    if args.vuln_check and results:
        try:
            from scanner.vulnerability_checker import VulnerabilityChecker

            print(f"\n[*] Running vulnerability checks on {len(results)} device(s)...")
            cve_cache, cve_db = None, None
            if _cve_lookup_enabled(args):
                cve_cache, cve_db = _open_cve_cache(args)
                print("    Known-CVE lookup is on: the name and version of "
                      "each identified service (nothing else) is sent to "
                      "nvd.nist.gov. It needs internet access and can add "
                      "several seconds per service. Use --no-cve-lookup "
                      "to skip it.")
            try:
                vuln_checker = VulnerabilityChecker(
                    dry_run=args.dry_run, cve_cache=cve_cache
                )
                for i, r in enumerate(results, 1):
                    print(f"  [{i}/{len(results)}] Checking "
                          f"{r.device.ip_address}...")
                    try:
                        r.vulnerability_report = r.attempt(
                            "vulnerability check",
                            lambda: vuln_checker.check(
                                r.device,
                                port_scan=r.port_scan,
                                fingerprint=r.fingerprint,
                            ))
                    except KeyboardInterrupt:
                        r.vulnerability_report = vuln_checker.interrupted
                        r.stopped = True
                        raise
            finally:
                if cve_db is not None:
                    cve_db.disconnect()
            print("[+] Vulnerability checks complete")
        except ImportError as e:
            print(f"[!] Vulnerability checks could not run: {e}")
            for r in results:
                r.errors.append(f"vulnerability check: {e}")


class _SweepPrinter:
    """
    Prints progress while a network is swept.

    A sweep of a large range can take minutes, during which the program would
    otherwise print nothing and look hung. Each device is announced as soon as it is found, and a
    "done/total" line is printed every 16 addresses for ranges up to 800
    addresses. Larger ranges print about 50 evenly spaced lines instead,
    plus a line whenever QUIET_SECONDS pass without one, so the output
    never goes silent for long whatever the range size.
    """

    # Longest the sweep may run without printing a progress line.
    QUIET_SECONDS = 30.0
    # Worst-case time to give up on unused addresses (5 ports x 0.5 s).
    SECONDS_PER_EMPTY_ADDRESS = 2.5

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self.found = 0
        self._last_line: Optional[float] = None

    def __call__(self, done: int, total: int, found: int, ip: str) -> None:
        now = self._clock()
        if self._last_line is None:
            self._last_line = now
            worst = -(-total // SWEEP_WORKERS) * self.SECONDS_PER_EMPTY_ADDRESS
            estimate = (f"{worst / 60:.0f} minutes" if worst >= 90
                        else f"{worst:.0f} seconds")
            print(f"    Checking {total} address(es), up to {SWEEP_WORKERS} "
                  f"at a time; this takes about {estimate} if most are unused.",
                  flush=True)
        if found > self.found:
            self.found = found
            print(f"    Found device: {ip}", flush=True)
        step = max(16, -(-total // 50))
        quiet_too_long = now - self._last_line >= self.QUIET_SECONDS
        if done % step == 0 or done == total or quiet_too_long:
            self._last_line = now
            print(f"    {done}/{total} addresses checked, "
                  f"{found} device(s) found", flush=True)


def _cve_lookup_enabled(args: argparse.Namespace) -> bool:
    """True when this run should query NVD for known CVEs."""
    return _cve_status(args) == "on"


def _cve_status(args: argparse.Namespace) -> str:
    """How the CVE check stands for this run: on, off, or why it was skipped."""
    if not args.vuln_check:
        return "off"
    if not args.scan_ports:
        # Nothing is known about open ports, so there is nothing to look up.
        return "not run - no port scan (add -p)"
    if args.dry_run:
        return "skipped (dry run)"
    if args.no_cve_lookup:
        return "skipped (--no-cve-lookup)"
    return "on"


def _open_cve_cache(
    args: argparse.Namespace,
) -> tuple["CveCache", Optional["DatabaseManager"]]:
    """
    Build the CVE cache for a CLI run.

    With --save-db the cache lives in that database, so repeat
    scans reuse earlier NVD answers. Otherwise it is in-memory for this
    run only, so the scanner does not create a database file the user
    never asked for.

    Returns:
        (CveCache, DatabaseManager or None). The caller disconnects the
        DatabaseManager when it is not None.
    """
    from scanner.cve_cache import CveCache, InMemoryCveStore

    if args.save_db:
        from database.db_manager import DatabaseManager

        db = DatabaseManager(**_build_db_config(args))
        try:
            db.connect()
            db.initialize_schema()
            return CveCache(db), db
        except Exception as e:
            db.disconnect()
            print(f"[!] The database cannot be used, so earlier CVE answers "
                  f"are not reused: {e}")
    return CveCache(InMemoryCveStore()), None


def _show(line: str) -> None:
    """Print one line that may contain text from a device."""
    print(plain(line))


def _print_results(
    results: list[DeviceScanResult], cve_status: str = "off",
    incomplete: bool = False,
) -> None:
    """Pretty-print scan results to stdout."""
    print()
    _show("-" * 60)
    _show(f"  SCAN RESULTS ({len(results)} devices)"
          f"{' - INCOMPLETE' if incomplete else ''}")
    _show(f"{'-' * 60}")

    for r in results:
        d = r.device
        print()
        _show(f"  IP: {d.ip_address}")
        _show(f"  Hostname: {d.hostname or 'N/A'}")
        _show(f"  MAC: {d.mac_address or 'N/A'}")
        _show(f"  Vendor: {d.vendor or 'N/A'}")
        _show(f"  State: {d.state}")

        # Fingerprint info
        if r.fingerprint:
            fp = r.fingerprint
            _show(f"  Device Type: {fp.device_type}")
            if fp.manufacturer:
                _show(f"  Manufacturer: {fp.manufacturer}")
            if fp.model:
                _show(f"  Model: {fp.model}")

        # Port scan info
        if r.port_scan and r.port_scan.open_ports:
            _show(f"  Open Ports ({len(r.port_scan.open_ports)}):")
            for p in r.port_scan.open_ports:
                danger_flag = " [DANGEROUS]" if p.is_dangerous else ""
                svc = f"{p.product} {p.version}".strip() or p.service
                if p.distro:
                    svc += f" ({p.distro} build)"
                _show(f"    {p.port}/tcp  {p.service:<12} {svc}{danger_flag}")
            if r.port_scan.dangerous_ports:
                _show(f"  *** {len(r.port_scan.dangerous_ports)} dangerous port(s) detected ***")

        elif d.open_ports and not r.port_scan:
            # Found by -q or -t, which look at the ports without -p.
            _show(f"  Open Ports ({len(d.open_ports)}):")
            for found in d.open_ports:
                risky = (PortScanner.get_severity_for_port(found["port"])
                         != Severity.INFO)
                _show(f"    {found['port']}/tcp  {found['service']}"
                      f"{' [DANGEROUS]' if risky else ''}")

        # Vulnerability info
        vr = r.vulnerability_report
        if r.risk_level == NOT_ASSESSED:
            _show(f"  Risk Score: NOT ASSESSED - {r.not_assessed_reason}")
        else:
            _show(f"  Risk Score: {vr.risk_score}/100 ({vr.risk_level.upper()})")
            for error in r.errors:
                _show(f"  Check failed: {error}")
            if r.stopped:
                _show("  The scan was stopped before all checks were done")
        if cve_status != "off":
            _show(f"  {r.password_check}")
            _show(f"  {cve_check_line(r, cve_status)}")
        if vr:
            if vr.vulnerabilities:
                _show(f"  Findings ({len(vr.vulnerabilities)}):")
                for v in vr.vulnerabilities:
                    _show(f"    [{v.severity.value.upper()}] {v.vuln_type}: {v.details}")

        print()


def _replace_file(path: Path, text: str) -> bool:
    """
    Put a whole new file in the place of an older one, which survives if this
    is stopped or the disk is full. Returns False if it cannot be done that
    way: for /dev/stdout, a file that is open elsewhere, or a read-only folder.
    """
    if path.exists() and not path.is_file():
        return False
    path = Path(os.path.realpath(path))
    part = path.with_name(f"{path.name}.{os.getpid()}.part")
    try:
        try:
            file = open(part, "w")
        except OSError as e:
            if e.errno in (errno.ENOSPC, errno.EDQUOT):
                raise  # writing directly would empty the older file first
            return False
        with file:
            file.write(text)
        try:
            os.replace(part, path)
        except OSError:
            return False
    finally:
        part.unlink(missing_ok=True)
    return True


def _save_json(
    results: list[DeviceScanResult], output_path: str, cve_status: str = "off",
    incomplete: bool = False,
) -> None:
    """
    Write results to a JSON file.

    With --vuln-check each device also gets the "cve_check" and
    "password_check" lines printed to the console, so a reader of the file
    can tell "checked, nothing found" from "could not check". Every device
    of a scan that was stopped early has "scan_incomplete": true.
    """
    data = []
    for r in results:
        entry = r.to_dict()
        if cve_status != "off":
            entry["cve_check"] = cve_check_line(r, cve_status)
            entry["password_check"] = r.password_check
        if incomplete:
            entry["scan_incomplete"] = True
        data.append(entry)
    text = json.dumps(data, indent=2)
    if not _replace_file(Path(output_path), text):
        with open(output_path, "w") as f:
            f.write(text)
    print(f"[+] Results saved to {output_path}")


def _build_db_config(args: argparse.Namespace) -> dict:
    """Build database configuration dict from CLI args."""
    if args.db_path == str(app_paths.database_file()):
        app_paths.database_file().parent.mkdir(parents=True, exist_ok=True)
    return {"db_path": args.db_path}


if __name__ == "__main__":
    main()
