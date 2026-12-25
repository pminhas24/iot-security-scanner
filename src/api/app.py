"""
Flask Web Dashboard for IoT Security Scanner.

Provides REST API endpoints and HTML dashboard for viewing
scan results, device details, and vulnerability reports.
"""

import json
import logging
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlsplit

from flask import Flask, render_template, jsonify, request, abort, Response, stream_with_context
from werkzeug.exceptions import HTTPException

from api import host_guard, presentation
from api.network_range import allowed_range
import app_paths
from file_lock import FileLock
from scanner.port_scanner import parse_ports

if TYPE_CHECKING:
    from database.db_manager import DatabaseManager

logger = logging.getLogger(__name__)

# The progress stream says something at least this often, which is how the server
# notices that the browser has left.
KEEPALIVE_SECONDS = 5


def create_app(
    db_config: Optional[dict] = None, web_host: str = "127.0.0.1"
) -> Flask:
    """
    Flask application factory.

    Args:
        db_config: Database connection parameters dict.
            For example {"db_path": "iot_scanner.db"}.
        web_host: Address the server listens on. It decides which Host
            headers are answered; see api.host_guard.

    Returns:
        Configured Flask app.
    """
    import os

    src_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    app = Flask(
        __name__,
        template_folder=os.path.join(src_dir, "frontend", "templates"),
        static_folder=os.path.join(src_dir, "frontend", "static"),
    )
    presentation.register(app)

    # Default DB config is env-driven so the Gunicorn app factory
    # (api.app:create_app()) can be configured without code changes.
    app.config["DB_CONFIG"] = db_config or {
        "db_path": os.environ.get("SCANNER_DB_PATH", "iot_scanner.db"),
    }

    # Scan state (running / progress / completed) lives in the database, not
    # in process memory, so it is shared across Gunicorn workers.

    def scan_lock() -> FileLock:
        """
        Held for as long as a scan runs, so there is never more than one: two
        could add up their password attempts on the same device. It is free
        again as soon as the program that ran the scan ends.
        """
        return FileLock(Path(f"{app.config['DB_CONFIG']['db_path']}.scan-lock"))

    def fail_dead_scans(db: "DatabaseManager") -> None:
        """A scan that is marked as running without holding the lock is dead."""
        if not db.get_active_scan():
            return
        lock = scan_lock()
        try:
            if not lock.acquire():
                return
        except OSError as e:  # still show the results
            logger.error(f"Cannot tell whether a scan is running: {e}")
            return
        try:
            db.fail_dead_scans()
        finally:
            lock.release()

    def get_db():
        """Get a DatabaseManager instance."""
        from database.db_manager import DatabaseManager
        db = DatabaseManager(**app.config["DB_CONFIG"])
        try:
            db.connect()
            # Creates the tables of a new database, which then reads as "no
            # scan so far", and upgrades one from an older version.
            db.initialize_schema()
            fail_dead_scans(db)
        except Exception:
            db.disconnect()
            raise
        return db

    @app.before_request
    def guard_host() -> Optional[tuple[Response, int]]:
        """Refuse hostnames that are not the dashboard's own (#48)."""
        if host_guard.is_allowed(
                request.headers.get("Host", ""), web_host,
                int(request.environ["SERVER_PORT"]), request.is_secure):
            return None
        return jsonify({"error": (
            "This address is not allowed. Open the dashboard at "
            "http://localhost with its port, or add the name to "
            "SCANNER_ALLOWED_HOSTS.")}), 403

    @app.before_request
    def guard_post_requests() -> Optional[tuple[Response, int]]:
        """
        Reject POSTs another website could make the user's browser send.

        A page on any site can POST a form or plain text to localhost
        without permission, but not application/json, and the browser names
        the sending site in Origin. Clients such as curl send no Origin.
        The body must be a JSON object, so a malformed request can never be
        read as "use the defaults".
        """
        if request.method != "POST":
            return None
        origin = request.headers.get("Origin")
        if origin is not None and (
            urlsplit(origin).netloc.lower() != request.host.lower()
        ):
            return jsonify({"error": "Request from another site refused"}), 403
        if request.mimetype != "application/json":
            return jsonify({"error": "Content-Type must be application/json"}), 415
        if not isinstance(request.get_json(silent=True), dict):
            return jsonify({"error": "Body must be a JSON object"}), 400
        return None

    # -------------------------------------------------------------------
    # HTML Routes
    # -------------------------------------------------------------------

    @app.route("/")
    def index():
        """Dashboard home page."""
        try:
            db = get_db()
            devices = db.get_all_devices()
            risk_summary = db.get_risk_summary()
            scan_history = db.get_scan_history(limit=5)
            shown_scan = db.get_latest_scan()
            newer_scan = db.get_unfinished_scan()
            also_urgent = (db.get_urgent_from_stopped_scans(shown_scan["scan_id"])
                           if shown_scan else [])
            db.disconnect()
            return render_template(
                "index.html",
                devices=devices,
                risk_summary=risk_summary,
                scan_history=scan_history,
                shown_scan=shown_scan,
                newer_scan=newer_scan,
                also_urgent=also_urgent,
            )
        except Exception as e:
            logger.error(f"Dashboard error: {e}")
            return render_template(
                "index.html",
                devices=[],
                risk_summary={
                    "total_devices": 0, "critical": 0, "high": 0,
                    "medium": 0, "low": 0, "not_assessed": 0,
                    "avg_risk_score": 0,
                    "most_vulnerable": None,
                },
                scan_history=[],
                error=str(e),
            )

    @app.route("/device/<ip_address>")
    def device_detail_page(ip_address: str):
        """Device detail HTML page."""
        try:
            db = get_db()
            device = db.get_device_by_ip(ip_address)
            risk_summary = db.get_risk_summary()
            db.disconnect()
            if not device:
                abort(404)
            return render_template(
                "device_detail.html", device=device, risk_summary=risk_summary
            )
        except HTTPException:
            raise  # Let HTTP exceptions (404, etc.) propagate
        except Exception as e:
            logger.error(f"Device detail error: {e}")
            abort(500)

    # -------------------------------------------------------------------
    # API Routes
    # -------------------------------------------------------------------

    @app.route("/api/devices")
    def api_devices():
        """GET /api/devices - List all devices from the latest completed scan."""
        try:
            db = get_db()
            devices = db.get_all_devices()
            db.disconnect()
            return jsonify({"devices": devices, "count": len(devices)})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/devices/<ip_address>")
    def api_device_detail(ip_address: str):
        """GET /api/devices/<ip> - Device detail with ports and vulns."""
        try:
            db = get_db()
            device = db.get_device_by_ip(ip_address)
            db.disconnect()
            if not device:
                return jsonify({"error": f"Device {ip_address} not found"}), 404
            return jsonify(device)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/vulnerabilities")
    def api_vulnerabilities():
        """
        GET /api/vulnerabilities - Findings from each device's latest scan.

        ?severity= filters them. ?history=1 adds those from earlier scans,
        which may have been fixed since. "not_assessed" lists the devices for
        which having no findings means nothing.
        """
        try:
            db = get_db()
            severity = request.args.get("severity")
            vulns = db.get_vulnerabilities(
                severity=severity,
                history=request.args.get("history") in ("1", "true"))
            not_assessed = db.get_not_assessed()
            db.disconnect()
            return jsonify({"vulnerabilities": vulns, "count": len(vulns),
                            "not_assessed": not_assessed})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/ping")
    def api_ping():
        """GET /api/ping - Lets launcher.py recognise a running dashboard."""
        return jsonify({"app": "iot-scanner",
                        "instance": app.config.get("INSTANCE", "")})

    @app.route("/api/scan/status")
    def api_scan_status():
        """GET /api/scan/status - Check if a scan is running."""
        try:
            db = get_db()
            state = db.get_scan_state()
            db.disconnect()
            return jsonify(state)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/scan/start", methods=["POST"])
    def api_start_scan():
        """
        POST /api/scan/start - Trigger a new scan.

        Request body (JSON):
            network_range: optional CIDR range, detected if left out.
                Only private ranges are accepted.
            confirmed_range: the range the user has just said they own or
                may scan. Needed once for each range; without it the answer
                is 428 with needs_confirmation and the network_range to ask
                about.
            tries_passwords: false if the user was told that this scan
                tries no passwords. It is refused if the settings say
                otherwise by now.
            looks_up_cves: the same for sending the names and versions of
                the software found to NVD.
            scan_type: "discovery" | "quick" | "full" ("quick" never runs
                password tests)

        custom_ports, try_passwords and enable_cve_lookup are read from the
        saved settings (api.config) at scan start.

        Returns immediately; scan runs in background thread.
        """
        data = request.get_json(silent=True) or {}
        scan_type = data.get("scan_type", "full")
        network_range = data.get("network_range")
        try:
            if network_range in (None, ""):
                from scanner.network_discovery import NetworkDiscovery
                network_range = NetworkDiscovery().get_network_range()
        except Exception as e:
            logger.error(f"Could not detect the network: {e}")
            return jsonify({"error": (
                "Your network could not be detected. Check that this computer "
                "is connected, or enter the range in Settings.")}), 400
        try:
            network_range = allowed_range(network_range)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        from api import config as settings_config
        saved = settings_config.load()
        if network_range not in saved["confirmed_ranges"]:
            try:
                confirmed = allowed_range(data.get("confirmed_range"))
            except ValueError:
                confirmed = None
            if confirmed != network_range:
                return jsonify({
                    "error": (f"Confirm first that you own {network_range} or "
                              f"have permission to scan it."),
                    "needs_confirmation": True,
                    "network_range": network_range,
                }), 428
            try:
                settings_config.confirm_range(network_range)
            except Exception as e:  # they are asked again next time
                logger.warning(f"Could not remember the confirmation: {e}")
        custom_ports = None
        raw_ports = str(saved.get("custom_ports") or "").strip()
        if raw_ports:
            try:
                custom_ports = parse_ports(raw_ports)
            except ValueError:
                logger.warning(
                    f"Ignoring invalid custom_ports setting: {raw_ports!r}"
                )
        enable_cve_lookup = saved["enable_cve_lookup"]
        tries_passwords = scan_type == "full" and saved["try_passwords"]
        if tries_passwords and data.get("tries_passwords") is False:
            return jsonify({"error": (
                "The settings have changed: this scan would now try default "
                "passwords. Press Scan My Network again.")}), 409
        if (scan_type in ("quick", "full") and enable_cve_lookup
                and data.get("looks_up_cves") is False):
            return jsonify({"error": (
                "The settings have changed: this scan would now send the names "
                "and versions of the software it finds to nvd.nist.gov. Press "
                "Scan My Network again.")}), 409

        # Waits longer than fail_dead_scans() holds the lock.
        lock, passwords = scan_lock(), app_paths.password_lock()
        try:
            if not lock.acquire(wait=1):
                return jsonify({"error": "A scan is already running"}), 409
            if tries_passwords and not passwords.acquire():
                lock.release()
                return jsonify({"error": (
                    "Another scan is testing passwords, for example from the "
                    "command line. Try again when it has finished.")}), 409
        except OSError as e:
            lock.release()
            return jsonify({"error": f"The scan could not start: {e}"}), 500

        # Create the running scan row now, so that the SSE stream can report
        # progress from the database immediately.
        try:
            guard_db = get_db()
            try:
                guard_db.fail_dead_scans()
                scan_id = guard_db.create_scan(network_range, scan_type)
            finally:
                guard_db.disconnect()
        except Exception as e:
            passwords.release()
            lock.release()
            return jsonify({"error": str(e)}), 500

        def run_scan():
            from database.db_manager import DatabaseManager
            db = DatabaseManager(**app.config["DB_CONFIG"])

            try:
                db.connect()
                db.initialize_schema()
                from scanner.network_discovery import NetworkDiscovery
                from scanner.port_scanner import PortScanner
                from scanner.device_fingerprinting import DeviceFingerprinter
                from scanner.vulnerability_checker import VulnerabilityChecker
                from scanner.models import DeviceScanResult
                from scanner.cve_status import cve_check_line

                scan_start = time.time()

                nd = NetworkDiscovery()
                db.update_scan_progress(scan_id, "Discovering hosts...")

                def show_sweep(done: int, of: int, found: int, _ip: str) -> None:
                    if done % 16 == 0 or done == of:
                        db.update_scan_progress(
                            scan_id, f"Looking for devices: {done} of {of} "
                                     f"addresses checked, {found} found")

                if scan_type == "quick":
                    devices = nd.quick_scan(network_range, show_sweep)
                else:
                    devices = nd.discover_hosts(network_range, show_sweep)

                results = []
                total = len(devices)

                if scan_type in ("quick", "full"):
                    # Banner fingerprinting gives the CVE lookup the product
                    # and version it matches on; without it nothing is found.
                    ps = PortScanner(fingerprint=True)
                    fp_engine = DeviceFingerprinter()
                    vc_kwargs = {"test_credentials": tries_passwords}
                    if scan_type == "full":
                        vc_kwargs["why_no_credentials"] = "turned off in Settings"
                    if enable_cve_lookup:
                        from scanner.cve_cache import CveCache
                        # Reuse the worker's DB connection for the CVE cache so
                        # repeated scans don't re-query NVD for the same service.
                        vc_kwargs["cve_cache"] = CveCache(db)
                    vc = VulnerabilityChecker(**vc_kwargs)
                    cve_status = ("on" if enable_cve_lookup
                                  else "skipped (turned off in Settings)")

                    for i, device in enumerate(devices, 1):
                        db.update_scan_progress(
                            scan_id,
                            f"Scanning device {i}/{total}: {device.ip_address}",
                        )
                        r = DeviceScanResult(device=device)
                        results.append(r)
                        # Each step keeps what the others learned; one that
                        # fails leaves the device "not assessed" (#41).
                        r.port_scan = r.attempt(
                            "port scan", lambda: ps.scan_device(
                                device.ip_address, ports=custom_ports))
                        r.fingerprint = r.attempt(
                            "fingerprinting", lambda: fp_engine.fingerprint(
                                device, r.port_scan))
                        r.vulnerability_report = r.attempt(
                            "vulnerability check", lambda: vc.check(
                                device, r.port_scan, r.fingerprint))
                        r.cve_check = cve_check_line(r, cve_status)
                else:
                    results = [DeviceScanResult(device=d) for d in devices]

                duration = time.time() - scan_start
                db.update_scan_progress(scan_id, "Saving results...")

                db.complete_scan(scan_id, results, duration)

            except Exception as e:
                logger.error(f"Background scan failed: {e}")
                try:
                    db.fail_scan(scan_id, str(e))
                except Exception as fe:
                    logger.error(f"Failed to record scan failure: {fe}")
            finally:
                db.disconnect()
                passwords.release()
                lock.release()

        try:
            threading.Thread(target=run_scan, name="scan", daemon=True).start()
        except Exception as e:
            passwords.release()
            lock.release()  # the scan's record is marked as failed by get_db()
            logger.error(f"Could not start the scan: {e}")
            return jsonify({"error": f"The scan could not start: {e}"}), 500

        return jsonify({
            "status": "started",
            "scan_type": scan_type,
            "network_range": network_range,
        })

    @app.route("/api/risk-summary")
    def api_risk_summary():
        """GET /api/risk-summary - Risk statistics for dashboard."""
        try:
            db = get_db()
            summary = db.get_risk_summary()
            db.disconnect()
            return jsonify(summary)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/settings", methods=["GET"])
    def api_settings_get():
        """GET /api/settings - Return current scan settings."""
        from api import config
        try:
            return jsonify(config.read())
        except config.Damaged as e:
            logger.error(str(e))
            return jsonify({**config.load(), "warning": (
                "Your settings file is damaged, so these are the standard "
                "settings. Saving them keeps the damaged file under another "
                "name.")})
        except config.Unreadable as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/settings", methods=["POST"])
    def api_settings_save():
        """POST /api/settings - Persist scan settings."""
        from api import config
        data = request.get_json(silent=True) or {}
        ports = str(data.get("custom_ports") or "").strip()
        if ports:
            try:
                parse_ports(ports)
            except ValueError as e:
                return jsonify({"error": f"Custom ports: {e}"}), 400
        try:
            if data.get("subnet"):
                data["subnet"] = allowed_range(data["subnet"])
        except ValueError as e:
            return jsonify({"error": f"Subnet: {e}"}), 400
        try:
            config.save_form(data)
        except Exception as e:
            logger.error(f"Failed to save settings: {e}")
            return jsonify({"error": str(e)}), 500
        return jsonify({"status": "saved"})

    @app.route("/api/network/detect")
    def api_network_detect():
        """GET /api/network/detect - Auto-detect local subnet."""
        try:
            from scanner.network_discovery import NetworkDiscovery
            subnet = allowed_range(NetworkDiscovery().get_network_range())
            return jsonify({"subnet": subnet})
        except Exception as e:
            return jsonify({"subnet": "", "error": str(e)})

    @app.route("/api/scan/stream")
    def api_scan_stream():
        """GET /api/scan/stream - SSE stream of scan progress.

        Polls the database for scan-state changes so progress is visible
        regardless of which worker is running the scan. Ends as soon as no
        scan is running, also if that was so from the start.
        """
        def _generate():
            # One connection for the life of the stream; SELECTs run in
            # autocommit so each poll sees the latest committed progress.
            db = get_db()
            last_progress = None
            last_sent = time.monotonic()
            try:
                while True:
                    fail_dead_scans(db)
                    state = db.get_scan_state()
                    progress = state["progress"]
                    running = state["running"]

                    if progress != last_progress:
                        yield f"data: {json.dumps({'progress': progress, 'running': running})}\n\n"
                        last_progress = progress
                        last_sent = time.monotonic()
                    elif time.monotonic() - last_sent >= KEEPALIVE_SECONDS:
                        yield ": still here\n\n"
                        last_sent = time.monotonic()

                    if not running:
                        done = json.dumps({"done": True, "status": state["status"]})
                        yield f"event: scan_complete\ndata: {done}\n\n"
                        return

                    time.sleep(0.5)
            finally:
                db.disconnect()

        return Response(
            stream_with_context(_generate()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app
