"""
Flask Web Dashboard for IoT Security Scanner.

Provides REST API endpoints and HTML dashboard for viewing
scan results, device details, and vulnerability reports.
"""

import json
import logging
import threading
import time
from typing import Optional
from urllib.parse import urlsplit

from flask import Flask, render_template, jsonify, request, abort, Response, stream_with_context
from werkzeug.exceptions import HTTPException

from api import host_guard, presentation
from scanner.port_scanner import parse_ports

logger = logging.getLogger(__name__)


def create_app(
    db_config: Optional[dict] = None, web_host: str = "127.0.0.1"
) -> Flask:
    """
    Flask application factory.

    Args:
        db_config: Database connection parameters dict.
            For SQLite: {"db_type": "sqlite", "db_path": "iot_scanner.db"}
            For PostgreSQL: {"db_type": "postgresql", "host": ..., ...}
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
        "db_type": os.environ.get("SCANNER_DB_TYPE", "sqlite"),
        "db_path": os.environ.get("SCANNER_DB_PATH", "iot_scanner.db"),
    }

    # Scan state (running / progress / completed) lives in the database, not
    # in process memory, so it is shared across Gunicorn workers.

    def get_db():
        """Get a DatabaseManager instance."""
        from database.db_manager import DatabaseManager
        db = DatabaseManager(**app.config["DB_CONFIG"])
        db.connect()
        # Creates the tables of a new database, which then reads as "no scan
        # so far", and upgrades one from an older version.
        db.initialize_schema()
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
            db.disconnect()
            return render_template(
                "index.html",
                devices=devices,
                risk_summary=risk_summary,
                scan_history=scan_history,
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
        """GET /api/devices - List all devices from most recent scan."""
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
        """GET /api/vulnerabilities - All vulnerabilities, optional ?severity= filter."""
        try:
            db = get_db()
            severity = request.args.get("severity")
            vulns = db.get_vulnerabilities(severity=severity)
            db.disconnect()
            return jsonify({"vulnerabilities": vulns, "count": len(vulns)})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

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
            network_range: optional CIDR range
            scan_type: "discovery" | "quick" | "full" ("quick" never runs
                password tests)

        custom_ports and dry_run are read from the saved settings
        (api.config) at scan start.

        Returns immediately; scan runs in background thread.
        """
        # Reject concurrent scans by checking DB state. (There is a small
        # check-then-insert race across workers; acceptable at this scale.)
        try:
            guard_db = get_db()
            if guard_db.get_active_scan():
                guard_db.disconnect()
                return jsonify({"error": "A scan is already running"}), 409
        except Exception as e:
            return jsonify({"error": str(e)}), 500

        data = request.get_json(silent=True) or {}
        network_range = data.get("network_range")
        scan_type = data.get("scan_type", "full")

        from api import config as settings_config
        saved = settings_config.load()
        custom_ports = None
        raw_ports = str(saved.get("custom_ports") or "").strip()
        if raw_ports:
            try:
                custom_ports = parse_ports(raw_ports)
            except ValueError:
                logger.warning(
                    f"Ignoring invalid custom_ports setting: {raw_ports!r}"
                )
        dry_run = saved["dry_run"]
        enable_cve_lookup = bool(saved.get("enable_cve_lookup", True))

        # Create the running scan row now so concurrent starts see it and
        # the SSE stream can report progress from the database immediately.
        try:
            scan_id = guard_db.create_scan(
                network_range or "auto-detect", scan_type
            )
            guard_db.disconnect()
        except Exception as e:
            return jsonify({"error": str(e)}), 500

        def run_scan():
            from database.db_manager import DatabaseManager
            db = DatabaseManager(**app.config["DB_CONFIG"])
            db.connect()
            db.initialize_schema()
            try:
                from scanner.network_discovery import NetworkDiscovery
                from scanner.port_scanner import PortScanner
                from scanner.device_fingerprinting import DeviceFingerprinter
                from scanner.vulnerability_checker import VulnerabilityChecker
                from scanner.models import DeviceScanResult
                from scanner.cve_status import cve_check_line

                scan_start = time.time()

                nd = NetworkDiscovery()
                db.update_scan_progress(scan_id, "Discovering hosts...")

                if scan_type == "quick":
                    devices = nd.quick_scan(network_range)
                else:
                    devices = nd.discover_hosts(network_range)

                results = []
                total = len(devices)

                if scan_type in ("quick", "full"):
                    # Banner fingerprinting gives the CVE lookup the product
                    # and version it matches on; without it nothing is found.
                    ps = PortScanner(fingerprint=True)
                    fp_engine = DeviceFingerprinter()
                    vc_kwargs = {"dry_run": dry_run}
                    if scan_type == "quick":
                        vc_kwargs["test_credentials"] = False
                    # A dry run makes no lookups (the checker skips them),
                    # so it gets no cache either.
                    if enable_cve_lookup and not dry_run:
                        from scanner.cve_cache import CveCache
                        # Reuse the worker's DB connection for the CVE cache so
                        # repeated scans don't re-query NVD for the same service.
                        vc_kwargs["cve_cache"] = CveCache(db)
                    vc = VulnerabilityChecker(**vc_kwargs)
                    cve_status = ("skipped (dry run)" if dry_run
                                  else "on" if enable_cve_lookup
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

                nr = network_range or nd.get_network_range()
                db.complete_scan(
                    scan_id, results, duration, network_range=nr
                )

            except Exception as e:
                logger.error(f"Background scan failed: {e}")
                try:
                    db.fail_scan(scan_id, str(e))
                except Exception as fe:
                    logger.error(f"Failed to record scan failure: {fe}")
            finally:
                db.disconnect()

        thread = threading.Thread(target=run_scan, daemon=True)
        thread.start()

        return jsonify({
            "status": "started",
            "scan_type": scan_type,
            "network_range": network_range or "auto-detect",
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
        return jsonify(config.load())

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
            config.save(data)
        except Exception as e:
            logger.error(f"Failed to save settings: {e}")
            return jsonify({"error": str(e)}), 500
        return jsonify({"status": "saved"})

    @app.route("/api/network/detect")
    def api_network_detect():
        """GET /api/network/detect - Auto-detect local subnet."""
        try:
            from scanner.network_discovery import NetworkDiscovery
            subnet = NetworkDiscovery().get_network_range()
            return jsonify({"subnet": subnet})
        except Exception as e:
            return jsonify({"subnet": "", "error": str(e)})

    @app.route("/api/scan/stream")
    def api_scan_stream():
        """GET /api/scan/stream - SSE stream of scan progress.

        Polls the database for scan-state changes so progress is visible
        regardless of which worker is running the scan.
        """
        def _generate():
            # One connection for the life of the stream; SELECTs run in
            # autocommit so each poll sees the latest committed progress.
            db = get_db()
            last_progress = None
            scan_started = False
            try:
                while True:
                    state = db.get_scan_state()
                    progress = state["progress"]
                    running = state["running"]

                    if running:
                        scan_started = True

                    if progress != last_progress:
                        yield f"data: {json.dumps({'progress': progress, 'running': running})}\n\n"
                        last_progress = progress

                    if scan_started and not running and last_progress is not None:
                        yield "event: scan_complete\ndata: {\"done\": true}\n\n"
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
