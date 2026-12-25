"""
Database Manager for IoT Security Scanner.

Stores scan results in an SQLite file, which needs no setup.
"""

import logging
import sqlite3
from typing import Optional

from scanner.models import DeviceScanResult

logger = logging.getLogger(__name__)


# A scan's place in time: when it ended, or was saved in one go.
# A time in the future is from when the clock was wrong, and so says nothing.
_END = "COALESCE(s.finished_at, s.scan_timestamp)"
ENDED = f"{_END} > datetime('now'), {_END} DESC, s.scan_id DESC"
# A device's record that a stopped scan left half done.
_HALF_DONE = ("(d.check_stopped OR "
              "(s.status = 'incomplete' AND d.risk_level = 'not_assessed'))")
_RATING = ("CASE d.risk_level WHEN 'critical' THEN 4000 WHEN 'high' THEN 3000 "
           "WHEN 'medium' THEN 2000 WHEN 'low' THEN 1000 ELSE 0 END "
           "+ d.risk_score")


class DatabaseError(Exception):
    """Raised when a database operation fails."""
    pass


class DatabaseManager:
    """
    Manages database operations for scan results.

    Usage:
        with DatabaseManager(db_path="scanner.db") as db:
            db.initialize_schema()
            db.save_scan("192.168.1.0/24", "full", results)
    """

    SQLITE_SCHEMA = """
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
        check_stopped   INTEGER DEFAULT 0,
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

    CREATE TABLE IF NOT EXISTS cve_cache (
        cache_key       TEXT PRIMARY KEY,
        cpe             TEXT,
        product         TEXT DEFAULT '',
        version         TEXT DEFAULT '',
        results_json    TEXT NOT NULL DEFAULT '[]',
        queried_at      TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_devices_scan_id ON devices(scan_id);
    CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address);
    CREATE INDEX IF NOT EXISTS idx_devices_risk ON devices(risk_score DESC);
    CREATE INDEX IF NOT EXISTS idx_open_ports_device ON open_ports(device_id);
    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_device ON vulnerabilities(device_id);
    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
    """

    def __init__(
        self,
        db_path: str = "iot_scanner.db",
    ) -> None:
        """
        Initialize the DatabaseManager.

        Args:
            db_path: Path of the SQLite database file.
        """
        self.db_path = db_path
        self._conn = None

    def connect(self) -> None:
        """Establish database connection."""
        try:
            self._conn = sqlite3.connect(self.db_path)
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.row_factory = sqlite3.Row
            logger.info(f"Connected to SQLite database: {self.db_path}")
        except Exception as e:
            raise DatabaseError(f"Failed to connect to database: {e}")

    def disconnect(self) -> None:
        """Close database connection."""
        if self._conn:
            try:
                self._conn.close()
                logger.debug("Database connection closed")
            except Exception as e:
                logger.warning(f"Error closing database connection: {e}")
            finally:
                self._conn = None

    def initialize_schema(self) -> None:
        """
        Create database tables if they don't exist.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            cursor.executescript(self.SQLITE_SCHEMA)
            self._upgrade_sqlite(cursor)
            logger.info("Database schema initialized")
        except Exception as e:
            raise DatabaseError(f"Failed to initialize schema: {e}")

    def _upgrade_sqlite(self, cursor: sqlite3.Cursor) -> None:
        """
        Bring a database made by an older version up to date.

        Before v0.1.1 "low" can mean "checked" or "a check failed or never
        ran": the two were not told apart, so neither is trusted.
        """
        have = {row[1] for row in cursor.execute("PRAGMA table_info(devices)")}
        if {"not_assessed_reason", "password_check", "cve_check",
                "check_stopped"} <= have:
            return
        try:
            # One transaction: another worker may be opening it as well.
            cursor.execute("BEGIN IMMEDIATE")
            have = {row[1] for row in
                    cursor.execute("PRAGMA table_info(devices)")}
            if "not_assessed_reason" not in have:
                cursor.execute("ALTER TABLE devices ADD COLUMN "
                               "not_assessed_reason TEXT DEFAULT ''")
                cursor.execute(
                    """UPDATE devices SET risk_level = 'not_assessed',
                       not_assessed_reason = ?
                       WHERE risk_level = 'low'""",
                    ("this result was saved by an older version, which did "
                     "not record whether the checks ran",))
            if "password_check" not in have:
                cursor.execute("ALTER TABLE devices ADD COLUMN "
                               "password_check TEXT DEFAULT ''")
            if "cve_check" not in have:
                cursor.execute("ALTER TABLE devices ADD COLUMN "
                               "cve_check TEXT DEFAULT ''")
            if "check_stopped" not in have:
                cursor.execute("ALTER TABLE devices ADD COLUMN "
                               "check_stopped INTEGER DEFAULT 0")
            self._conn.commit()
        except sqlite3.Error:
            self._conn.rollback()
            raise

    def save_scan(
        self,
        network_range: str,
        scan_type: str,
        results: list[DeviceScanResult],
        duration_sec: float = 0,
        incomplete: bool = False,
    ) -> int:
        """
        Save a scan session with all device data.

        Creates rows in scans, devices, open_ports, and vulnerabilities.

        Args:
            network_range: The scanned network range.
            scan_type: Scan type ('discovery', 'quick', 'full', 'targeted').
            results: List of DeviceScanResult objects.
            duration_sec: Scan duration in seconds.
            incomplete: The scan was stopped before it finished.

        Returns:
            scan_id of the created scan record.

        Raises:
            DatabaseError: If save fails.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()

            # Insert scan record
            cursor.execute(
                """INSERT INTO scans (network_range, scan_type,
                   devices_found, duration_sec, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (network_range, scan_type, len(results), duration_sec,
                 "incomplete" if incomplete else "completed"),
            )
            scan_id = cursor.lastrowid
            # Insert each device and its related data
            self._insert_results(cursor, scan_id, results)

            self._conn.commit()
            logger.info(
                f"Saved scan {scan_id}: {len(results)} devices, "
                f"range={network_range}, type={scan_type}"
            )
            return scan_id

        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to save scan: {e}")

    def _insert_results(
        self, cursor, scan_id: int, results: list[DeviceScanResult]
    ) -> None:
        """Insert devices, ports, and vulnerabilities for a scan_id.

        Shared by save_scan (legacy one-shot path) and complete_scan
        (live web flow, where the scan row already exists).
        """
        for result in results:
            device_id = self._insert_device(cursor, scan_id, result)
            if device_id:
                self._insert_ports(cursor, device_id, result)
                self._insert_vulnerabilities(cursor, device_id, result)

    # -------------------------------------------------------------------
    # Scan state lifecycle (DB-backed; survives across Gunicorn workers)
    # -------------------------------------------------------------------

    def create_scan(
        self,
        network_range: str,
        scan_type: str,
        progress: str = "Starting scan...",
    ) -> int:
        """
        Create a new scan row marked as running.

        Used by the web flow at scan start so that "is a scan running?"
        and live progress can be read by any worker from the database.

        Args:
            network_range: Target network range (may be a placeholder like
                "auto-detect" that complete_scan later overwrites).
            scan_type: Scan type ('discovery', 'quick', 'full', 'targeted').
            progress: Initial progress message.

        Returns:
            scan_id of the created scan record.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            cursor.execute(
                """INSERT INTO scans (network_range, scan_type, status,
                   progress, started_at)
                   VALUES (?, ?, 'running', ?, datetime('now'))""",
                (network_range, scan_type, progress),
            )
            scan_id = cursor.lastrowid
            self._conn.commit()
            logger.info(f"Created running scan {scan_id} ({network_range})")
            return scan_id
        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to create scan: {e}")

    def fail_dead_scans(self) -> None:
        """
        Mark every scan that says "running" as failed.

        Only for a caller that holds the scan lock (see api.app): it proves
        that the program which ran them is gone.
        """
        while scan := self.get_active_scan():
            self.fail_scan(scan["scan_id"], "the scanner was stopped before "
                                            "this scan finished")

    def update_scan_progress(self, scan_id: int, progress: str) -> None:
        """Update the progress message of a running scan."""
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            cursor.execute(
                "UPDATE scans SET progress = ? "
                "WHERE scan_id = ?",
                (progress, scan_id),
            )
            self._conn.commit()
        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to update scan progress: {e}")

    def complete_scan(
        self,
        scan_id: int,
        results: list[DeviceScanResult],
        duration_sec: float = 0,
        network_range: Optional[str] = None,
    ) -> None:
        """
        Finalize a running scan: persist devices and mark it completed.

        Inserts devices/ports/vulnerabilities under the existing scan_id
        (no new scan row) and updates the row's status, counts, and timing.

        Args:
            scan_id: The running scan's id (from create_scan).
            results: Device scan results to persist.
            duration_sec: Total scan duration.
            network_range: If given, overwrites the stored range (the web
                flow stores a placeholder at create time and fills the real
                auto-detected subnet here).
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        progress = f"Complete: {len(results)} devices scanned"
        try:
            cursor = self._conn.cursor()
            self._insert_results(cursor, scan_id, results)

            cursor.execute(
                """UPDATE scans
                   SET status = 'completed', devices_found = ?,
                       duration_sec = ?, progress = ?,
                       finished_at = datetime('now'),
                       network_range = COALESCE(?, network_range)
                   WHERE scan_id = ?""",
                (len(results), duration_sec, progress,
                 network_range, scan_id),
            )
            self._conn.commit()
            logger.info(
                f"Completed scan {scan_id}: {len(results)} devices, "
                f"{duration_sec:.1f}s"
            )
        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to complete scan: {e}")

    def fail_scan(self, scan_id: int, error_msg: str) -> None:
        """Mark a running scan as failed with an error message."""
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        progress = f"Error: {error_msg}"
        try:
            cursor = self._conn.cursor()
            cursor.execute(
                """UPDATE scans
                    SET status = 'failed', progress = ?,
                        finished_at = datetime('now')
                    WHERE scan_id = ?""",
                (progress, scan_id),
            )
            self._conn.commit()
            logger.warning(f"Scan {scan_id} failed: {error_msg}")
        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to mark scan failed: {e}")

    def get_active_scan(self) -> Optional[dict]:
        """
        Return the most recent running scan, or None.

        Used by the scan-start endpoint to reject concurrent scans.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            cursor.execute(
                "SELECT * FROM scans WHERE status = 'running' "
                "ORDER BY scan_id DESC LIMIT 1"
            )
            row = cursor.fetchone()
        except Exception:
            # Table may not exist yet on a brand-new database.
            return None
        if not row:
            return None
        return dict(row)

    def get_scan_state(self, scan_id: Optional[int] = None) -> dict:
        """
        Return the live scan state for the status endpoint and SSE stream.

        Defaults to the running scan, or else the most recent one. Defensive: returns an idle state
        if the scans table does not exist yet (fresh database), so status
        reads never 500.

        Returns a dict with keys: running, status, progress, scan_id,
        network_range, started_at, finished_at, last_scan_id.
        """
        idle = {
            "running": False,
            "status": "idle",
            "progress": "",
            "scan_id": None,
            "network_range": None,
            "started_at": None,
            "finished_at": None,
            "last_scan_id": None,
        }
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            if scan_id is None:
                cursor.execute(
                    "SELECT * FROM scans s "
                    f"ORDER BY status = 'running' DESC, {ENDED} LIMIT 1"
                )
            else:
                cursor.execute(
                    "SELECT * FROM scans WHERE scan_id = ?",
                    (scan_id,),
                )
            row = cursor.fetchone()

            if not row:
                return idle

            scan = dict(row)

            # Most recent successfully completed scan (for the dashboard).
            cursor.execute(
                "SELECT MAX(scan_id) FROM scans WHERE status = 'completed'"
            )
            last_row = cursor.fetchone()
            last_scan_id = last_row[0] if last_row else None
        except Exception as e:
            logger.debug(f"get_scan_state falling back to idle: {e}")
            return idle

        return {
            "running": scan["status"] == "running",
            "status": scan["status"],
            "progress": scan["progress"] or "",
            "scan_id": scan["scan_id"],
            "network_range": scan["network_range"],
            "started_at": scan["started_at"],
            "finished_at": scan["finished_at"],
            "last_scan_id": last_scan_id,
        }

    def _insert_device(
        self, cursor, scan_id: int, result: DeviceScanResult
    ) -> Optional[int]:
        """Insert a device record and return device_id."""
        d = result.device
        fp = result.fingerprint
        vr = result.vulnerability_report

        params = (
            scan_id,
            d.ip_address,
            d.hostname or "",
            d.mac_address or "",
            d.vendor or "",
            d.state or "unknown",
            d.os_guess or "",
            fp.device_type if fp else "unknown",
            fp.manufacturer if fp else (d.vendor or ""),
            fp.model if fp else "",
            fp.firmware_version if fp else "",
            vr.risk_score if vr else 0,
            result.risk_level,
            result.not_assessed_reason,
            vr.password_check if vr else "",
            result.cve_check,
            int(result.stopped),
        )

        cursor.execute(
            """INSERT INTO devices (scan_id, ip_address, hostname,
               mac_address, vendor, state, os_guess, device_type,
               manufacturer, model, firmware_version, risk_score,
               risk_level, not_assessed_reason, password_check,
               cve_check, check_stopped)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            params,
        )
        return cursor.lastrowid

    def _insert_ports(
        self, cursor, device_id: int, result: DeviceScanResult
    ) -> None:
        """Insert open port records for a device."""
        if not result.port_scan:
            return

        for p in result.port_scan.open_ports:
            params = (
                device_id,
                p.port,
                p.protocol,
                p.service,
                p.product,
                p.version,
                1 if p.is_dangerous else 0,
                p.danger_reason,
                p.severity.value,
            )
            cursor.execute(
                f"""INSERT INTO open_ports (device_id, port, protocol,
                    service, product, version, is_dangerous,
                    danger_reason, severity)
                    VALUES ({', '.join('?' * 9)})""",
                params,
            )

    def _insert_vulnerabilities(
        self, cursor, device_id: int, result: DeviceScanResult
    ) -> None:
        """Insert vulnerability records for a device."""
        if not result.vulnerability_report:
            return

        for v in result.vulnerability_report.vulnerabilities:
            params = (
                device_id,
                v.vuln_type,
                v.severity.value,
                v.details,
                v.remediation,
                v.port,
            )
            cursor.execute(
                f"""INSERT INTO vulnerabilities (device_id, vuln_type,
                    severity, details, remediation, port)
                    VALUES ({', '.join('?' * 6)})""",
                params,
            )

    # -------------------------------------------------------------------
    # CVE cache storage (TTL policy lives in the CveCache wrapper)
    # -------------------------------------------------------------------

    def get_cached_cves(self, cache_key: str) -> Optional[dict]:
        """
        Return the cached CVE row for a key, or None if absent.

        Returns a dict with ``results_json`` and ``queried_at``; freshness
        is decided by the caller against its TTL.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        cursor = self._conn.cursor()
        cursor.execute(
            """SELECT results_json, queried_at FROM cve_cache
                WHERE cache_key = ?""",
            (cache_key,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return dict(row)

    def upsert_cve_cache(
        self,
        cache_key: str,
        cpe: Optional[str],
        product: str,
        version: str,
        results_json: str,
    ) -> None:
        """
        Insert or replace a cached CVE result, refreshing queried_at to now.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        try:
            cursor = self._conn.cursor()
            cursor.execute(
                """INSERT OR REPLACE INTO cve_cache
                   (cache_key, cpe, product, version, results_json,
                    queried_at)
                   VALUES (?, ?, ?, ?, ?, datetime('now'))""",
                (cache_key, cpe, product, version, results_json),
            )
            self._conn.commit()
        except Exception as e:
            if self._conn:
                self._conn.rollback()
            raise DatabaseError(f"Failed to upsert CVE cache: {e}")

    # -------------------------------------------------------------------
    # Query Methods
    # -------------------------------------------------------------------

    # The record that counts for each device: the latest whole one, or a later
    # one that was left half done if that is worse. Half a check may add
    # problems, but says nothing about the ones it did not get to.
    _CANDIDATES = f"""
            SELECT device_id, half_done, ROW_NUMBER() OVER (
                PARTITION BY ip_address ORDER BY rating DESC, age) AS place
            FROM (
                SELECT *, MIN(CASE WHEN NOT half_done THEN age END) OVER (
                    PARTITION BY ip_address) AS whole
                FROM (
                    SELECT d.device_id, d.ip_address, {_RATING} AS rating,
                        {_HALF_DONE} AS half_done,
                        ROW_NUMBER() OVER (
                            PARTITION BY d.ip_address ORDER BY {ENDED}) AS age
                    FROM devices d JOIN scans s ON s.scan_id = d.scan_id))
            WHERE whole IS NULL OR age <= whole"""
    LATEST_DEVICES = f"SELECT device_id FROM ({_CANDIDATES}) WHERE place = 1"

    def _standing_findings(self, ip_address: Optional[str] = None) -> list[dict]:
        """
        Every finding that still stands, for one device or for all.

        Half a check does not settle what another one found, so the findings
        of all records that may count are combined, each listed once.
        """
        query = f"""
            SELECT c.place, v.*, d.ip_address, d.hostname, d.device_type
            FROM vulnerabilities v JOIN devices d ON d.device_id = v.device_id
            JOIN ({self._CANDIDATES}) c ON c.device_id = d.device_id
            WHERE (c.place = 1 OR v.severity != 'info')"""
        params: list = []
        if ip_address is not None:
            query += " AND d.ip_address = ?"
            params.append(ip_address)
        first_place: dict[tuple, int] = {}
        findings = []
        for row in self._conn.execute(query + " ORDER BY c.place, v.vuln_id", params):
            finding = dict(row)
            place = finding.pop("place")
            key = tuple(finding[k] for k in (
                "ip_address", "vuln_type", "severity", "port", "details"))
            if first_place.setdefault(key, place) == place:
                findings.append(finding)
        return findings

    def get_latest_scan(self) -> Optional[dict]:
        """The latest scan that finished, whose results are shown."""
        if self._conn is None:
            raise DatabaseError("Not connected to database")
        row = self._conn.execute(
            "SELECT * FROM scans s WHERE status IN ('completed', 'incomplete') "
            f"ORDER BY status = 'incomplete', {ENDED} LIMIT 1").fetchone()
        return dict(row) if row else None

    def get_unfinished_scan(self) -> Optional[dict]:
        """The running scan, or else the last one if it did not finish."""
        if active := self.get_active_scan():
            return active
        row = self._conn.execute(
            f"SELECT * FROM scans s ORDER BY {ENDED} LIMIT 1").fetchone()
        return (dict(row) if row and row["status"] in ("failed", "incomplete")
                else None)

    def get_urgent_from_stopped_scans(self, shown_scan_id: int) -> list[dict]:
        """
        Devices at critical or high risk according to a stopped scan, if no
        later scan checked them again.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")
        return [dict(row) for row in self._conn.execute(
            f"""SELECT d.ip_address, d.hostname, d.risk_level
                FROM devices d JOIN scans s ON s.scan_id = d.scan_id
                WHERE s.status = 'incomplete' AND s.scan_id != ?
                AND d.risk_level IN ('critical', 'high')
                AND d.device_id IN ({self.LATEST_DEVICES})
                ORDER BY d.risk_score DESC, d.ip_address""",
            (shown_scan_id,))]

    def get_not_assessed(self) -> list[dict]:
        """Devices whose latest scan cannot say whether they are safe."""
        if self._conn is None:
            raise DatabaseError("Not connected to database")
        return [dict(row) for row in self._conn.execute(
            f"""SELECT ip_address, hostname, not_assessed_reason AS reason
                FROM devices WHERE risk_level = 'not_assessed'
                AND device_id IN ({self.LATEST_DEVICES})
                ORDER BY ip_address""")]

    def get_all_devices(self, scan_id: Optional[int] = None) -> list[dict]:
        """
        Retrieve all devices, optionally filtered by scan_id.

        If no scan_id is given, returns devices from the latest completed scan.

        Args:
            scan_id: Optional scan ID to filter by.

        Returns:
            List of device dicts with nested ports and vulnerabilities.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        cursor = self._conn.cursor()

        if scan_id is None:
            latest = self.get_latest_scan()
            if latest is None:
                return []
            scan_id = latest["scan_id"]

        cursor.execute(
            "SELECT * FROM devices WHERE scan_id = ? "
            "ORDER BY risk_score DESC",
            (scan_id,),
        )

        devices = []
        for row in cursor.fetchall():
            device = dict(row)
            device_id = device["device_id"]

            # Get ports
            cursor.execute(
                "SELECT * FROM open_ports WHERE device_id = ?",
                (device_id,),
            )
            device["ports"] = [
                dict(r)
                for r in cursor.fetchall()
            ]

            # Get vulnerabilities
            cursor.execute(
                "SELECT * FROM vulnerabilities WHERE device_id = ?",
                (device_id,),
            )
            device["vulnerabilities"] = [
                dict(r)
                for r in cursor.fetchall()
            ]

            devices.append(device)

        return devices

    def get_device_by_ip(self, ip_address: str) -> Optional[dict]:
        """
        Get the most recent record for a specific IP address.

        Args:
            ip_address: IP address to look up.

        Returns:
            Device dict with ports and vulnerabilities, or None.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        cursor = self._conn.cursor()

        cursor.execute(
            f"""SELECT * FROM devices WHERE ip_address = ?
                AND device_id IN ({self.LATEST_DEVICES})""",
            (ip_address,),
        )
        row = cursor.fetchone()
        if not row:
            return None

        device = dict(row)
        device_id = device["device_id"]

        cursor.execute(
            "SELECT * FROM open_ports WHERE device_id = ?",
            (device_id,),
        )
        device["ports"] = [
            dict(r)
            for r in cursor.fetchall()
        ]

        device["vulnerabilities"] = self._standing_findings(ip_address)
        device["combined"] = any(
            v["device_id"] != device_id for v in device["vulnerabilities"])
        if " port " not in device["password_check"]:
            # It tried no passwords; say what another record's check did.
            cursor.execute(
                f"""SELECT password_check FROM devices d
                    JOIN ({self._CANDIDATES}) c ON c.device_id = d.device_id
                    WHERE d.ip_address = ? AND password_check LIKE '% port %'
                    ORDER BY c.place LIMIT 1""",
                (ip_address,),
            )
            if other := cursor.fetchone():
                device["password_check"] = other["password_check"]

        return device

    def get_vulnerabilities(
        self,
        severity: Optional[str] = None,
        device_id: Optional[int] = None,
        history: bool = False,
    ) -> list[dict]:
        """
        Get vulnerabilities with optional filters.

        Args:
            severity: Filter by severity level.
            device_id: Filter by one device record.
            history: Include findings from each device's earlier scans, which
                may have been fixed since.

        Returns:
            List of vulnerability dicts with device IP included.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        if not device_id and not history:
            found = [v for v in self._standing_findings()
                     if not severity or v["severity"] == severity]
            return sorted(found, key=lambda v: (v["severity"], v["ip_address"]))

        query = """
            SELECT v.*, d.ip_address, d.hostname, d.device_type
            FROM vulnerabilities v
            JOIN devices d ON v.device_id = d.device_id
            WHERE 1=1
        """
        params: list = []
        if severity:
            query += " AND v.severity = ?"
            params.append(severity)
        if device_id:
            query += " AND v.device_id = ?"
            params.append(device_id)
        query += " ORDER BY v.severity, d.ip_address"
        return [dict(r) for r in self._conn.execute(query, params)]

    def get_scan_history(self, limit: int = 20) -> list[dict]:
        """
        Get recent scan records.

        Args:
            limit: Maximum number of scans to return.

        Returns:
            List of scan dicts.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        cursor = self._conn.cursor()

        cursor.execute(
            "SELECT * FROM scans ORDER BY scan_id DESC LIMIT ?",
            (limit,),
        )
        return [
            dict(r)
            for r in cursor.fetchall()
        ]

    def get_risk_summary(self) -> dict:
        """
        Aggregate risk statistics for the latest completed scan.

        Returns:
            Dict with total_devices, critical, high, medium, low and
            not_assessed counts,
            avg_risk_score, and most_vulnerable_device info.
        """
        if self._conn is None:
            raise DatabaseError("Not connected to database")

        cursor = self._conn.cursor()

        latest = self.get_latest_scan()
        if latest is None:
            return {
                "total_devices": 0, "critical": 0, "high": 0,
                "medium": 0, "low": 0, "not_assessed": 0, "avg_risk_score": 0,
                "most_vulnerable": None,
            }

        scan_id = latest["scan_id"]

        # Count by risk level
        cursor.execute(
            """SELECT risk_level, COUNT(*) as cnt
                FROM devices WHERE scan_id = ?
                GROUP BY risk_level""",
            (scan_id,),
        )
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0,
                  "not_assessed": 0}
        for row in cursor.fetchall():
            level = row["risk_level"]
            count = row["cnt"]
            if level in counts:
                counts[level] = count

        # Get average risk score
        cursor.execute(
            """SELECT COUNT(*), AVG(risk_score)
                FROM devices WHERE scan_id = ?""",
            (scan_id,),
        )
        row = cursor.fetchone()
        total = row[0] if row else 0
        avg_score = round(row[1] or 0, 1) if row else 0

        # Get most vulnerable device
        cursor.execute(
            """SELECT ip_address, hostname, risk_score, risk_level
                FROM devices WHERE scan_id = ?
                ORDER BY risk_score DESC LIMIT 1""",
            (scan_id,),
        )
        row = cursor.fetchone()
        most_vuln = None
        if row:
            most_vuln = dict(row)
        return {
            "total_devices": total,
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "not_assessed": counts["not_assessed"],
            "avg_risk_score": avg_score,
            "most_vulnerable": most_vuln,
        }

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()
