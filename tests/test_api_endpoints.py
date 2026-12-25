import os
import sys
import types
import pytest

_SRC = os.path.join(os.path.dirname(__file__), '..', 'src')

# Lightweight 'scanner' package stub so importing database.db_manager (which
# imports scanner.models) doesn't pull in the whole scanner runtime
# (paramiko/scapy). app.py imports scanner submodules lazily, and the mocked
# scan tests override them via patch.dict regardless.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(_SRC, 'scanner')]
    sys.modules['scanner'] = _pkg


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    from api.app import create_app
    app = create_app({"db_path": str(tmp_path / "d.db")})
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_settings_get_returns_defaults(client):
    r = client.get("/api/settings")
    assert r.status_code == 200
    data = r.get_json()
    assert "subnet" in data
    assert data["scan_depth"] == "full"


def test_settings_post_and_get(client):
    client.post("/api/settings",
                json={"subnet": "10.0.1.0/24", "scan_depth": "quick"})
    r = client.get("/api/settings")
    data = r.get_json()
    assert data["subnet"] == "10.0.1.0/24"
    assert data["scan_depth"] == "quick"


def test_settings_post_returns_saved(client):
    r = client.post("/api/settings", json={"subnet": "172.16.0.0/24"})
    assert r.status_code == 200
    assert r.get_json()["status"] == "saved"


def test_scan_stream_returns_event_stream(client):
    r = client.get("/api/scan/stream")
    assert r.status_code == 200
    assert "text/event-stream" in r.content_type


def test_scan_status_idle_on_fresh_db(client):
    r = client.get("/api/scan/status")
    assert r.status_code == 200
    data = r.get_json()
    assert data["running"] is False
    assert data["status"] == "idle"


def test_scan_stream_yields_complete_event(tmp_path):
    import threading
    import time
    from api.app import create_app
    from database.db_manager import DatabaseManager

    # A real file DB (not :memory:) so the stream's connection and the
    # "scan worker" connection share state, mirroring multi-worker deploys.
    db_path = str(tmp_path / "stream.db")
    app = create_app({"db_path": db_path})
    app.config["TESTING"] = True

    seed = DatabaseManager(db_path=db_path)
    seed.connect()
    seed.initialize_schema()
    scan_id = seed.create_scan("192.168.1.0/24", "full")
    seed.update_scan_progress(scan_id, "Scanning...")
    seed.disconnect()

    def finish():
        time.sleep(0.2)
        d = DatabaseManager(db_path=db_path)
        d.connect()
        d.complete_scan(scan_id, [], duration_sec=0.1)
        d.disconnect()

    t = threading.Thread(target=finish, daemon=True)
    t.start()

    with app.test_client() as c:
        r = c.get("/api/scan/stream")
        body = b"".join(r.response)
        assert b"scan_complete" in body

    t.join(timeout=3)


def test_network_detect_returns_the_local_subnet(client, monkeypatch):
    from scanner.network_discovery import NetworkDiscovery
    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", lambda self: "10.0.0.2")
    r = client.get("/api/network/detect")
    assert r.status_code == 200
    assert r.get_json() == {"subnet": "10.0.0.0/24"}


def test_network_detect_returns_empty_on_failure(client):
    import sys
    from unittest.mock import MagicMock, patch
    mock_nd_module = MagicMock()
    mock_nd_module.NetworkDiscovery.return_value.get_network_range.side_effect = (
        RuntimeError("iface not found")
    )
    with patch.dict(
        sys.modules,
        {"scanner": MagicMock(), "scanner.network_discovery": mock_nd_module},
    ):
        r = client.get("/api/network/detect")
    assert r.status_code == 200
    data = r.get_json()
    assert data["subnet"] == ""
    assert "error" in data


def _mock_scan_modules(captured):
    """Build mocked scanner/database modules for /api/scan/start tests.

    Records the kwargs of interest into `captured` so tests can assert
    what the background scan passed to each component.
    """
    from unittest.mock import MagicMock

    fake_device = MagicMock()
    fake_device.ip_address = "192.168.1.50"

    nd_module = MagicMock()
    nd_instance = nd_module.NetworkDiscovery.return_value
    nd_instance.discover_hosts.return_value = [fake_device]
    nd_instance.get_network_range.return_value = "192.168.1.0/24"

    ps_module = MagicMock()

    def record_scan_device(ip_address, ports=None):
        captured["ports"] = ports
        return MagicMock()

    ps_module.PortScanner.return_value.scan_device.side_effect = record_scan_device

    vc_module = MagicMock()

    def record_vuln_checker(*args, **kwargs):
        captured["vc_kwargs"] = kwargs
        return MagicMock()

    vc_module.VulnerabilityChecker.side_effect = record_vuln_checker

    # Mocked DB: no scan currently running, create_scan hands back an id.
    db_module = MagicMock()
    db_instance = db_module.DatabaseManager.return_value
    db_instance.get_active_scan.return_value = None
    db_instance.create_scan.return_value = 123

    return {
        "scanner": MagicMock(),
        "scanner.network_discovery": nd_module,
        "scanner.port_scanner": ps_module,
        "scanner.device_fingerprinting": MagicMock(),
        "scanner.vulnerability_checker": vc_module,
        "scanner.cve_cache": MagicMock(),
        "database": MagicMock(),
        "database.db_manager": db_module,
    }


def _start_scan_and_wait(client, captured, key):
    """POST /api/scan/start and wait for the background thread to do its work.

    Scan state now lives in the DB (mocked here), so we wait on the captured
    side effect rather than an in-memory status flag.
    """
    import time

    r = client.post("/api/scan/start", json={
        "scan_type": "full", "network_range": "192.168.1.0/24",
        "confirmed_range": "192.168.1.0/24"})
    assert r.status_code == 200

    deadline = time.time() + 5
    while time.time() < deadline:
        if key in captured:
            break
        time.sleep(0.05)


def test_scan_uses_custom_ports_from_saved_settings(client):
    from unittest.mock import patch
    import sys

    client.post("/api/settings", json={"custom_ports": "22,80"})

    captured = {}
    with patch.dict(sys.modules, _mock_scan_modules(captured)):
        _start_scan_and_wait(client, captured, "ports")

    assert captured.get("ports") == [22, 80]


@pytest.mark.parametrize("cve", [True, False])
@pytest.mark.parametrize("passwords", [True, False])
def test_the_password_and_cve_settings_are_independent(client, passwords, cve):
    from unittest.mock import patch
    import sys

    client.post("/api/settings", json={
        "try_passwords": passwords, "enable_cve_lookup": cve})

    captured = {}
    with patch.dict(sys.modules, _mock_scan_modules(captured)):
        _start_scan_and_wait(client, captured, "vc_kwargs")

    kwargs = captured["vc_kwargs"]
    assert kwargs.get("test_credentials", True) is passwords
    assert ("cve_cache" in kwargs) is cve
    assert not kwargs.get("dry_run")


def test_scan_with_cve_lookup_switched_off_passes_no_cache(client):
    from unittest.mock import patch
    import sys

    client.post("/api/settings", json={"enable_cve_lookup": False})

    captured = {}
    with patch.dict(sys.modules, _mock_scan_modules(captured)):
        _start_scan_and_wait(client, captured, "vc_kwargs")

    assert "cve_cache" not in captured.get("vc_kwargs", {})


def test_scan_passes_cve_cache_by_default(client):
    from unittest.mock import patch
    import sys

    # On by default (#13), without any setting saved.
    captured = {}
    with patch.dict(sys.modules, _mock_scan_modules(captured)):
        _start_scan_and_wait(client, captured, "vc_kwargs")

    assert captured.get("vc_kwargs", {}).get("cve_cache") is not None


def test_scan_enables_banner_fingerprinting(client):
    from unittest.mock import patch
    import sys

    captured = {}
    modules = _mock_scan_modules(captured)
    with patch.dict(sys.modules, modules):
        _start_scan_and_wait(client, captured, "vc_kwargs")

    # Without fingerprinting the CVE lookup has no product/version (#13).
    modules["scanner.port_scanner"].PortScanner.assert_called_once_with(
        fingerprint=True
    )


def test_dashboard_flags_device_whose_cve_lookup_failed(tmp_path, monkeypatch):
    """
    #20: a device whose CVE lookup could not be completed must not look
    clean. It scores 0 / "low", so the device list has to say the CVE
    check is incomplete, and the detail page has to show why.
    """
    from api.app import create_app
    from database.db_manager import DatabaseManager
    from scanner.models import (
        DeviceScanResult, PortInfo, PortScanResult, Severity,
        VulnerabilityDetail, VulnerabilityReport,
    )
    from scanner.network_discovery import DiscoveredDevice

    def _result(ip, vulnerabilities):
        port = PortInfo(port=8000, service="http-alt", product="lighttpd",
                        version="1.4.55")
        return DeviceScanResult(
            device=DiscoveredDevice(ip_address=ip),
            port_scan=PortScanResult(ip_address=ip, open_ports=[port]),
            vulnerability_report=VulnerabilityReport(
                ip_address=ip, vulnerabilities=vulnerabilities,
            ),
        )

    unavailable = VulnerabilityDetail(
        vuln_type="cve_lookup_unavailable", severity=Severity.INFO,
        details=("CVE lookup unavailable for lighttpd 1.4.55 on port 8000 "
                 "(NVD request timed out). This service was NOT checked "
                 "against known CVEs."),
        port=8000,
    )
    db_path = str(tmp_path / "dash.db")
    with DatabaseManager(db_path=db_path) as db:
        db.initialize_schema()
        db.save_scan(
            network_range="10.0.0.0/24", scan_type="full",
            results=[
                _result("10.0.0.5", [unavailable]),
                _result("10.0.0.6", []),
            ],
        )

    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    app = create_app({"db_path": db_path})
    app.config["TESTING"] = True
    with app.test_client() as c:
        index = c.get("/").get_data(as_text=True)
        detail = c.get("/device/10.0.0.5").get_data(as_text=True)

    # Exactly one of the two devices is flagged on the list page.
    assert index.count("CVE check incomplete") == 1
    assert "CVE lookup unavailable for lighttpd 1.4.55" in detail
    assert "No vulnerabilities detected" not in detail
