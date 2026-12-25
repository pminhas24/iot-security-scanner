"""
What the dashboard says and how: plain words instead of code names, fixes in
order of urgency, correct header totals, useful empty states, and nothing
loaded from other websites.
"""

import re
from pathlib import Path

import pytest

from api import presentation
from api.app import create_app
from file_lock import FileLock
from database.db_manager import DatabaseManager
from scanner.models import (
    DeviceFingerprint, DeviceScanResult, DeviceType, PortInfo, PortScanResult,
    Severity, VulnerabilityDetail, VulnerabilityReport,
)
from scanner.network_discovery import DiscoveredDevice

FRONTEND = Path(__file__).resolve().parent.parent / "src" / "frontend"
TEMPLATES = sorted((FRONTEND / "templates").glob("*.html"))
STATIC = FRONTEND / "static"

FINDING_TYPES = (
    "default_credentials", "default_credentials_check", "insecure_protocol",
    "dangerous_port", "cve_match", "cve_possible", "cve_lookup_unavailable",
    "cve_truncated",
)


def _finding(kind: str, severity: str, port: int | None = 80, **kw) -> dict:
    return {"vuln_type": kind, "severity": severity, "port": port,
            "details": "", "remediation": "", **kw}


def _device(ip: str, level: str, score: int, *vulns: VulnerabilityDetail,
            hostname: str = "", kind: str = "smart_appliance") -> DeviceScanResult:
    ports = [
        PortInfo(23, service="telnet", severity=Severity.CRITICAL),
        PortInfo(80, service="http", product="nginx", version="1.18.0"),
    ]
    return DeviceScanResult(
        device=DiscoveredDevice(ip_address=ip, hostname=hostname),
        port_scan=PortScanResult(ip, open_ports=ports),
        fingerprint=DeviceFingerprint(ip, device_type=kind),
        vulnerability_report=VulnerabilityReport(ip, score, level, list(vulns)),
    )


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    """An (app client, database path) pair on an empty database file."""
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    path = str(tmp_path / "d.db")
    app = create_app({"db_path": path})
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, path


def _save(path: str, *results: DeviceScanResult, scan_type: str = "full") -> None:
    with DatabaseManager(db_path=path) as db:
        db.initialize_schema()
        db.save_scan("10.0.0.0/24", scan_type, list(results), 41.7)


def _text(client, url: str) -> str:
    """The page's visible text, whitespace collapsed."""
    page = client.get(url).get_data(as_text=True)
    main = page[page.index("<main"):page.index("</main>")]
    return " ".join(re.sub(r"<[^>]+>", " ", main).split())


# ---------------------------------------------------------------------------
# Words
# ---------------------------------------------------------------------------

def test_known_names_are_readable():
    assert presentation.finding_label("default_credentials") == (
        "Default password accepted")
    assert presentation.humanize("smart_appliance") == "Smart appliance"
    assert presentation.service_label("http-alt") == "Web (HTTP)"
    assert presentation.scan_type_label("quick") == "Quick scan"


@pytest.mark.parametrize("name", [
    *FINDING_TYPES, *(t.value for t in DeviceType), "something_new",
])
def test_no_label_is_a_code_name(name):
    for label in (presentation.finding_label(name), presentation.humanize(name)):
        assert "_" not in label
        assert label[0].isupper()


@pytest.mark.parametrize("raw, plain", [
    ("RTSP stream (common for camera devices, downgraded from high)",
     "RTSP stream. Usually expected on a camera."),
    ("Telnet shell (unexpected for smart_appliance devices)",
     "Telnet shell. Not usually expected on a smart appliance."),
    ("FTP (unexpected for network_storage devices)",
     "FTP. Not usually expected on a network storage device."),
])
def test_internal_rating_notes_become_plain_sentences(raw, plain):
    assert presentation.plain_details(raw) == plain


def test_details_keep_real_identifiers():
    assert "ngx_http_mp4_module" in presentation.plain_details(
        "a flaw in ngx_http_mp4_module")
    assert presentation.plain_details("[DRY RUN] Would test 5") == "Would test 5"


# ---------------------------------------------------------------------------
# What to do
# ---------------------------------------------------------------------------

def test_fixes_are_ordered_by_urgency():
    fixes = presentation.fixes({"ports": [], "vulnerabilities": [
        _finding("dangerous_port", "low", 80),
        _finding("dangerous_port", "critical", 21),
        _finding("dangerous_port", "medium", 554),
        _finding("default_credentials", "critical", 80),
    ]})
    assert [f.severity for f in fixes] == ["critical", "critical", "medium", "low"]
    assert fixes[0].title == "Default password accepted"


def test_telnet_is_one_fix_with_one_explanation():
    """Telnet is reported twice: as a protocol and as an open port."""
    fixes = presentation.fixes({"ports": [], "vulnerabilities": [
        _finding("insecure_protocol", "high", 23,
                 details="Telnet is not encrypted.", remediation="Disable Telnet."),
        _finding("dangerous_port", "critical", 23,
                 details="Telnet - plaintext (unexpected for camera devices)",
                 remediation="Consider disabling port 23."),
    ]})
    assert len(fixes) == 1
    # As urgent as the worse finding, but worded by the more specific one.
    assert fixes[0].severity == "critical"
    assert fixes[0].action == "Disable Telnet."
    assert fixes[0].why == (
        "Telnet is not encrypted. Not usually expected on a camera.")


def test_cves_for_one_port_become_one_update_step():
    device = {
        "ports": [{"port": 80, "service": "http", "product": "nginx",
                   "version": "1.18.0", "severity": "medium"}],
        "vulnerabilities": [
            _finding("cve_match", "high", details="CVE-1", remediation="x"),
            _finding("cve_match", "medium", details="CVE-2", remediation="y"),
            _finding("cve_truncated", "info", details="+1 more"),
        ],
    }
    (fix,) = presentation.fixes(device)
    assert fix.title == "Check for updates to nginx 1.18.0"
    assert "listed in the CVEs below" in fix.action
    assert fix.why == "This version may be affected by more than 2 known CVEs."
    assert [f["details"] for f in fix.cves] == ["CVE-1", "CVE-2", "+1 more"]


def test_checks_that_did_not_run_are_not_listed_as_fixes():
    device = {"ports": [], "vulnerabilities": [
        _finding("default_credentials_check", "info"),
        _finding("cve_lookup_unavailable", "info"),
    ]}
    assert presentation.fixes(device) == []
    assert len(presentation.not_checked(device)) == 2


def test_port_risk_matches_the_finding_not_the_raw_port_table():
    """RTSP's table rating is high, but on a camera it is downgraded."""
    port = {"port": 554, "severity": "high"}
    found = {"vulnerabilities": [_finding("dangerous_port", "medium", 554)]}
    assert presentation.port_risk(found, port) == ("medium", "")
    assert presentation.port_risk({"vulnerabilities": []}, port) == ("high", "")


def test_port_risk_says_why_when_the_open_port_is_not_the_reason():
    port = {"port": 80, "severity": "medium"}
    low = _finding("dangerous_port", "low")
    for worst, reason in ((_finding("default_credentials", "critical"),
                           "default password"),
                          (_finding("cve_match", "high"), "possible CVEs")):
        assert presentation.port_risk({"vulnerabilities": [low, worst]}, port) == (
            worst["severity"], reason)


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def test_summary_comes_first_in_plain_language(dashboard):
    client, path = dashboard
    _save(path, _device("10.0.0.5", "critical", 76), _device("10.0.0.6", "low", 0))
    page = client.get("/").get_data(as_text=True)
    assert "2 devices found. 1 needs attention now." in _text(client, "/")
    assert page.index("needs attention now") < page.index("<table")


@pytest.mark.parametrize("levels, expected", [
    (["low"], "1 device found. Nothing needs urgent attention."),
    (["high", "critical"], "2 devices found. 2 need attention now."),
])
def test_summary_wording(dashboard, levels, expected):
    client, path = dashboard
    _save(path, *(_device(f"10.0.0.{i}", lv, 1) for i, lv in enumerate(levels, 5)))
    assert expected in _text(client, "/")


def test_discovery_scan_does_not_claim_devices_are_fine(dashboard):
    client, path = dashboard
    _save(path, DeviceScanResult(DiscoveredDevice("10.0.0.5")),
          scan_type="discovery")
    text = _text(client, "/")
    assert "not been checked" in text
    assert "Nothing needs urgent attention" not in text


def test_header_totals_are_the_same_on_the_device_page(dashboard):
    client, path = dashboard
    _save(path, _device("10.0.0.5", "critical", 76), _device("10.0.0.6", "low", 0),
          _device("10.0.0.7", "low", 0))
    for url in ("/", "/device/10.0.0.6"):
        page = client.get(url).get_data(as_text=True)
        counts = dict(re.findall(r'id="count-(\w+)">(\d+)<', page))
        assert counts == {"critical": "1", "high": "0", "medium": "0", "low": "2",
                          "not_assessed": "0"}


def test_device_page_leads_with_what_to_do(dashboard):
    client, path = dashboard
    _save(path, _device(
        "10.0.0.5", "high", 50,
        VulnerabilityDetail("dangerous_port", Severity.LOW, "Later", "Fix later", 80),
        VulnerabilityDetail("default_credentials", Severity.CRITICAL,
                            "Now", "Fix now", 80),
        hostname="toaster",
    ))
    text = _text(client, "/device/10.0.0.5")
    order = ["What to do", "Default password accepted", "Fix now", "Fix later",
             "Open ports", "Details"]
    positions = [text.index(part) for part in order]
    assert positions == sorted(positions)
    assert "Critical (default password)" in text
    assert "Smart appliance" in text
    assert "default_credentials" not in text


@pytest.mark.parametrize("url", ["/", "/device/10.0.0.5"])
def test_every_device_is_reachable_without_a_mouse(dashboard, url):
    client, path = dashboard
    _save(path, _device("10.0.0.5", "low", 0))
    page = client.get(url).get_data(as_text=True)
    assert ('href="/device/10.0.0.5"' if url == "/" else 'href="/"') in page


# ---------------------------------------------------------------------------
# Nothing to show yet
# ---------------------------------------------------------------------------

def test_first_visit_explains_what_to_do(dashboard):
    client, _ = dashboard
    text = _text(client, "/")
    assert "No scan yet" in text
    assert "Scan My Network" in text and "Settings" in text
    assert "tries no passwords" in text and "nvd.nist.gov" in text
    assert "unless you untick Check known CVEs in Settings" in " ".join(text.split())
    assert "Dry Run" not in text
    assert "no such table" not in text
    assert "<table" not in client.get("/").get_data(as_text=True)


def _scan_row(path: str, finish: str) -> None:
    with DatabaseManager(db_path=path) as db:
        db.initialize_schema()
        scan_id = db.create_scan("10.0.0.0/24", "full")
        if finish == "failed":
            db.fail_scan(scan_id, "cable unplugged")
        elif finish == "empty":
            db.complete_scan(scan_id, [], 1.0)


@pytest.mark.parametrize("finish, expected", [
    ("running", "A scan is running"),
    ("failed", "cable unplugged"),
    ("empty", "No devices found"),
])
def test_no_results_says_why(dashboard, finish, expected):
    client, path = dashboard
    _scan_row(path, finish)
    lock = FileLock(Path(f"{path}.scan-lock"))
    assert lock.acquire()  # held while a scan is running
    text = _text(client, "/")
    lock.release()
    assert expected in text
    assert "No scan yet" not in text


def test_a_database_error_is_not_presented_as_no_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not a database" * 100)
    client = create_app({"db_path": str(broken)}).test_client()
    text = _text(client, "/")
    assert "could not be loaded" in text
    assert "No scan yet" not in text


# ---------------------------------------------------------------------------
# Offline, and hooks app.js depends on
# ---------------------------------------------------------------------------

def test_pages_and_styles_load_nothing_from_other_sites():
    for template in TEMPLATES:
        html = template.read_text("utf-8")
        assert not re.search(r"<(?:script|link|img|iframe)[^>]+https?://", html)
    css = (STATIC / "app.css").read_text("utf-8")
    assert "@import" not in css
    urls = re.findall(r"url\(\s*[\"']?([^)\"']+)", css)
    assert urls, "expected the bundled fonts"
    for url in urls:
        assert url.startswith("data:") or (STATIC / url).is_file(), url


def test_every_local_asset_a_page_asks_for_exists(dashboard):
    client, _ = dashboard
    page = client.get("/").get_data(as_text=True)
    assets = re.findall(r'(?:src|href)="(/static/[^"]+)"', page)
    assert any("htmx" in a for a in assets)
    for asset in assets:
        assert client.get(asset).status_code == 200, asset


def test_every_id_app_js_uses_is_on_the_page(dashboard):
    client, _ = dashboard
    script = (STATIC / "app.js").read_text("utf-8")
    page = client.get("/").get_data(as_text=True)
    ids = set(re.findall(r"getElementById\('([^']+)'\)", script))
    assert len(ids) >= 9
    for element_id in ids:
        assert f'id="{element_id}"' in page


def test_hidden_panels_stay_hidden_in_the_built_css():
    css = (STATIC / "app.css").read_text("utf-8")
    assert re.search(r"\.hidden\s*\{\s*display:\s*none", css)


def test_templates_contain_no_emoji():
    for template in TEMPLATES:
        found = re.findall(r"[\u2600-\u27bf\U0001f000-\U0001faff]",
                           template.read_text("utf-8"))
        assert found == [], template.name
