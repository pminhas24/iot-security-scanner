"""
What a scan stopped with Ctrl+C may and may not hide (#53, #54).
Fakes only: no network.
"""
import builtins
import html
import re
import sqlite3
from pathlib import Path

import pytest
import requests

import cli
import login_fakes
from api.app import create_app
from database.db_manager import DatabaseManager
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import (
    DeviceScanResult, PortInfo, PortScanResult, Severity, VulnerabilityDetail,
    VulnerabilityReport,
)
from scanner.network_discovery import DiscoveredDevice
from scanner.vulnerability_checker import VulnerabilityChecker

IP = "10.0.0.1"
SCORES = {"critical": 90, "high": 70, "medium": 38, "low": 5}


def stop(*_args, **_kwargs):
    raise KeyboardInterrupt


def rated(level: str, stopped: bool = False, score: int = 0) -> DeviceScanResult:
    result = DeviceScanResult(
        device=DiscoveredDevice(IP, state="up"),
        port_scan=PortScanResult(IP, open_ports=[PortInfo(port=80)]),
        vulnerability_report=VulnerabilityReport(
            IP, score or SCORES[level], level,
            [VulnerabilityDetail("cve_match", Severity(level), f"{level} finding")]
            if level != "low" else []))
    result.stopped = stopped
    return result


def not_reached() -> DeviceScanResult:
    return DeviceScanResult(device=DiscoveredDevice(IP, state="up"))


@pytest.fixture
def dashboard(tmp_path):
    path = str(tmp_path / "d.db")
    db = DatabaseManager(db_path=path)
    db.connect()
    db.initialize_schema()
    app = create_app(db_config={"db_path": path})
    app.config["TESTING"] = True
    yield db, app.test_client()
    db.disconnect()


def page(client, url: str = "/") -> str:
    text = client.get(url).get_data(as_text=True).split("<main")[-1]
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html.unescape(text)))


# --- which record of a device counts -------------------------------------

@pytest.mark.parametrize("earlier, later, expected", [
    (["critical"], [("medium", True)], "critical"),
    (["low"], [("critical", True)], "critical"),
    (["low"], [("critical", True), ("medium", True)], "critical"),
    (["low"], [("critical", True), None], "critical"),
    (["critical"], [("low", False)], "low"),
    (["critical"], [("medium", False)], "medium"),
    ([], [("critical", True), None], "critical"),
])
def test_a_half_checked_device_never_hides_a_worse_result(
        dashboard, earlier, later, expected):
    db, client = dashboard
    for level in earlier:
        db.save_scan("x", "full", [rated(level)])
    for record in later:
        db.save_scan("x", "full", [rated(*record) if record else not_reached()],
                     incomplete=True)
    assert client.get(f"/api/devices/{IP}").json["risk_level"] == expected
    listed = client.get("/api/vulnerabilities").json["vulnerabilities"]
    assert {v["severity"] for v in listed} == ({expected} - {"low"})


def test_the_same_rating_with_fewer_findings_does_not_replace_the_full_one(dashboard):
    db, client = dashboard
    full = db.save_scan("x", "full", [rated("critical", score=95)])
    db.save_scan("x", "full", [rated("critical", True, 80)], incomplete=True)
    assert client.get(f"/api/devices/{IP}").json["scan_id"] == full


def test_a_database_of_an_older_version_is_brought_up_to_date(tmp_path):
    path = str(tmp_path / "old.db")
    with DatabaseManager(db_path=path) as db:
        db.initialize_schema()
        db.save_scan("x", "full", [rated("high")])
    with sqlite3.connect(path) as raw:
        raw.execute("ALTER TABLE devices DROP COLUMN check_stopped")
    raw.close()
    with DatabaseManager(db_path=path) as db:
        db.initialize_schema()
        assert db.get_device_by_ip(IP)["check_stopped"] == 0


@pytest.mark.parametrize("shown", ["low", None])
@pytest.mark.parametrize("then", ["running", "failed", "stopped"])
def test_urgent_results_of_a_stopped_scan_stay_named(dashboard, shown, then):
    db, client = dashboard
    if shown:
        db.save_scan("x", "full", [rated(shown)])
    db.save_scan("x", "full", [rated("critical")], incomplete=True)
    if then == "stopped":
        db.save_scan("x", "full", [not_reached()], incomplete=True)
    else:
        scan_id = db.create_scan("x", "full")
        if then == "failed":
            db.fail_scan(scan_id, "no network")
    text = page(client)
    assert "Nothing needs urgent attention" not in text
    assert "attention now" in text
    assert f"/device/{IP}" in client.get("/").get_data(as_text=True)


def test_an_older_stopped_scan_is_not_brought_up_again(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated("critical")], incomplete=True)
    db.save_scan("x", "full", [rated("low")])
    assert "Nothing needs urgent attention" in page(client)


# --- what the check itself says -------------------------------------------

def interrupted(checker: VulnerabilityChecker, *ports: PortInfo) -> VulnerabilityReport:
    flagged = [p for p in ports if p.is_dangerous]
    with pytest.raises(KeyboardInterrupt):
        checker.check(DiscoveredDevice(IP, state="up"), PortScanResult(
            IP, open_ports=list(ports), dangerous_ports=flagged))
    return checker.interrupted


def test_a_stop_before_the_first_login_is_not_no_port_open(monkeypatch):
    login_fakes.install(monkeypatch)
    monkeypatch.setattr(requests.Session, "request", stop)
    line = interrupted(VulnerabilityChecker(), PortInfo(port=80)).password_check
    assert "is open" not in line
    assert "HTTP port 80: NOT tested (the scan was stopped)" in line


def test_a_stop_names_every_login_port_and_keeps_the_open_port_findings(monkeypatch):
    login_fakes.install(monkeypatch)
    monkeypatch.setattr("time.sleep", stop)
    telnet = PortInfo(port=23, service="telnet", is_dangerous=True,
                      severity=Severity.CRITICAL, danger_reason="unencrypted")
    report = interrupted(VulnerabilityChecker(), telnet, PortInfo(port=80))
    assert "Telnet port 23" in report.password_check
    assert "HTTP port 80: NOT tested (the scan was stopped)" in report.password_check
    assert [v.port for v in report.vulnerabilities] == [23]
    assert report.risk_level in ("high", "critical")


def test_an_accepted_password_is_not_called_untested(monkeypatch):
    login_fakes.install(monkeypatch, ssh=lambda user, password: True)
    monkeypatch.setattr("time.sleep", stop)
    report = interrupted(VulnerabilityChecker(), PortInfo(port=22))
    assert "NOT tested" not in report.password_check
    assert "seemed to be ACCEPTED" in report.password_check
    assert "stopped" in report.password_check
    assert report.risk_level == "not_assessed"


def test_cves_found_before_the_stop_are_kept():
    class Cache:
        calls = 0

        def get_or_lookup(self, *_args):
            self.calls += 1
            if self.calls == 2:
                raise KeyboardInterrupt
            return [VulnerabilityDetail("cve_match", Severity.CRITICAL, "CVE-1",
                                        cvss_score=9.8)]

    report = interrupted(
        VulnerabilityChecker(cve_cache=Cache(), test_credentials=False),
        PortInfo(port=8081, product="nginx", version="1.0"),
        PortInfo(port=8082, product="apache", version="2.0"))
    assert [v.details for v in report.vulnerabilities] == ["CVE-1"]


# --- the results file ------------------------------------------------------

def test_a_stop_while_writing_keeps_the_older_file(tmp_path, monkeypatch):
    output = tmp_path / "results.json"
    output.write_text("older")
    real = builtins.open

    def broken(*args, **kwargs):
        file = real(*args, **kwargs)
        file.close()
        raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(builtins, "open", broken)
        with pytest.raises(KeyboardInterrupt):
            cli._save_json([rated("low")], str(output))
    assert output.read_text() == "older"
    assert [p.name for p in tmp_path.iterdir()] == ["results.json"]
    cli._save_json([rated("low")], str(output))
    assert output.read_text().startswith("[")


def test_a_device_such_as_nul_is_written_to_directly(tmp_path, monkeypatch):
    written = []
    monkeypatch.setattr(Path, "is_file", lambda self: False)
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr("os.replace", lambda *a: written.append(a))
    cli._save_json([rated("low")], str(tmp_path / "pipe"))
    assert not written


# --- host names -------------------------------------------------------------

@pytest.mark.parametrize("name, kind", [
    ("GitHubRunner", None), ("DockerHub", None), ("EventHub", None),
    ("NestHubMax", "smart_display"), ("NestHub", "smart_speaker"),
    ("AndroidTV", "media_player"), ("PixelBook", "computer"),
    ("TV-Fire", None), ("smart-hub", "smart_home_hub"), ("Pixel7", "phone"),
])
def test_joined_names(name, kind):
    match = DeviceFingerprinter()._match_hostname_pattern(name)
    assert (match[0].value if match else None) == kind
