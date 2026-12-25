"""
What a scan stopped with Ctrl+C may and may not hide (#53, #54).
Fakes only: no network.
"""
import builtins
import errno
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
    # Findings of a half check are listed as well, but a whole one settles it.
    half = {record[0] for record in later if record and record[1]}
    assert {v["severity"] for v in listed} == ({expected} | half) - {"low"}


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


# --- Found in the last review ------------------------------------------------

@pytest.mark.parametrize("stop_at, line, level", [
    (1, "1 of 3 default passwords refused", "not_assessed"),
    (2, "seemed to be ACCEPTED", "not_assessed"),
    (3, "SSH port 22: default password ACCEPTED", "high"),
])
def test_a_stop_in_any_pause_between_logins_is_reported_truly(
        monkeypatch, stop_at, line, level):
    """admin/admin is refused, root/root works, then a made-up one is refused."""
    login_fakes.install(
        monkeypatch, ssh=lambda user, password: (user, password) == ("root", "root"))
    pauses = []

    def pause(_seconds):
        pauses.append(1)
        if len(pauses) == stop_at:
            raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", pause)
    report = interrupted(VulnerabilityChecker(), PortInfo(port=22), PortInfo(port=80))
    assert line in report.password_check
    assert "HTTP port 80: NOT tested (the scan was stopped)" in report.password_check
    shown = DeviceScanResult(DiscoveredDevice(IP), vulnerability_report=report)
    shown.stopped = True
    assert shown.risk_level == level and len(pauses) == stop_at
    found = [v for v in report.vulnerabilities if v.severity is Severity.CRITICAL]
    assert len(found) == (stop_at == 3)


def test_an_urgent_device_missing_from_the_next_scan_stays_named(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated("critical")], incomplete=True)
    other = rated("low")
    other.device.ip_address = "10.0.0.2"
    for results in ([other], []):
        db.save_scan("x", "targeted", results)
        assert f"/device/{IP}" in client.get("/").get_data(as_text=True)
        assert "Nothing needs urgent attention" not in page(client)


def test_a_worse_half_check_does_not_hide_what_was_known(dashboard):
    db, client = dashboard
    known = rated("high")
    known.vulnerability_report.vulnerabilities += [
        VulnerabilityDetail("cve_match", Severity.CRITICAL, "critical finding"),
        VulnerabilityDetail("check_failed", Severity.INFO, "old note")]
    db.save_scan("x", "full", [known])
    db.save_scan("x", "full", [rated("critical", True)], incomplete=True)
    for listed in (client.get(f"/api/devices/{IP}").json["vulnerabilities"],
                   client.get("/api/vulnerabilities").json["vulnerabilities"]):
        assert sorted(v["details"] for v in listed) == [
            "critical finding", "high finding"]
    assert len(client.get("/api/vulnerabilities?severity=high")
               .json["vulnerabilities"]) == 1
    assert "stopped before it finished" in page(client, f"/device/{IP}")
    db.save_scan("x", "full", [rated("low")])
    assert client.get("/api/vulnerabilities").json["vulnerabilities"] == []
    assert "stopped before it finished" not in page(client, f"/device/{IP}")


def test_a_password_that_seemed_to_work_is_listed_as_not_checked():
    from api.presentation import not_checked
    gap, = not_checked({"password_check": (
        "Password check: SSH port 22: a default password seemed to be ACCEPTED, "
        "but the scan was stopped before this was confirmed")})
    assert "seemed to be ACCEPTED" in gap["details"]


@pytest.mark.parametrize("broken", ["replace", "part"])
def test_a_file_that_cannot_be_swapped_is_written_directly(
        tmp_path, monkeypatch, broken):
    """Such as one that is open in another program, or in a read-only folder."""
    output = tmp_path / "results.json"
    output.write_text("older")
    real = builtins.open

    def refuse(*_args):
        raise PermissionError("in use")

    if broken == "replace":
        monkeypatch.setattr("os.replace", refuse)
    else:
        monkeypatch.setattr(builtins, "open", lambda name, *a, **k: (
            refuse() if str(name).endswith(".part") else real(name, *a, **k)))
    cli._save_json([rated("low")], str(output))
    assert output.read_text().startswith("[")
    assert [p.name for p in tmp_path.iterdir()] == ["results.json"]


def test_a_missing_folder_is_reported_by_the_name_the_user_gave(tmp_path):
    with pytest.raises(OSError) as error:
        cli._save_json([rated("low")], str(tmp_path / "no" / "x.json"))
    assert ".part" not in str(error.value)


def test_a_password_found_by_a_stopped_scan_is_shown_beside_a_higher_score(dashboard):
    db, client = dashboard
    whole = rated("high", score=60)
    whole.vulnerability_report.password_check = (
        "Password check: skipped (not part of this scan)")
    db.save_scan("x", "quick", [whole])
    for _ in range(2):  # the same finding twice is listed once
        half = rated("high", True, 55)
        half.vulnerability_report.vulnerabilities = [VulnerabilityDetail(
            "default_credentials", Severity.CRITICAL, "admin/admin accepted", port=22)]
        half.vulnerability_report.password_check = (
            "Password check: SSH port 22: default password ACCEPTED")
        db.save_scan("x", "full", [half], incomplete=True)
    device = client.get(f"/api/devices/{IP}").json
    assert device["risk_score"] == 60 and "ACCEPTED" in device["password_check"]
    for listed in (device["vulnerabilities"],
                   client.get("/api/vulnerabilities").json["vulnerabilities"]):
        assert sorted(v["details"] for v in listed) == [
            "admin/admin accepted", "high finding"]
    critical = client.get("/api/vulnerabilities?severity=critical").json
    assert len(critical["vulnerabilities"]) == 1
    assert "admin/admin accepted" in page(client, f"/device/{IP}")


@pytest.mark.parametrize("code, survives", [("ENOSPC", True), ("EROFS", False)])
def test_a_full_disk_leaves_the_older_file_alone(tmp_path, monkeypatch, code, survives):
    output = tmp_path / "results.json"
    output.write_text("older")
    real = builtins.open

    def no_part(name, *args, **kwargs):
        if str(name).endswith(".part"):
            raise OSError(getattr(errno, code), "refused")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", no_part)
    if survives:
        with pytest.raises(OSError):
            cli._save_json([rated("low")], str(output))
    else:
        cli._save_json([rated("low")], str(output))
    assert (output.read_text() == "older") is survives


def test_a_file_mounted_on_its_own_is_written_directly(tmp_path, monkeypatch):
    def busy(*_args):
        raise OSError(errno.EBUSY, "busy")

    monkeypatch.setattr("os.replace", busy)
    cli._save_json([rated("low")], str(tmp_path / "x.json"))
    assert (tmp_path / "x.json").read_text().startswith("[")


@pytest.mark.parametrize("first, second, expected", [
    ("SSH port 22: all 3 default passwords refused",
     "SSH port 22: default password ACCEPTED", "ACCEPTED"),
    ("no SSH, Telnet or HTTP port (22, 23, 80, 8080, 8443) is open",
     "SSH port 22: all 3 default passwords refused", "refused"),
    ("skipped (dry run)", "skipped (not part of this scan)", "dry run"),
])
def test_the_password_line_agrees_with_the_findings(dashboard, first, second, expected):
    db, client = dashboard
    for score, line in ((70, first), (60, second)):
        result = rated("high", score == 60, score)
        result.vulnerability_report.password_check = f"Password check: {line}"
        db.save_scan("x", "full", [result], incomplete=score == 60)
    assert expected in client.get(f"/api/devices/{IP}").json["password_check"]
