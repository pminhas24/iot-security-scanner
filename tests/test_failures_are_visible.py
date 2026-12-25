"""
A failure must never make a device look safe (#40, #41, #21).

Everything here runs on fakes: no network, no logins, no NVD.
"""

import json
import sqlite3
import sys
import time
from pathlib import Path

import paramiko
import pytest

import cli
from api import presentation
from api.app import create_app
from database.db_manager import DatabaseError, DatabaseManager
from login_fakes import install
from scanner.cve_status import cve_check_line
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import (
    DeviceScanResult, PortInfo, PortScanResult, VulnerabilityReport,
)
from scanner.network_discovery import DiscoveredDevice, NetworkDiscovery
from scanner.port_scanner import PortScanner
from scanner.tcp_probe import ProbeResult
from scanner.vulnerability_checker import VulnerabilityChecker

IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
BAD = "10.0.0.2"


def scan_of(ip: str, *ports: int) -> PortScanResult:
    names = {22: "ssh", 23: "telnet", 80: "http"}
    return PortScanResult(ip, open_ports=[
        PortInfo(port=p, service=names.get(p, "unknown")) for p in ports])


def check(*ports: int, state: str = "up", **options: object) -> VulnerabilityReport:
    return VulnerabilityChecker(**options).check(
        DiscoveredDevice(IPS[0], state=state), scan_of(IPS[0], *ports))


@pytest.fixture
def network(monkeypatch):
    """Three devices with port 8000 open; `calls` records the steps."""
    calls = []
    devices = [DiscoveredDevice(ip, state="up") for ip in IPS]
    monkeypatch.setattr(
        NetworkDiscovery, "discover_hosts",
        lambda self, *_a, **_kw: calls.append("sweep") or devices)
    monkeypatch.setattr(
        NetworkDiscovery, "quick_scan", NetworkDiscovery.discover_hosts)
    monkeypatch.setattr(
        NetworkDiscovery, "get_network_range", lambda self: "10.0.0.0/24")
    monkeypatch.setattr(
        PortScanner, "scan_device", lambda self, ip, ports=None: scan_of(ip, 8000))
    monkeypatch.setattr(
        DeviceFingerprinter, "_probe_http_headers", lambda *_a, **_kw: {})
    return calls


def run_cli(monkeypatch, capsys, tmp_path, *args: str) -> tuple[str, dict]:
    """(console text, JSON results by address) of one CLI run."""
    out = tmp_path / "out.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-o", str(out), *args])
    cli.main()
    results = {d["ip_address"]: d for d in json.loads(out.read_text())}
    return capsys.readouterr().out, results


def fail_for_one_device(monkeypatch, owner: type, method: str) -> None:
    real = getattr(owner, method)

    def sometimes(self, target, *args, **kwargs):
        if getattr(target, "ip_address", target) == BAD:
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad key exchange")
        return real(self, target, *args, **kwargs)

    monkeypatch.setattr(owner, method, sometimes)


# --- #40: one device cannot end the scan --------------------------------------

@pytest.mark.parametrize("owner, method", [
    (PortScanner, "scan_device"),
    (DeviceFingerprinter, "fingerprint"),
    (VulnerabilityChecker, "check"),
])
def test_an_error_on_one_device_does_not_stop_the_cli_scan(
        monkeypatch, capsys, tmp_path, network, owner, method):
    fail_for_one_device(monkeypatch, owner, method)

    out, results = run_cli(monkeypatch, capsys, tmp_path, "-p", "--fingerprint",
                           "--vuln-check", "--no-cve-lookup")

    assert list(results) == IPS
    assert out.count("Check failed") == 1
    assert "bad key exchange" in out and "bad key exchange" in str(results[BAD])
    for ip in (IPS[0], IPS[2]):
        assert results[ip]["risk_level"] == "low"
        assert "errors" not in results[ip]
    assert results[BAD]["risk_level"] == "not_assessed"
    report = results[BAD].get("vulnerability_report", {})
    assert report.get("risk_level", "not_assessed") == "not_assessed"


@pytest.mark.parametrize("ports", ["abc", "0", "65536", "80,x", "-1", ",", "22 80"])
def test_bad_ports_are_refused_before_the_sweep(monkeypatch, capsys, network, ports):
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-p", f"--ports={ports}"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    assert network == []
    assert "--ports" in capsys.readouterr().err


def test_a_failed_database_save_loses_nothing(monkeypatch, capsys, tmp_path, network):
    out_file = tmp_path / "out.json"

    def broken(self, *_a, **_kw):
        # By now the file is written and the results are on screen.
        assert len(json.loads(out_file.read_text())) == 3
        assert "SCAN RESULTS" in capsys.readouterr().out
        raise DatabaseError("disk full")

    monkeypatch.setattr(DatabaseManager, "save_scan", broken)
    with pytest.raises(SystemExit) as stopped:
        run_cli(monkeypatch, capsys, tmp_path, "-p", "--save-db",
                "--db-path", str(tmp_path / "s.db"))
    assert stopped.value.code == 1
    assert "disk full" in capsys.readouterr().out


def test_an_unusable_database_does_not_stop_the_checks(
        monkeypatch, capsys, tmp_path, network):
    # --save-db also holds the CVE cache, which is opened before the checks.
    def broken(self) -> None:
        raise DatabaseError("database is locked")

    monkeypatch.setattr(DatabaseManager, "connect", broken)
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check", "--save-db")
    out = capsys.readouterr().out
    assert "SCAN RESULTS (3 devices)" in out and "database is locked" in out
    assert "Risk Score: 0/100 (LOW)" in out


def test_an_unwritable_json_file_does_not_lose_the_results(
        monkeypatch, capsys, tmp_path, network):
    db = tmp_path / "s.db"
    monkeypatch.setattr(sys, "argv", [
        "iot-scanner", "-p", "--save-db", "--db-path", str(db),
        "-o", str(tmp_path / "missing" / "out.json")])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    assert "SCAN RESULTS (3 devices)" in capsys.readouterr().out
    with DatabaseManager(db_path=str(db)) as saved:
        assert len(saved.get_all_devices()) == 3


@pytest.mark.parametrize("error", [
    ValueError("Invalid IPv6 URL"),
    UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad key exchange")])
@pytest.mark.parametrize("port, service", [(22, "ssh"), (80, "http")])
def test_a_strange_answer_to_a_login_still_counts_as_a_failure(
        monkeypatch, port, service, error):
    logins = install(monkeypatch, **{service: lambda u, p: error})
    report = check(port, 23)
    assert logins.total == 3
    assert "insecure_protocol" in [v.vuln_type for v in report.vulnerabilities]


def test_a_failing_step_keeps_what_the_other_steps_found(monkeypatch):
    install(monkeypatch, ssh=lambda u, p: (u, p) == ("admin", "admin"))
    monkeypatch.setattr(VulnerabilityChecker, "_test_http_credentials",
                        lambda *_a, **_kw: 1 / 0)
    report = check(22, 80)
    kinds = {v.vuln_type: v for v in report.vulnerabilities}
    assert "default_credentials" in kinds
    assert "division by zero" in kinds["check_failed"].details
    assert report.risk_level in ("high", "critical")


# --- #21: paramiko is missing --------------------------------------------------

def test_a_live_ssh_check_without_paramiko_is_reported(monkeypatch):
    logins = install(monkeypatch)
    monkeypatch.setitem(sys.modules, "paramiko", None)
    report = check(22)
    failed = [v for v in report.vulnerabilities if v.vuln_type == "check_failed"]
    assert len(failed) == 1 and "paramiko" in failed[0].details
    assert report.risk_level == "not_assessed"
    assert logins.connections == 0


def test_the_cli_names_the_missing_library(monkeypatch, capsys, tmp_path, network):
    install(monkeypatch)
    monkeypatch.setitem(sys.modules, "paramiko", None)
    monkeypatch.setattr(PortScanner, "scan_device",
                        lambda self, ip, ports=None: scan_of(ip, 22))
    out, results = run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check",
                           "--no-cve-lookup")
    assert "paramiko" in out and "not yet available" not in out
    assert {d["risk_level"] for d in results.values()} == {"not_assessed"}


def test_the_cli_names_a_module_the_checker_needs(
        monkeypatch, capsys, tmp_path, network):
    monkeypatch.setitem(sys.modules, "scanner.vulnerability_checker", None)
    out, results = run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check")
    assert "scanner.vulnerability_checker" in out
    assert "not yet available" not in out
    assert {d["risk_level"] for d in results.values()} == {"not_assessed"}


# --- #41: not assessed is not LOW -----------------------------------------------

def test_not_assessed_is_the_starting_point():
    assert VulnerabilityReport("10.0.0.1").risk_level == "not_assessed"
    assert DeviceScanResult(DiscoveredDevice("10.0.0.1")).risk_level == "not_assessed"


def test_a_device_with_only_closed_ports_is_low(monkeypatch):
    assert check().risk_level == "low"


def test_an_offline_device_is_not_assessed():
    report = check(state="down")
    assert report.risk_level == "not_assessed"
    assert "did not answer" in report.not_assessed_reason


def test_a_check_without_a_port_scan_is_not_assessed():
    report = VulnerabilityChecker().check(DiscoveredDevice("10.0.0.1", state="up"))
    assert report.risk_level == "not_assessed"
    assert "ports" in report.not_assessed_reason


def test_a_batch_error_is_not_assessed(monkeypatch):
    monkeypatch.setattr(VulnerabilityChecker, "check", lambda *_a: 1 / 0)
    report, = VulnerabilityChecker().check_batch([(DiscoveredDevice("x"), None, None)])
    assert report.risk_level == "not_assessed"
    assert "division by zero" in report.not_assessed_reason


@pytest.mark.parametrize("fakes", [
    {"http": lambda u, p: 429},
    {"http": lambda u, p: True},
    {"http_headers": {"WWW-Authenticate": "Digest"}},
    {"http_open_status": 429},
])
def test_a_password_test_that_learned_nothing_is_not_low(monkeypatch, fakes):
    install(monkeypatch, **fakes)
    report = check(80)
    assert report.risk_level == "not_assessed"
    assert "HTTP" in report.not_assessed_reason


def test_a_known_problem_outranks_not_assessed(monkeypatch):
    install(monkeypatch, telnet=lambda u, p: ConnectionResetError())
    scan = PortScanner()._classify_port(23, "telnet", "", "")
    report = VulnerabilityChecker().check(
        DiscoveredDevice(IPS[0], state="up"),
        PortScanResult(IPS[0], open_ports=[scan], dangerous_ports=[scan]))
    assert report.risk_level != "not_assessed"


@pytest.mark.parametrize("args, reason", [
    ((), "not run"), (("--vuln-check",), "ports"), (("-p",), "not run")])
def test_cli_and_json_say_not_assessed(
        monkeypatch, capsys, tmp_path, network, args, reason):
    out, results = run_cli(monkeypatch, capsys, tmp_path, *args)
    assert "(LOW)" not in out
    assert out.count("NOT ASSESSED") >= 3
    for device in results.values():
        assert device["risk_level"] == "not_assessed"
        assert reason in device["not_assessed_reason"]


# --- #41: the password-check line -------------------------------------------------

@pytest.mark.parametrize("fakes, ports, options, expected", [
    ({}, (22,), {}, "SSH port 22: all 3 default passwords refused"),
    ({}, (22, 80), {}, "HTTP port 80: NOT tested (stopped at the failed-login limit"),
    ({"ssh": lambda u, p: True}, (80,), {}, "HTTP port 80: 2 of 3 default passwords "
                                            "refused, then stopped"),
    ({"ssh": lambda u, p: p == "admin"}, (22,), {}, "default password ACCEPTED"),
    ({"http_open_status": 200}, (80,), {}, "HTTP port 80: nothing to test"),
    ({}, (22,), {"dry_run": True}, "skipped (dry run)"),
    ({}, (22,), {"test_credentials": False}, "skipped (not part of this scan)"),
    ({}, (22,), {"test_credentials": False, "why_no_credentials": "turned off"},
     "skipped (turned off)"),
    ({}, (8000,), {}, "no SSH, Telnet or HTTP port"),
])
def test_each_device_gets_a_password_check_line(
        monkeypatch, fakes, ports, options, expected):
    install(monkeypatch, **fakes)
    line = check(*ports, **options).password_check
    assert line.startswith("Password check: ")
    assert expected in line


def test_the_line_is_on_the_console_and_in_the_json(
        monkeypatch, capsys, tmp_path, network):
    out, results = run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check",
                           "--dry-run")
    assert out.count("Password check: skipped (dry run)") == 3
    assert {d["password_check"] for d in results.values()} == {
        "Password check: skipped (dry run)"}


# --- #41: unidentified ports in the CVE line ----------------------------------------

@pytest.mark.parametrize("known, unknown, expected", [
    (0, 2, "2 open port(s) not identified, so NOT checked"),
    (1, 2, "1 service(s) checked, no known CVEs found; "
           "2 open port(s) not identified, so NOT checked"),
    (0, 0, "no open ports, nothing to look up"),
])
def test_unidentified_ports_are_counted_in_the_cve_line(known, unknown, expected):
    ports = [PortInfo(port=1000 + n, product="nginx", version="1.18.0")
             for n in range(known)]
    ports += [PortInfo(port=2000 + n) for n in range(unknown)]
    result = DeviceScanResult(DiscoveredDevice("10.0.0.1"),
                              PortScanResult("10.0.0.1", open_ports=ports),
                              vulnerability_report=VulnerabilityReport("10.0.0.1"))
    assert expected in cve_check_line(result, "on")


# --- #41: the dashboard ----------------------------------------------------------------

@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    path = tmp_path / "d.db"
    app = create_app({"db_path": str(path)})
    with app.test_client() as client:
        yield client, path


def dashboard_scan(client, scan_type: str = "full") -> None:
    assert client.post("/api/scan/start", json={
        "network_range": "10.0.0.0/24", "confirmed_range": "10.0.0.0/24",
        "scan_type": scan_type}).status_code == 200
    deadline = time.time() + 15
    while client.get("/api/scan/status").get_json()["running"]:
        assert time.time() < deadline
        time.sleep(0.02)


def test_a_dashboard_scan_error_is_not_low(monkeypatch, dashboard, network):
    client, _ = dashboard
    fail_for_one_device(monkeypatch, VulnerabilityChecker, "check")
    dashboard_scan(client)

    device = client.get(f"/api/devices/{BAD}").get_json()
    assert device["risk_level"] == "not_assessed"
    assert "bad key exchange" in device["not_assessed_reason"]
    assert [p["port"] for p in device["ports"]] == [8000]   # still kept
    summary = client.get("/api/risk-summary").get_json()
    assert (summary["low"], summary["not_assessed"]) == (2, 1)
    page = client.get(f"/device/{BAD}").get_data(as_text=True)
    assert "Not assessed" in page and "bad key exchange" in page
    assert "found no problems" not in page
    index = client.get("/").get_data(as_text=True)
    assert "1 device was not assessed" in index
    assert "Nothing needs urgent attention." not in index


def test_a_dashboard_discovery_is_not_low(dashboard, network):
    client, _ = dashboard
    dashboard_scan(client, "discovery")
    devices = client.get("/api/devices").get_json()["devices"]
    assert {d["risk_level"] for d in devices} == {"not_assessed"}


def test_the_device_page_has_the_password_check_line(dashboard, network):
    client, _ = dashboard
    dashboard_scan(client)
    page = client.get(f"/device/{IPS[0]}").get_data(as_text=True)
    assert "Password check" in page and "skipped (turned off in Settings)" in page


def test_a_missing_rating_is_never_low():
    text = presentation.report([{"risk_level": None}], [])
    assert "Nothing needs urgent attention." not in text["headline"]
    macros = Path(presentation.__file__).parents[1] / "frontend/templates/_macros.html"
    assert "default('low'" not in macros.read_text(encoding="utf-8")


def test_a_database_from_v0_1_0_still_opens(dashboard, network):
    client, path = dashboard
    old = sqlite3.connect(path)
    schema = DatabaseManager.SQLITE_SCHEMA.replace("'not_assessed'", "'low'")
    for column in ("not_assessed_reason", "password_check", "cve_check"):
        schema = "\n".join(line for line in schema.splitlines() if column not in line)
    old.executescript(schema)
    old.close()
    assert client.get("/").status_code == 200
    dashboard_scan(client)
    assert client.get("/api/devices").get_json()["count"] == 3


# --- Found in review -------------------------------------------------------------------

@pytest.mark.parametrize("message", [
    "Authentication timeout.",
    "Authentication failed: transport shut down or saw EOF"])
def test_ssh_that_never_answers_did_not_refuse(monkeypatch, message):
    # paramiko raises the same class for these as for a wrong password.
    logins = install(monkeypatch, ssh=lambda u, p: paramiko.AuthenticationException(
        message))
    report = check(22)
    assert logins.total == 3
    assert report.credential_checks[0].status == "failed"
    assert report.risk_level == "not_assessed"


@pytest.mark.parametrize("result, level", [
    (ProbeResult.CLOSED, "not_assessed"), (ProbeResult.REFUSED, "low")])
def test_a_device_that_answers_on_no_port_is_not_assessed(result, level):
    # E.g. known from the ARP table only, or switched off since the sweep.
    scan = PortScanner(probe=lambda ip, port, t: result).scan_device(IPS[0])
    report = VulnerabilityChecker().check(DiscoveredDevice(IPS[0], state="up"), scan)
    assert report.risk_level == level


@pytest.mark.parametrize("status", [400, 403, 500, 503])
def test_a_web_server_that_only_returns_errors_is_not_low(monkeypatch, status):
    install(monkeypatch, http_open_status=status)
    report = check(80)
    assert report.credential_checks[0].status == "failed"
    assert report.risk_level == "not_assessed"


def test_last_login_is_not_a_refusal(monkeypatch):
    install(monkeypatch, telnet=lambda u, p: (u, p) == ("admin", "admin"),
            telnet_welcome=b"\r\nLast login: Thu Dec 24 from 10.0.0.2\r\n# ")
    report = check(23)
    assert "default_credentials" in [v.vuln_type for v in report.vulnerabilities]


def test_a_name_that_cannot_be_encoded_does_not_end_the_scan(monkeypatch):
    def broken(*_a, **_kw):
        raise UnicodeError("label empty or too long")

    monkeypatch.setattr("socket.create_connection", broken)
    monkeypatch.setattr("socket.gethostbyaddr", broken)
    assert NetworkDiscovery().scan_device("router..local").state == "down"
    assert NetworkDiscovery()._resolve_hostname("10.0.0.1") == ""


@pytest.mark.parametrize("ports", [",", "0", "abc", "80,99999", "22 80"])
def test_bad_custom_ports_are_not_saved(dashboard, ports):
    client, _ = dashboard
    response = client.post("/api/settings", json={"custom_ports": ports})
    assert response.status_code == 400
    assert "port" in response.get_json()["error"].lower()
    assert client.get("/api/settings").get_json()["custom_ports"] == ""


@pytest.mark.parametrize("saved, used", [
    (",", None), ("0", None), ("22, 80,", [22, 80]), ("", None)])
def test_custom_ports_saved_earlier_never_mean_no_ports(
        monkeypatch, dashboard, network, tmp_path, saved, used):
    client, _ = dashboard
    (tmp_path / "config.json").write_text(json.dumps({"custom_ports": saved}))
    seen = []
    monkeypatch.setattr(PortScanner, "scan_device",
                        lambda self, ip, ports=None: seen.append(ports) or scan_of(ip))
    dashboard_scan(client)
    assert seen == [used] * 3


def page_text(client, url: str) -> str:
    return " ".join(client.get(url).get_data(as_text=True).split())


def test_untried_passwords_are_named_even_without_a_login_port(dashboard, network):
    client, _ = dashboard          # port 8000 only, no passwords by default
    dashboard_scan(client)
    front = page_text(client, "/")
    assert "passwords were not tested" in front
    assert "known CVEs were not looked up" not in front
    page = page_text(client, f"/device/{IPS[0]}")
    assert "found no problems" not in page
    assert "Not checked" in page
    assert "Password check.</strong> skipped (turned off in Settings)" in page


def test_a_command_line_dry_run_is_still_named_on_the_dashboard(
        monkeypatch, capsys, tmp_path, network, dashboard):
    client, db_path = dashboard
    run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check", "--dry-run",
            "--save-db", "--db-path", str(db_path))
    assert ("This was a dry run, so passwords were not tested and known CVEs "
            "were not looked up.") in page_text(client, "/")
    assert "skipped (dry run)" in page_text(client, f"/device/{IPS[0]}")


def test_a_cve_check_turned_off_is_named(monkeypatch, dashboard, network):
    client, _ = dashboard
    client.post("/api/settings", json={"try_passwords": True, "enable_cve_lookup": False})
    dashboard_scan(client)
    front = page_text(client, "/")
    assert "known CVEs were not looked up" in front
    assert "passwords were not tested" not in front
    page = page_text(client, f"/device/{IPS[0]}")
    assert "found no problems" not in page and "turned off in Settings" in page


def test_unidentified_and_untested_services_are_named(monkeypatch, dashboard, network):
    client, _ = dashboard
    install_sleep = time.sleep
    install(monkeypatch)
    monkeypatch.setattr("time.sleep", lambda s: install_sleep(min(s, 0.02)))
    monkeypatch.setattr(PortScanner, "scan_device",
                        lambda self, ip, ports=None: scan_of(ip, 22, 8443))
    client.post("/api/settings", json={"try_passwords": True})
    dashboard_scan(client)
    page = page_text(client, f"/device/{IPS[0]}")
    assert "found no problems" not in page
    assert "2 open port(s) not identified, so NOT checked" in page
    assert "HTTP port 8443: NOT tested" in page
    assert "Some checks did not run on 3 devices" in page_text(client, "/")


@pytest.mark.parametrize("path", ["/api/devices", f"/device/{BAD}", "/api/risk-summary"])
def test_old_low_ratings_are_not_trusted(dashboard, path):
    client, db_path = dashboard
    schema = DatabaseManager.SQLITE_SCHEMA.replace("'not_assessed'", "'low'")
    for column in ("not_assessed_reason", "password_check", "cve_check"):
        schema = "\n".join(line for line in schema.splitlines() if column not in line)
    old = sqlite3.connect(db_path)
    old.executescript(schema)
    old.execute("INSERT INTO scans (network_range, scan_type) VALUES ('x', 'discovery')")
    old.execute("INSERT INTO devices (scan_id, ip_address) VALUES (1, ?)", (BAD,))
    old.execute("INSERT INTO devices (scan_id, ip_address, risk_score) "
                "VALUES (1, '10.0.0.8', 15)")
    old.execute("INSERT INTO devices (scan_id, ip_address, risk_score, risk_level) "
                "VALUES (1, '10.0.0.9', 76, 'critical')")
    old.commit()
    old.close()
    assert client.get(path).status_code == 200          # migrates, on any page
    levels = {d["ip_address"]: d["risk_level"]
              for d in client.get("/api/devices").get_json()["devices"]}
    assert levels == {BAD: "not_assessed", "10.0.0.8": "not_assessed",
                      "10.0.0.9": "critical"}
    assert "older version" in page_text(client, f"/device/{BAD}")


def test_a_full_cli_scan_is_not_called_discovery(
        monkeypatch, capsys, tmp_path, network, dashboard):
    client, db_path = dashboard
    run_cli(monkeypatch, capsys, tmp_path, "-p", "--vuln-check", "--no-cve-lookup",
            "--save-db", "--db-path", str(db_path))
    page = page_text(client, "/")
    assert "not been checked for problems" not in page
    assert "skipped (--no-cve-lookup)" in page_text(client, f"/device/{IPS[0]}")


@pytest.mark.parametrize("depth", ["quick", "full"])
def test_both_missing_checks_are_named(dashboard, network, depth):
    client, _ = dashboard
    client.post("/api/settings", json={"enable_cve_lookup": False})
    dashboard_scan(client, depth)
    text = page_text(client, "/")
    assert "passwords were not tested" in text
    assert "known CVEs were not looked up" in text


def test_a_check_turned_off_does_not_hide_other_gaps():
    device = {"risk_level": "medium", "vulnerabilities": [
        {"vuln_type": "check_failed", "severity": "info", "details": "x broke"}],
        "cve_check": "CVE check: skipped (turned off in Settings)"}
    notes = " ".join(presentation.report([device], [])["notes"])
    assert "turned off in Settings" in notes
    assert "Some checks did not run on 1 device" in notes


def test_a_silent_device_is_not_said_to_have_no_open_ports():
    scan = PortScanner(probe=lambda *_a: ProbeResult.CLOSED).scan_device(IPS[0])
    device = DiscoveredDevice(IPS[0], state="up")
    report = VulnerabilityChecker().check(device, scan)
    line = cve_check_line(
        DeviceScanResult(device, scan, vulnerability_report=report), "on")
    assert "did not answer" in report.password_check and "did not answer" in line


def test_passwords_turned_off_are_named_even_if_no_device_answered():
    scan = PortScanner(probe=lambda *_a: ProbeResult.CLOSED).scan_device(IPS[0])
    report = VulnerabilityChecker(
        test_credentials=False, why_no_credentials="turned off in Settings"
    ).check(DiscoveredDevice(IPS[0], state="up"), scan)
    assert report.risk_level == "not_assessed"
    assert report.password_check == "Password check: skipped (turned off in Settings)"


def test_a_failed_password_check_is_listed_once(monkeypatch):
    install(monkeypatch, http=lambda u, p: True)
    report = check(80)
    gaps = presentation.not_checked({
        "password_check": report.password_check,
        "vulnerabilities": [{"vuln_type": v.vuln_type, "severity": "info",
                             "port": v.port, "details": v.details}
                            for v in report.vulnerabilities]})
    assert len(gaps) == 1


def test_a_cve_check_skipped_on_the_command_line_is_named():
    device = {"risk_level": "low", "vulnerabilities": [],
              "cve_check": "CVE check: skipped (--no-cve-lookup)"}
    notes = " ".join(presentation.report([device], [])["notes"])
    assert "known CVEs were not looked up" in notes
