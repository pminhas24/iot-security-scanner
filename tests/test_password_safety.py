"""
The password check's safety limits, tested so that removing one fails (#47).

An independent review found that the suite still passed with the lockout and
attempt caps removed, with Telnet always counted as a success, with the
Telnet and HTTP dry-run branches broken, and with every device typed
"printer". Each test names the change it guards against.
"""

import pytest

from login_fakes import install
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import PortInfo, PortScanResult, VulnerabilityReport
from scanner.network_discovery import DiscoveredDevice
from scanner.vulnerability_checker import VulnerabilityChecker

IP = "192.168.1.9"
SERVICES = {22: "ssh", 23: "telnet", 80: "http"}
MANY = [(f"user{n}", "x") for n in range(20)]


def check(*ports: int, **options: object) -> VulnerabilityReport:
    open_ports = [PortInfo(port=p, service=SERVICES.get(p, "http")) for p in ports]
    return VulnerabilityChecker(**options).check(
        DiscoveredDevice(ip_address=IP), PortScanResult(IP, open_ports=open_ports))


def kinds(report: VulnerabilityReport) -> list[str]:
    return [v.vuln_type for v in report.vulnerabilities]


def test_the_default_limits_are_never_loosened():
    checker = VulnerabilityChecker()
    assert checker.max_attempts <= 5
    assert checker.lockout_threshold <= 3
    assert checker.attempt_delay >= 2.0
    assert checker.connection_timeout <= 5


@pytest.mark.parametrize("port", [22, 23, 80, 8080, 8443])
def test_lockout_threshold_stops_a_service(monkeypatch, port):
    logins = install(monkeypatch)
    check(port, credentials=MANY, max_attempts=20)
    assert 1 <= logins.total <= 3


@pytest.mark.parametrize("port", [22, 23, 80])
def test_attempt_cap_stops_a_service(monkeypatch, port):
    logins = install(monkeypatch)
    check(port, credentials=MANY, max_attempts=2, lockout_threshold=20)
    assert 1 <= logins.total <= 2


@pytest.mark.parametrize("port", [22, 23, 80])
def test_there_is_a_pause_between_attempts(monkeypatch, port):
    logins = install(monkeypatch)
    check(port, credentials=MANY)
    pauses = [s for s in logins.sleeps if s >= 2.0]
    assert logins.total > 1 and len(pauses) >= logins.total - 1


@pytest.mark.parametrize("port", [22, 23, 80])
def test_refused_logins_are_never_a_finding(monkeypatch, port):
    install(monkeypatch)
    assert "default_credentials" not in kinds(check(port))


@pytest.mark.parametrize("port", [22, 23, 80])
def test_an_accepted_default_password_is_a_critical_finding(monkeypatch, port):
    install(monkeypatch, **{SERVICES[port]: lambda u, p: (u, p) == ("admin", "admin")})
    report = check(port)
    found = [v for v in report.vulnerabilities if v.vuln_type == "default_credentials"]
    assert [v.severity.value for v in found] == ["critical"]
    assert "admin/admin" in found[0].details


@pytest.mark.parametrize("port, service", [(22, "SSH"), (23, "Telnet"), (80, "HTTP")])
def test_a_dry_run_reports_the_test_and_connects_to_nothing(
        monkeypatch, port, service):
    logins = install(monkeypatch)
    report = check(port, dry_run=True)
    planned = [v for v in report.vulnerabilities
               if v.vuln_type == "default_credentials_check"]
    assert len(planned) == 1
    assert "[DRY RUN] Would test" in planned[0].details
    assert service in planned[0].details
    assert logins.connections == 0


@pytest.mark.parametrize("hostname, ports, device_type", [
    ("front-door-camera", [80], "camera"),
    ("office-printer", [80], "printer"),
    ("", [554], "camera"),
    ("", [12345], "unknown"),
])
def test_devices_are_told_apart(hostname, ports, device_type):
    scan = PortScanResult(IP, open_ports=[
        PortInfo(port=p, service="rtsp" if p == 554 else "unknown") for p in ports])
    fingerprinter = DeviceFingerprinter()
    fingerprinter._probe_http_headers = lambda *_a, **_kw: {}
    result = fingerprinter.fingerprint(
        DiscoveredDevice(ip_address=IP, hostname=hostname), scan)
    assert result.device_type == device_type
