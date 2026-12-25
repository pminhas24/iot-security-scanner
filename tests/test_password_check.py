"""
Which passwords are tried, and when an answer counts (#39, #42).

- D2: admin/admin, root/root and pi/raspberry, with one cap on failed logins
  for the whole device.
- A service that accepts a made-up login has told us nothing, so it is never
  reported as having a default password.
- D5: Telnet is never downgraded.
"""

import re
import socket

import paramiko
import pytest

from login_fakes import install
from scanner.models import (
    DeviceFingerprint, DeviceType, PortInfo, PortScanResult, Severity,
    VulnerabilityReport,
)
from scanner.network_discovery import DiscoveredDevice
from scanner.port_scanner import PortScanner
from scanner.vulnerability_checker import VulnerabilityChecker

IP = "192.168.1.9"
PAIRS = [("admin", "admin"), ("root", "root"), ("pi", "raspberry")]
ALL_PORTS = (22, 23, 80, 8080, 8443)
NAMES = {22: "ssh", 23: "telnet"}


def check(*ports: int, device_type: str = "unknown",
          **options: object) -> VulnerabilityReport:
    scanner = PortScanner()
    infos = [scanner._classify_port(p, NAMES.get(p, "http"), "", "") for p in ports]
    return VulnerabilityChecker(**options).check(
        DiscoveredDevice(ip_address=IP),
        PortScanResult(IP, open_ports=infos,
                       dangerous_ports=[i for i in infos if i.is_dangerous]),
        DeviceFingerprint(ip_address=IP, device_type=device_type,
                          classification_confidence=0.9))


def found(report: VulnerabilityReport) -> list:
    return [v for v in report.vulnerabilities if v.vuln_type == "default_credentials"]


def real_pairs(logins: list) -> list:
    return [pair for pair in logins if pair in PAIRS]


# --- D2: what is tried ------------------------------------------------------

def test_the_three_pairs_are_tried_in_order_on_ssh(monkeypatch):
    logins = install(monkeypatch)
    check(22)
    assert logins.ssh == PAIRS


@pytest.mark.parametrize("ports", [ALL_PORTS, (23, 80), (80, 8080, 8443), (22, 80)])
def test_failed_logins_are_capped_for_the_whole_device(monkeypatch, ports):
    logins = install(monkeypatch)
    check(*ports)
    assert logins.total == 3


def test_the_device_cap_holds_when_the_same_device_is_checked_twice(monkeypatch):
    logins = install(monkeypatch)
    checker = VulnerabilityChecker()
    scan = PortScanResult(IP, open_ports=[PortInfo(port=22, service="ssh")])
    for _ in range(2):
        checker.check(DiscoveredDevice(ip_address=IP), scan)
    assert logins.total == 3


def test_each_device_has_its_own_cap(monkeypatch):
    logins = install(monkeypatch)
    checker = VulnerabilityChecker()
    for ip in ("192.168.1.9", "192.168.1.10"):
        checker.check(DiscoveredDevice(ip_address=ip), PortScanResult(
            ip, open_ports=[PortInfo(port=22, service="ssh")]))
    assert logins.ssh == PAIRS * 2


def test_the_cap_is_never_loosened():
    assert VulnerabilityChecker().max_failed_logins <= 3


# --- #42: a made-up login first ---------------------------------------------

@pytest.mark.parametrize("port, service", [(23, "telnet"), (80, "http")])
def test_a_made_up_login_is_sent_first(monkeypatch, port, service):
    logins = install(monkeypatch)
    check(port)
    sent = getattr(logins, service)
    assert sent[0] not in PAIRS and sent[0][0] not in ("admin", "root", "pi")
    assert sent[1:] == PAIRS[:2]


@pytest.mark.parametrize("port, service", [
    (22, "ssh"), (23, "telnet"), (80, "http")])
def test_a_service_that_accepts_anything_is_not_a_finding(
        monkeypatch, port, service):
    logins = install(monkeypatch, **{service: lambda u, p: True})
    report = check(port)
    assert found(report) == []
    notes = [v for v in report.vulnerabilities
             if v.vuln_type == "default_credentials_inconclusive"]
    assert len(notes) == 1 and notes[0].severity == Severity.INFO
    assert logins.total <= 2


@pytest.mark.parametrize("prompt", [b"\r\n> ", b"\r\nWelcome!\r\n", b"\r\n# "])
def test_telnet_prompts_after_a_wrong_password_are_not_success(monkeypatch, prompt):
    # The original bug: ">", "#" and "welcome" were read as "logged in".
    install(monkeypatch, telnet_refusal=prompt)
    assert found(check(23)) == []


@pytest.mark.parametrize("port, service", [(23, "telnet"), (80, "http")])
def test_a_lockout_page_that_looks_like_success_is_not_a_finding(
        monkeypatch, port, service):
    # Refuses two logins, then answers 200 / a prompt to everything.
    seen = []

    def locks_after_two(_user: str, _password: str) -> bool:
        seen.append(1)
        return len(seen) > 2

    install(monkeypatch, **{service: locks_after_two})
    assert found(check(port)) == []


@pytest.mark.parametrize("port, service, pair", [
    (22, "ssh", PAIRS[2]), (23, "telnet", PAIRS[1]), (80, "http", PAIRS[1])])
def test_a_real_default_password_is_still_found(monkeypatch, port, service, pair):
    logins = install(monkeypatch, **{service: lambda u, p: (u, p) == pair})
    report = check(port)
    assert ["/".join(pair) in v.details for v in found(report)] == [True]
    assert report.risk_level in ("high", "critical")
    failed = [p for p in getattr(logins, service) if p != pair]
    assert len(failed) <= 3


# --- When to stop -----------------------------------------------------------

@pytest.mark.parametrize("status", [403, 423, 429])
def test_a_web_server_that_locks_or_throttles_is_left_alone(monkeypatch, status):
    logins = install(monkeypatch, http=lambda u, p: status)
    report = check(80)
    assert len(logins.http) == 1
    assert found(report) == []


@pytest.mark.parametrize("status", [423, 429])
def test_no_login_is_tried_on_a_web_server_already_throttling(monkeypatch, status):
    logins = install(monkeypatch, http_open_status=status)
    check(80)
    assert logins.http == [] and logins.connections == 1


def test_ssh_that_only_takes_keys_is_asked_once(monkeypatch):
    error = paramiko.BadAuthenticationType("keys only", ["publickey"])
    logins = install(monkeypatch, ssh=lambda u, p: error)
    report = check(22)
    assert len(logins.ssh) == 1
    assert report.credential_checks[0].status == "not_offered"


def test_a_web_login_that_is_not_basic_auth_is_not_tried(monkeypatch):
    logins = install(monkeypatch, http_headers={"WWW-Authenticate": 'Digest realm="x"'})
    report = check(80)
    assert logins.http == []
    assert report.credential_checks[0].status == "failed"


# --- What the report records -------------------------------------------------

def test_each_service_records_what_was_tried(monkeypatch):
    install(monkeypatch)
    report = check(22, 80)
    assert [(c.service, c.port, c.status, c.pairs_tried)
            for c in report.credential_checks] == [
        ("SSH", 22, "tested", 3), ("HTTP", 80, "not_tested", 0)]
    assert "limit" in report.credential_checks[1].reason


# --- Dry run ----------------------------------------------------------------

@pytest.mark.parametrize("ports", [(22,), (23,), (80,), (22, 80), (23, 80), ALL_PORTS])
def test_the_dry_run_states_the_real_number_of_pairs(monkeypatch, ports):
    logins = install(monkeypatch)
    planned = [v.details for v in check(*ports, dry_run=True).vulnerabilities
               if v.vuln_type == "default_credentials_check"]
    assert logins.connections == 0
    promised = [int(re.search(r"Would test (\d+)", text).group(1)) for text in planned]

    check(*ports)

    assert len(planned) == len(ports)
    assert sum(promised) == len(real_pairs(logins.ssh + logins.telnet + logins.http))


# --- D5 -----------------------------------------------------------------------

@pytest.mark.parametrize("device_type", [t.value for t in DeviceType])
def test_telnet_is_never_downgraded(monkeypatch, device_type):
    install(monkeypatch)
    report = check(23, device_type=device_type)
    severities = {v.vuln_type: v.severity for v in report.vulnerabilities}
    assert severities["dangerous_port"] == Severity.CRITICAL
    assert severities["insecure_protocol"] == Severity.HIGH
    assert "downgraded" not in "".join(v.details for v in report.vulnerabilities)


def test_other_expected_ports_are_still_downgraded(monkeypatch):
    install(monkeypatch)
    report = check(80, device_type="router")
    assert [v.severity for v in report.vulnerabilities
            if v.vuln_type == "dangerous_port"] == [Severity.LOW]


@pytest.mark.parametrize("port", [22, 23, 80])
def test_each_service_keeps_its_own_lockout_limit(monkeypatch, port):
    # Not only the device cap, which would otherwise hide its removal.
    logins = install(monkeypatch)
    check(port, credentials=[(f"u{n}", "x") for n in range(9)],
          max_attempts=9, max_failed_logins=99)
    assert logins.total == 3


# --- Found in review ----------------------------------------------------------

@pytest.mark.parametrize("service, port, last", [
    ("http", 80, 429), ("http", 80, 423), ("http", 80, 403), ("http", 80, 500),
    ("telnet", 23, ConnectionResetError())])
def test_only_a_refused_wrong_password_confirms_a_finding(
        monkeypatch, service, port, last):
    # A lockout page (200) for the first real pair, then no clear answer.
    answers = iter([False, True, last])
    install(monkeypatch, **{service: lambda u, p: next(answers)})
    report = check(port)
    assert found(report) == []
    assert report.credential_checks[0].status == "inconclusive"


@pytest.mark.parametrize("service, port", [("http", 80), ("telnet", 23)])
def test_a_lockout_of_one_account_is_not_a_finding(monkeypatch, service, port):
    # "admin" is locked and gets a normal-looking page whatever the password.
    install(monkeypatch, **{service: lambda u, p: u == "admin"})
    assert found(check(port)) == []


def test_an_ssh_login_stands_if_the_device_then_stops_answering(monkeypatch):
    # SSH says outright that a login worked, so there is nothing to doubt.
    answers = iter([True, OSError("connection refused")])
    install(monkeypatch, ssh=lambda u, p: next(answers))
    assert len(found(check(22))) == 1


@pytest.mark.parametrize("fakes", [
    {"ssh": lambda u, p: OSError("timed out")},
    {"telnet": lambda u, p: socket.timeout()},
    {"telnet_refusal": b""},
    {"http": lambda u, p: 500},
])
def test_a_login_without_an_answer_counts_as_failed(monkeypatch, fakes):
    logins = install(monkeypatch, **fakes)
    port = {"ssh": 22, "http": 80}.get(next(iter(fakes)), 23)
    many = {"credentials": [(f"u{n}", "x") for n in range(9)], "max_attempts": 9}
    check(port, max_failed_logins=99, **many)
    assert logins.total == 3
    logins = install(monkeypatch, **fakes)
    check(port, lockout_threshold=99, **many)
    assert logins.total == 3


def test_the_dry_run_says_what_its_numbers_assume(monkeypatch):
    install(monkeypatch)
    text = " ".join(v.details for v in check(22, dry_run=True).vulnerabilities)
    assert "if every login is refused" in text


def test_the_log_shows_that_an_ssh_login_was_tried(monkeypatch, caplog):
    # docs/SMOKE_TEST.md step 4.4 uses this line as proof the library loaded.
    install(monkeypatch)
    with caplog.at_level("DEBUG"):
        check(22)
    assert "SSH: trying" in caplog.text and "SSH: auth failed" in caplog.text
    assert "raspberry" not in caplog.text


def test_telnet_on_another_port_is_not_downgraded_either():
    port = PortInfo(port=8080, service="telnet", is_dangerous=True,
                    danger_reason="Telnet", severity=Severity.CRITICAL)
    finding, = VulnerabilityChecker()._flag_dangerous_ports(
        PortScanResult(IP, open_ports=[port], dangerous_ports=[port]),
        DeviceFingerprint(ip_address=IP, device_type="router",
                          classification_confidence=0.9))
    assert finding.severity == Severity.CRITICAL
