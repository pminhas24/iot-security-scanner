"""
What a device is taken for, what the command line prints, and what is kept
of a scan that is stopped early (#53, #54). Fakes only: no network.
"""

import io
import json
import logging
import sys

import pytest

import cli
from api.app import create_app
from database.db_manager import DatabaseManager
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import (
    DeviceFingerprint, DeviceScanResult, PortInfo, PortScanResult, Severity,
    VulnerabilityReport,
)
from scanner.network_discovery import (
    DiscoveredDevice, NetworkDiscovery, setup_logging,
)
from scanner.port_scanner import PortScanner
from scanner.vulnerability_checker import VulnerabilityChecker

IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


# --- #53: downgrading a port ----------------------------------------------------

@pytest.mark.parametrize("confidence, severity", [
    (0.0, Severity.HIGH), (0.6, Severity.HIGH), (0.69, Severity.HIGH),
    (0.7, Severity.MEDIUM), (0.95, Severity.MEDIUM),
])
def test_a_port_is_only_played_down_on_a_confident_guess(confidence, severity):
    port = PortInfo(port=554, service="rtsp", is_dangerous=True,
                    danger_reason="Video stream", severity=Severity.HIGH)
    finding, = VulnerabilityChecker()._flag_dangerous_ports(
        PortScanResult("10.0.0.1", open_ports=[port], dangerous_ports=[port]),
        DeviceFingerprint("10.0.0.1", device_type="camera",
                          classification_confidence=confidence))
    assert finding.severity == severity
    assert ("camera" in finding.details) == (confidence >= 0.7)


# --- #53: names -------------------------------------------------------------------

@pytest.mark.parametrize("hostname, kind", [
    ("cameron-laptop", "computer"), ("cameron", "unknown"), ("camille-pc", "unknown"),
    ("github-runner", "unknown"), ("jonas-pc", "unknown"), ("naspers", "unknown"),
    ("spring-server", "unknown"), ("echology", "unknown"), ("covenant", "unknown"),
    ("laptop-ap3x", "computer"), ("cambridge", "unknown"),
    # Names real devices have, also with a number or separator attached.
    ("cam", "camera"), ("CAM1", "camera"), ("front-cam", "camera"),
    ("front_cam_2", "camera"), ("ipcam-front-door", "camera"), ("NVR01", "camera"),
    ("camera.lan", "camera"), ("webcam", "camera"), ("HIKVISION-DS2", "camera"),
    ("router.home", "router"), ("ap2", "router"), ("tplink", "router"),
    ("HP3C52A1", "printer"), ("HP3C52A1B2C3D4", "printer"), ("EPSON1A2B3C", "printer"),
    ("Johns-iPhone", "phone"), ("Galaxy-S23", "phone"), ("DESKTOP-7GH2K", "computer"),
    ("MacBookPro", "computer"), ("raspberrypi", "computer"), ("SonosZP", "smart_speaker"),
    ("nas", "network_storage"), ("DiskStation", "network_storage"),
    ("LivingRoomCam", "camera"), ("WyzeCamV3", "camera"), ("IPCamera", "camera"),
    ("GoogleHomeMini", "smart_speaker"), ("HomePodMini", "smart_speaker"),
    ("ChromecastUltra", "media_player"), ("SynologyNAS", "network_storage"),
    ("SmartThingsHub", "smart_home_hub"), ("hubv3-3041", "smart_home_hub"),
    ("GalaxyS23", "phone"), ("HPLaserJet400", "printer"), ("EPSONET2750", "printer"),
    ("CameronLaptop", "computer"), ("NasserPC", "unknown"),
    # What routers call themselves.
    ("www.routerlogin.net", "router"), ("tplinkwifi.net", "router"),
    ("tplinkrepeater.net", "router"), ("linksyssmartwifi.com", "router"),
    ("asusrouter.com", "router"), ("dlinkrouter.local", "router"),
    ("myrouter.local", "router"),
    ("Roku3", "media_player"), ("hue-bridge", "smart_home_hub"),
])
def test_names_are_matched_as_whole_words(hostname, kind):
    found = DeviceFingerprinter().fingerprint(DiscoveredDevice("10.0.0.1", hostname=hostname))
    assert found.device_type == kind


# --- #54: output -------------------------------------------------------------------

EVIL = "cam\x1b[2J\x1b]0;owned\x07\r\nRisk Score: 0/100 (LOW)\x9b1m\u202eabc"


def evil_result() -> DeviceScanResult:
    port = PortInfo(port=80, service="http", product=EVIL, version=EVIL, distro=EVIL)
    return DeviceScanResult(
        DiscoveredDevice("10.0.0.1", hostname=EVIL, vendor=EVIL),
        port_scan=PortScanResult("10.0.0.1", open_ports=[port]),
        fingerprint=DeviceFingerprint("10.0.0.1", manufacturer=EVIL, model=EVIL),
        vulnerability_report=VulnerabilityReport("10.0.0.1", password_check=EVIL),
        errors=[EVIL])


def test_control_characters_from_a_device_are_not_printed(capsys):
    cli._print_results([evil_result()], cve_status="on")
    out = capsys.readouterr().out
    assert not [c for c in out if c != "\n" and not c.isprintable()]
    assert not any(line.startswith("Risk Score: 0/100") for line in out.splitlines())
    assert "cam" in out


def test_nor_are_they_logged(capsys, monkeypatch):
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    setup_logging()
    logging.getLogger("scanner").warning("port scan failed: %s", EVIL)
    line = capsys.readouterr().err
    assert line.count("\n") == 1 and "\x1b" not in line and "\u202e" not in line


@pytest.mark.parametrize("encoding", ["ascii", "cp437", "cp1252", "cp932", "utf-8"])
@pytest.mark.parametrize("args", [["-r", "10.0.0.0/30"], ["--help"]])
def test_output_works_on_every_console(monkeypatch, encoding, args):
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [
        DiscoveredDevice("10.0.0.1", hostname="K\u00fcche-\u5bb6-\U0001f600")])
    screen = io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")
    monkeypatch.setattr(sys, "stdout", screen)
    monkeypatch.setattr(sys, "argv", ["iot-scanner", *args])
    try:
        cli.main()
    except SystemExit as stopped:
        assert not stopped.code
    screen.flush()
    assert b"10.0.0." in screen.buffer.getvalue() or args == ["--help"]


def test_a_quick_scan_prints_its_open_ports_without_p(monkeypatch, capsys):
    device = DiscoveredDevice("10.0.0.1", open_ports=[
        {"port": 23, "service": "telnet", "product": "", "version": ""},
        {"port": 443, "service": "https", "product": "", "version": ""}])
    monkeypatch.setattr(NetworkDiscovery, "quick_scan", lambda *_a, **_kw: [device])
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-q", "-r", "10.0.0.0/30"])
    cli.main()
    out = capsys.readouterr().out
    telnet, = [line for line in out.splitlines() if "23/tcp" in line]
    https, = [line for line in out.splitlines() if "443/tcp" in line]
    assert "telnet" in telnet and "[DANGEROUS]" in telnet
    assert "https" in https and "[DANGEROUS]" not in https


# --- Ctrl+C --------------------------------------------------------------------------

@pytest.fixture
def scan(monkeypatch, tmp_path, capsys):
    """Runs a scan of three devices that is stopped at (step, address)."""
    def run(step: str, stop_at: str, *args: str):
        def reach(name: str, ip: str) -> None:
            if (name, ip) == (step, stop_at):
                raise KeyboardInterrupt

        def alive(self, ip: str) -> bool:
            reach("sweep", ip)
            return ip in IPS

        def scan_device(self, ip, ports=None):
            reach("ports", ip)
            return PortScanResult(ip, open_ports=[PortInfo(port=8000)])

        def check(self, device, **_kw):
            reach("check", device.ip_address)
            return VulnerabilityReport(device.ip_address, risk_level="low")

        monkeypatch.setattr(NetworkDiscovery, "_is_host_alive", alive)
        monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda *_a: "")
        monkeypatch.setattr(NetworkDiscovery, "_neighbours", lambda self: {})
        monkeypatch.setattr(PortScanner, "scan_device", scan_device)
        monkeypatch.setattr(VulnerabilityChecker, "check", check)
        out, db = tmp_path / "out.json", tmp_path / "scan.db"
        monkeypatch.setattr(sys, "argv", [
            "iot-scanner", "-r", "10.0.0.0/29", "-o", str(out), "--save-db",
            "--db-path", str(db), "--no-cve-lookup", *args])
        with pytest.raises(SystemExit) as stopped:
            cli.main()
        data = json.loads(out.read_text()) if out.exists() else None
        return stopped.value.code, capsys.readouterr().out, data, str(db)
    return run


@pytest.mark.parametrize("step, stop_at, found, checked", [
    ("sweep", "10.0.0.4", 3, 0),
    ("ports", "10.0.0.2", 3, 0),
    ("check", "10.0.0.2", 3, 1),
])
def test_ctrl_c_keeps_and_saves_what_was_found(scan, step, stop_at, found, checked):
    code, out, data, path = scan(step, stop_at, "-p", "--vuln-check")
    assert code == 130
    assert "INCOMPLETE" in out and "Scan completed" not in out
    assert len(data) == found and all(d["scan_incomplete"] is True for d in data)
    levels = [d["risk_level"] for d in data]
    assert levels == ["low"] * checked + ["not_assessed"] * (found - checked)
    assert "stopped" in data[-1]["not_assessed_reason"]
    with DatabaseManager(db_path=path) as db:
        saved, = db.get_scan_history()
        assert (saved["status"], saved["devices_found"]) == ("incomplete", found)
        assert "stopped" in db.get_device_by_ip(IPS[2])["not_assessed_reason"]


def test_ctrl_c_before_any_device_is_found_saves_nothing(scan):
    code, out, data, path = scan("sweep", "10.0.0.1")
    assert code == 130 and data is None
    assert "nothing was saved" in out.lower()


def test_ctrl_c_while_saving_ends_quietly(scan, monkeypatch):
    def stop(*_args, **_kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_save_json", stop)
    code, out, _data, _path = scan("sweep", "10.0.0.4")
    assert code == 130 and "Traceback" not in out


def test_a_complete_scan_is_not_marked(monkeypatch, tmp_path):
    out = tmp_path / "out.json"
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: [DiscoveredDevice("10.0.0.1")])
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-r", "10.0.0.0/30", "-o", str(out)])
    cli.main()
    assert "scan_incomplete" not in json.loads(out.read_text())[0]


# --- An incomplete scan on the dashboard ------------------------------------------------

def rated(ip: str, level: str = "") -> DeviceScanResult:
    device = DeviceScanResult(DiscoveredDevice(ip))
    if level:
        device.vulnerability_report = VulnerabilityReport(ip, risk_level=level)
    return device


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    path = str(tmp_path / "d.db")
    with DatabaseManager(db_path=path) as db:
        db.initialize_schema()
        yield db, create_app({"db_path": path}).test_client()


def text_of(client, url: str) -> str:
    return " ".join(client.get(url).get_data(as_text=True).split())


def test_the_last_complete_scan_stays_and_the_stopped_one_is_named(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated(IPS[0], "low"), rated(IPS[1], "low")])
    db.save_scan("x", "full", [rated(IPS[0], "critical"), rated(IPS[1])], incomplete=True)
    page = text_of(client, "/")
    assert "stopped before it finished" in page
    assert f"/device/{IPS[1]}" in page
    # A device it did check has a newer result; the others keep theirs.
    assert db.get_device_by_ip(IPS[0])["risk_level"] == "critical"
    assert db.get_device_by_ip(IPS[1])["risk_level"] == "low"


def test_a_stopped_scan_is_shown_when_there_is_no_other(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated(IPS[0], "low")], incomplete=True)
    page = text_of(client, "/")
    assert f"/device/{IPS[0]}" in page and "stopped before it finished" in page
    assert "Nothing needs urgent attention" not in page


# --- Settings on a phone ----------------------------------------------------------------

def test_the_scan_depth_choices_fit_on_a_phone(dashboard):
    """A closed select cannot wrap; the explanation stands below it."""
    import re
    page = text_of(dashboard[1], "/")
    choices = re.findall(r'<option value="(?:full|quick)">(.*?)</option>', page)
    assert len(choices) == 2 and all(len(c) <= 28 for c in choices)
    assert "no password tests" in page or "tries no passwords" in page


# --- Found in review ---------------------------------------------------------------------

def test_a_stopped_scan_that_found_something_urgent_is_not_hidden(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated(IPS[0], "low"), rated(IPS[1], "low")])
    db.save_scan("x", "full", [rated(IPS[0], "critical"), rated(IPS[1], "low"),
                               rated(IPS[2], "high")], incomplete=True)
    page = text_of(client, "/")
    assert "Nothing needs urgent attention" not in page
    warning = page[page.index("stopped before it finished"):page.index("<h1>")]
    assert f"/device/{IPS[0]}" in warning and f"/device/{IPS[2]}" in warning
    assert f"/device/{IPS[1]}" not in warning


def test_the_page_does_not_call_a_stopped_scan_completed(dashboard):
    db, client = dashboard
    db.save_scan("x", "full", [rated(IPS[0], "low")], incomplete=True)
    db.fail_scan(db.create_scan("x", "full"), "e")
    page = text_of(client, "/")
    assert "did not finish" in page and "last completed" not in page


@pytest.mark.parametrize("accepted", [True, False])
def test_ctrl_c_during_a_check_keeps_its_findings(monkeypatch, tmp_path, capsys, accepted):
    from scanner.models import CredentialCheck, VulnerabilityDetail
    ip = IPS[0]

    def ssh(self, ip_address, port):
        self._credential_checks.append(CredentialCheck(
            "SSH", port, "found" if accepted else "tested", 3, 3))
        return [VulnerabilityDetail("default_credentials", Severity.CRITICAL,
                                    "admin/admin accepted")] if accepted else []

    def stop(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: [DiscoveredDevice(ip, state="up")])
    monkeypatch.setattr(PortScanner, "scan_device", lambda *_a, **_kw: PortScanResult(
        ip, open_ports=[PortInfo(port=22, service="ssh", product="OpenSSH", version="8")]))
    monkeypatch.setattr(VulnerabilityChecker, "_test_ssh_credentials", ssh)
    monkeypatch.setattr(VulnerabilityChecker, "_lookup_cves", stop)
    out = tmp_path / "o.json"
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-r", "10.0.0.0/30", "-p",
                                      "--vuln-check", "-o", str(out)])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 130
    device, = json.loads(out.read_text())
    assert device["risk_level"] == ("high" if accepted else "not_assessed")
    assert device["check_stopped"] is True
    assert ("ACCEPTED" if accepted else "all 3 default passwords refused") in (
        device["password_check"])
    assert "stopped" in device["cve_check"] and "no known" not in device["cve_check"]
    if accepted:
        assert "admin/admin accepted" in capsys.readouterr().out
    else:
        assert "stopped" in device["not_assessed_reason"]
        assert "failed" not in device["not_assessed_reason"]


def test_ctrl_c_between_two_logins_says_that_some_were_tried(monkeypatch):
    from scanner.vulnerability_checker import LoginResult
    replies = [LoginResult.REFUSED, KeyboardInterrupt()]

    def login(_user, _password):
        reply = replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    checker = VulnerabilityChecker(attempt_delay=0)
    monkeypatch.setattr(checker, "_test_ssh_credentials", lambda ip, port: [
        checker._test_logins(ip, port, "SSH", login, control_first=False)])
    with pytest.raises(KeyboardInterrupt):
        checker.check(DiscoveredDevice(IPS[0], state="up"),
                      PortScanResult(IPS[0], open_ports=[PortInfo(port=22)]))
    line = checker.interrupted.password_check
    assert "1 of 3 default passwords refused" in line and "stopped" in line


def test_ctrl_c_keeps_the_ports_of_a_single_device(monkeypatch, capsys):
    from scanner.tcp_probe import ProbeResult

    def probe(_ip, port, _timeout):
        if port == NetworkDiscovery.IOT_PORTS[2]:
            raise KeyboardInterrupt
        return ProbeResult.OPEN

    nd = NetworkDiscovery(probe=probe)
    monkeypatch.setattr(nd, "_resolve_hostname", lambda _ip: "")
    with pytest.raises(KeyboardInterrupt):
        nd.scan_device(IPS[0])
    device, = nd.found_so_far
    assert [p["port"] for p in device.open_ports] == NetworkDiscovery.IOT_PORTS[:2]


def test_the_web_server_log_stays_readable(capsys, monkeypatch):
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    setup_logging()
    logging.getLogger("werkzeug").warning(" * Running\n * \x1b[33mPress CTRL+C\x1b[0m")
    logging.getLogger("scanner").warning("\x1b[31mred\x1b[0m")
    err = capsys.readouterr().err
    assert " * Running\n * \x1b[33mPress" in err
    assert err.rstrip().endswith("- red")


def test_a_results_file_is_only_replaced_by_a_whole_one(monkeypatch, tmp_path):
    old = tmp_path / "o.json"
    old.write_text("[]")
    second = evil_result()
    monkeypatch.setattr(type(second), "to_dict", lambda self: {"x": object()})
    with pytest.raises(TypeError):
        cli._save_json([second], str(old))
    assert old.read_text() == "[]"
