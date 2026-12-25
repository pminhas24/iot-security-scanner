"""
The dashboard keeps working around running, failed and killed scans (#52),
and shows current findings with believable names (#55).
"""

import json
import threading

import pytest

from api import app as app_module
from api.app import create_app
from database.db_manager import DatabaseManager
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import (
    DeviceScanResult, Severity, VulnerabilityDetail, VulnerabilityReport)
from scanner.network_discovery import DiscoveredDevice, NetworkDiscovery

IP = "192.168.1.10"


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    return str(tmp_path / "scan.db")


@pytest.fixture
def db(path):
    with DatabaseManager(db_path=path) as manager:
        manager.initialize_schema()
        yield manager


@pytest.fixture
def client(monkeypatch, path, db):
    # monkeypatch is named so that the scan ends before its patches do.
    yield create_app({"db_path": path}).test_client()
    join_scans()


def join_scans() -> None:
    for thread in [t for t in threading.enumerate() if t.name == "scan"]:
        thread.join(10)


def result(ip: str = IP, *findings: str) -> DeviceScanResult:
    return DeviceScanResult(
        DiscoveredDevice(ip),
        vulnerability_report=VulnerabilityReport(
            ip, risk_score=60 if findings else 0,
            risk_level="high" if findings else "low",
            vulnerabilities=[VulnerabilityDetail(f, Severity.CRITICAL, f)
                             for f in findings]))


def age(db: DatabaseManager, scan_id: int, offset: str = "-10 minutes") -> None:
    """Pretend the scan last gave a sign of life this long ago."""
    db._conn.execute("UPDATE scans SET heartbeat_at = datetime('now', ?) "
                     "WHERE scan_id = ?", (offset, scan_id))
    db._conn.commit()


def page(client, url: str = "/") -> str:
    return " ".join(client.get(url).get_data(as_text=True).split())


# --- #52: the last results stay visible --------------------------------------

@pytest.mark.parametrize("finish, says", [
    (lambda db, scan: None, "A new scan is running"),
    (lambda db, scan: db.fail_scan(scan, "cable unplugged"), "did not finish"),
])
def test_a_later_scan_does_not_hide_the_last_results(db, client, finish, says):
    db.save_scan("192.168.1.0/24", "full", [result(IP, "open_telnet")])
    finish(db, db.create_scan("192.168.1.0/24", "full"))
    text = page(client)
    assert IP in text and "needs attention now" in text and says in text
    assert [d["ip_address"] for d in client.get("/api/devices").json["devices"]] == [IP]
    assert client.get("/api/risk-summary").json["high"] == 1


def test_the_error_of_a_failed_scan_is_shown_next_to_the_results(db, client):
    db.save_scan("192.168.1.0/24", "full", [result()])
    db.fail_scan(db.create_scan("192.168.1.0/24", "full"), "cable unplugged")
    assert "cable unplugged" in page(client)


def test_many_failed_scans_do_not_push_the_results_out(db, client):
    db.save_scan("10.9.8.0/24", "full", [result()])
    for _ in range(8):
        db.fail_scan(db.create_scan("192.168.1.0/24", "full"), "x")
    text = page(client)
    assert IP in text and "10.9.8.0/24" in text


def test_a_good_scan_ends_the_failure_notice(db, client):
    db.fail_scan(db.create_scan("192.168.1.0/24", "full"), "cable unplugged")
    db.save_scan("192.168.1.0/24", "full", [result()])
    assert "cable unplugged" not in page(client)


# --- #52: a killed scan does not block new ones --------------------------------

def start(client) -> int:
    return client.post("/api/scan/start", json={
        "scan_type": "discovery", "network_range": "192.168.1.0/30",
        "confirmed": True}).status_code


@pytest.fixture
def no_scan(monkeypatch):
    """Starting a scan finds nothing, at once."""
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])


@pytest.mark.parametrize("offset", ["-10 minutes", "+3 hours"])
def test_a_killed_scan_is_failed_and_does_not_block(db, no_scan, client, offset):
    """The later time is a computer clock that was set back."""
    killed = db.create_scan("192.168.1.0/24", "full")
    age(db, killed, offset)
    status = client.get("/api/scan/status").json
    assert not status["running"] and status["status"] == "failed"
    assert "stopped" in status["progress"]
    assert start(client) == 200


def test_a_scan_that_is_alive_still_blocks(db, client):
    db.create_scan("192.168.1.0/24", "full")
    assert start(client) == 409


def test_two_starts_at_the_same_moment_give_one_scan(path, db):
    ids, gate = [], threading.Barrier(6)

    def begin():
        with DatabaseManager(db_path=path) as own:
            gate.wait()
            ids.append(own.create_scan_if_idle("192.168.1.0/24", "full"))

    threads = [threading.Thread(target=begin) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(ids) == 6 and len([i for i in ids if i]) == 1


def test_a_long_step_keeps_the_scan_alive(monkeypatch, db, client):
    """One device can take minutes; the sign of life does not depend on it."""
    monkeypatch.setattr(app_module, "HEARTBEAT_SECONDS", 0.02)
    let_go, beating = threading.Event(), threading.Event()
    touch = DatabaseManager.touch_scan

    def seen(self, scan_id):
        beating.set()
        return touch(self, scan_id)

    monkeypatch.setattr(DatabaseManager, "touch_scan", seen)
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: let_go.wait(10) and [] or [])
    assert start(client) == 200
    scan = client.get("/api/scan/status").json["scan_id"]
    age(db, scan)
    beating.clear()
    assert beating.wait(5) and beating.clear() is None and beating.wait(5)
    assert client.get("/api/scan/status").json["running"]
    let_go.set()


def test_a_scan_written_off_elsewhere_stops_before_the_next_device(
        monkeypatch, path, client):
    """Otherwise two scans could both try passwords on one device."""
    from scanner.port_scanner import PortScanner
    scanned = []

    def scan(self, ip, **_kw):
        scanned.append(ip)
        with DatabaseManager(db_path=path) as other:
            other.fail_scan(other.get_active_scan()["scan_id"], "written off")
        raise RuntimeError("not needed")

    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [
        DiscoveredDevice(IP), DiscoveredDevice("192.168.1.11")])
    monkeypatch.setattr(PortScanner, "scan_device", scan)
    client.post("/api/scan/start", json={
        "scan_type": "full", "network_range": "192.168.1.0/24", "confirmed": True})
    join_scans()
    assert scanned == [IP]
    assert client.get("/api/scan/status").json["progress"] == "Error: written off"


def test_a_database_from_v0_1_1_gets_the_new_column(path):
    with DatabaseManager(db_path=path) as old:
        old.initialize_schema()
        old._conn.execute("ALTER TABLE scans DROP COLUMN heartbeat_at")
        old._conn.execute("INSERT INTO scans (network_range, scan_type, status, "
                          "started_at) VALUES ('x', 'full', 'running', "
                          "'2026-01-01 00:00:00')")
        old._conn.commit()
    client = create_app({"db_path": path}).test_client()
    assert client.get("/api/scan/status").json["status"] == "failed"


# --- #52: the progress stream always ends --------------------------------------

def stream(client) -> str:
    """The whole stream; the test hangs, and fails, if it never ends."""
    out = []
    reader = threading.Thread(target=lambda: out.append(
        client.get("/api/scan/stream").get_data(as_text=True)), daemon=True)
    reader.start()
    reader.join(5)
    assert out, "the stream did not end"
    return out[0]


@pytest.mark.parametrize("finish, status", [
    (lambda db, scan: db.fail_scan(scan, "early"), "failed"),
    (lambda db, scan: db.complete_scan(scan, []), "completed"),
    (age, "failed"),
])
def test_the_stream_ends_when_the_scan_ended_before_it(db, client, finish, status):
    finish(db, db.create_scan("192.168.1.0/24", "full"))
    body = stream(client)
    assert "event: scan_complete" in body
    assert json.loads(body.rsplit("data: ", 1)[1])["status"] == status


def test_the_stream_ends_without_any_scan(client):
    assert "event: scan_complete" in stream(client)


# --- #55 -------------------------------------------------------------------------

def test_vulnerabilities_come_from_each_devices_latest_scan(db, client):
    other = "192.168.1.20"
    db.save_scan("x", "full", [result(IP, "fixed_since"), result(other, "still_there")])
    db.save_scan("x", "full", [result(IP, "current")])
    db.create_scan("x", "full")

    def kinds(query: str = "") -> list[str]:
        reply = client.get(f"/api/vulnerabilities{query}").json
        assert reply["count"] == len(reply["vulnerabilities"])
        return sorted(v["vuln_type"] for v in reply["vulnerabilities"])

    assert kinds() == ["current", "still_there"]
    assert kinds("?severity=critical") == ["current", "still_there"]
    assert kinds("?severity=low") == []
    assert kinds("?history=1") == ["current", "fixed_since", "still_there"]
    assert kinds("?history=0") == ["current", "still_there"]


class Reply:
    def __init__(self, status: int, title: str, headers: dict | None = None) -> None:
        self.status_code = status
        self.text = f"<html><title>{title}</title></html>"
        self.headers = headers or {}


@pytest.mark.parametrize("status, title", [
    (404, "Not Found"), (404, "404 Not Found"), (500, "Internal Server Error"),
    (403, "Access Denied"), (404, "NETGEAR R7000"),
    # Some devices send their error page with "200 OK".
    (200, "Not Found"), (200, "Error 404 Page"), (200, "Bad Request"),
    (200, "Access Denied Page"), (200, "Service Unavailable"),
])
def test_an_error_page_does_not_name_the_device(monkeypatch, status, title):
    monkeypatch.setattr("scanner.device_http.get", lambda *_a, **_kw: Reply(status, title))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert not info.get("model") and not info.get("manufacturer")


def test_real_names_are_still_used(monkeypatch):
    monkeypatch.setattr("scanner.device_http.get",
                        lambda *_a, **_kw: Reply(200, "NETGEAR R7000"))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert (info["manufacturer"], info["model"]) == ("NETGEAR", "R7000")
    monkeypatch.setattr("scanner.device_http.get", lambda *_a, **_kw: Reply(
        401, "401 Unauthorized", {"WWW-Authenticate": 'Basic realm="TP-LINK WR841N"'}))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert info["model"] == "TP-LINK WR841N" and "manufacturer" not in info


def test_a_page_opened_during_a_scan_follows_it(db, client):
    assert "data-scan-running" not in page(client)
    db.create_scan("x", "full")
    assert "data-scan-running" in page(client)
