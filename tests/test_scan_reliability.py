"""
The dashboard keeps working around running, failed and killed scans (#52),
and shows current findings with believable names (#55).
"""

import json
import threading
import time
from pathlib import Path

import pytest

from api import app as app_module
from file_lock import FileLock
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


@pytest.fixture
def alive(path, db):
    """Some process is running a scan."""
    lock = FileLock(Path(path + ".scan-lock"))
    assert lock.acquire()
    yield lock
    lock.release()


def result(ip: str = IP, *findings: str) -> DeviceScanResult:
    return DeviceScanResult(
        DiscoveredDevice(ip),
        vulnerability_report=VulnerabilityReport(
            ip, risk_score=60 if findings else 0,
            risk_level="high" if findings else "low",
            vulnerabilities=[VulnerabilityDetail(f, Severity.CRITICAL, f)
                             for f in findings]))


def page(client, url: str = "/") -> str:
    return " ".join(client.get(url).get_data(as_text=True).split())


# --- #52: the last results stay visible --------------------------------------

@pytest.mark.parametrize("finish, says", [
    (lambda db, scan: None, "A new scan is running"),
    (lambda db, scan: db.save_scan("10.0.0.0/24", "full", [result(IP, "open_telnet")]),
     "A new scan is running"),   # saved on the command line meanwhile
    (lambda db, scan: db.fail_scan(scan, "cable unplugged"), "did not finish"),
])
def test_a_later_scan_does_not_hide_the_last_results(db, alive, client, finish, says):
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
        "confirmed_range": "192.168.1.0/30"}).status_code


@pytest.fixture
def no_scan(monkeypatch):
    """Starting a scan finds nothing, at once."""
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])


def test_a_killed_scan_is_failed_and_does_not_block(db, no_scan, client):
    db.create_scan("192.168.1.0/24", "full")
    status = client.get("/api/scan/status").json
    assert not status["running"] and status["status"] == "failed"
    assert "stopped" in status["progress"]
    assert start(client) == 200


def test_a_scan_that_is_alive_is_never_written_off(db, path, alive, client):
    """However long ago it started, and whichever process runs it."""
    db.create_scan("192.168.1.0/24", "full")
    db._conn.execute("UPDATE scans SET started_at = '2020-01-01 00:00:00'")
    db._conn.commit()
    assert start(client) == 409
    assert client.get("/api/scan/status").json["running"]
    alive.release()
    assert client.get("/api/scan/status").json["status"] == "failed"


def test_a_scan_holds_the_lock_until_it_has_ended(monkeypatch, path, client):
    states = []

    def discover(*_a, **_kw):
        states.append(FileLock(Path(path + ".scan-lock")).acquire())
        other = create_app({"db_path": path}).test_client()
        states.append((start(other), other.get("/api/scan/status").json["running"]))
        return []

    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", discover)
    assert start(client) == 200
    join_scans()
    assert states == [False, (409, True)]
    assert start(client) == 200


def test_two_starts_at_the_same_moment_give_one_scan(monkeypatch, path, client):
    let_go, gate, replies = threading.Event(), threading.Barrier(5), []
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: let_go.wait(10) and [] or [])

    def begin():
        own = create_app({"db_path": path}).test_client()
        gate.wait()
        replies.append(start(own))

    threads = [threading.Thread(target=begin) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    let_go.set()
    assert sorted(replies) == [200, 409, 409, 409, 409]


@pytest.mark.parametrize("later, status", [
    (lambda db: db.save_scan("x", "full", []), "completed"),
    (lambda db: db.fail_scan(db.create_scan("x", "full"), "e"), "failed"),
])
def test_everything_agrees_that_the_older_scan_is_running(
        monkeypatch, db, alive, client, later, status):
    """Otherwise the page follows a scan that the stream says is over."""
    first = db.create_scan("192.168.1.0/24", "full")
    later(db)
    db._conn.execute("UPDATE scans SET scan_timestamp = datetime('now', '-9 seconds'),"
                     " finished_at = datetime(finished_at, '-9 seconds')")
    db._conn.commit()
    assert client.get("/api/scan/status").json["scan_id"] == first
    assert "data-scan-running" in page(client)
    db.complete_scan(first, [result()])
    alive.release()
    assert client.get("/api/scan/status").json["scan_id"] == first
    assert IP in page(client)  # the one that ended last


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
    (lambda db, scan: None, "failed"),  # killed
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

    def kinds(query: str = "") -> list[str]:
        reply = client.get(f"/api/vulnerabilities{query}").json
        assert reply["count"] == len(reply["vulnerabilities"])
        return sorted(v["vuln_type"] for v in reply["vulnerabilities"])

    assert kinds() == ["current", "still_there"]
    assert kinds("?severity=critical") == ["current", "still_there"]
    assert kinds("?severity=low") == []
    assert kinds("?history=1") == ["current", "fixed_since", "still_there"]
    assert kinds("?history=0") == ["current", "still_there"]


def test_no_findings_is_not_presented_as_a_clean_result(db, client):
    db.save_scan("x", "full", [result(IP, "found_before")])
    db.save_scan("x", "discovery", [DeviceScanResult(DiscoveredDevice(IP))])
    reply = client.get("/api/vulnerabilities").json
    assert reply["count"] == 0
    assert [d["ip_address"] for d in reply["not_assessed"]] == [IP]
    assert reply["not_assessed"][0]["reason"]


def test_a_stream_notices_that_the_browser_has_left(monkeypatch, db, alive, client):
    """It has to send something for that, also when there is no news."""
    monkeypatch.setattr(app_module, "KEEPALIVE_SECONDS", 0.05)
    db.create_scan("x", "full")
    chunks = client.get("/api/scan/stream").iter_encoded()
    assert b"progress" in next(chunks)
    begun = time.monotonic()
    assert next(chunks).startswith(b":") and time.monotonic() - begun < 5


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
    (200, "Moved Permanently"), (401, "Authentication Required"),
    (401, "Login Required"), (200, "Page Not Available"), (200, "Invalid Request"),
    (200, "Request Rejected"), (200, "Session Expired"), (200, "Access Restricted"),
])
def test_an_error_page_does_not_name_the_device(monkeypatch, status, title):
    monkeypatch.setattr("scanner.device_http.get", lambda *_a, **_kw: Reply(status, title))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert not info.get("model") and not info.get("manufacturer")


@pytest.mark.parametrize("status", [200, 401])
def test_real_names_are_still_used(monkeypatch, status):
    monkeypatch.setattr("scanner.device_http.get",
                        lambda *_a, **_kw: Reply(status, "NETGEAR R7000"))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert (info["manufacturer"], info["model"]) == ("NETGEAR", "R7000")
    monkeypatch.setattr("scanner.device_http.get", lambda *_a, **_kw: Reply(
        401, "401 Unauthorized", {"WWW-Authenticate": 'Basic realm="TP-LINK WR841N"'}))
    info = DeviceFingerprinter()._probe_http_headers(IP)
    assert info["model"] == "TP-LINK WR841N" and "manufacturer" not in info


def test_a_page_opened_during_a_scan_follows_it(db, alive, client):
    assert "data-scan-running" not in page(client)
    db.create_scan("x", "full")
    assert "data-scan-running" in page(client)
