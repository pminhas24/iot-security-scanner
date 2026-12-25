"""Found in review of the dashboard program: settings, locks and starting."""

import errno
import sys
import threading
import time
from pathlib import Path

import pytest

import app_paths
import cli
import file_lock
import launcher
from api import config
from api.app import create_app
from database.db_manager import DatabaseManager
from file_lock import FileLock
from scanner.network_discovery import DiscoveredDevice, NetworkDiscovery

RANGE = "192.168.1.0/24"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setattr(config, "RETRY_SECONDS", 0.1)
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])
    yield create_app({"db_path": str(tmp_path / "d.db")}).test_client()
    join_scans()


def join_scans() -> None:
    for thread in threading.enumerate():
        if thread.name == "scan":
            thread.join(10)


def start(client, **body):
    return client.post("/api/scan/start", json={
        "scan_type": "discovery", "network_range": RANGE,
        "confirmed_range": RANGE, **body})


# --- Settings are never replaced by defaults behind the user's back -------------

def test_confirming_keeps_a_damaged_settings_file(client, tmp_path):
    broken = '{"enable_cve_lookup": false, "custom_ports": "80",}'
    (tmp_path / "config.json").write_text(broken)
    assert start(client).status_code == 200
    assert (tmp_path / "config.json").read_text() == broken


def unreadable(monkeypatch) -> None:
    def refuse(*_args, **_kwargs):
        raise PermissionError("in use")
    monkeypatch.setattr(config, "_read_text", refuse)


def test_unreadable_settings_are_neither_shown_nor_replaced(
        client, tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    path.write_text('{"custom_ports": "80"}')
    unreadable(monkeypatch)
    assert client.get("/api/settings").status_code == 500
    assert client.post("/api/settings", json={"subnet": ""}).status_code == 500
    assert start(client).status_code == 200
    assert path.read_text() == '{"custom_ports": "80"}'


def test_a_damaged_file_can_be_replaced_and_is_kept(client, tmp_path):
    (tmp_path / "config.json").write_text("{oops")
    shown = client.get("/api/settings").json
    assert "damaged" in shown["warning"] and shown["try_passwords"] is False
    assert client.post("/api/settings", json={"custom_ports": "80"}).status_code == 200
    assert config.load()["custom_ports"] == "80"
    assert (tmp_path / "config.json.damaged").read_text() == "{oops"
    assert "warning" not in client.get("/api/settings").json


def test_saving_and_confirming_at_the_same_time_loses_nothing(client):
    config.save({"custom_ports": "80", "enable_cve_lookup": False})
    ranges = [f"192.168.{n}.0/24" for n in range(12)]
    errors = []

    def confirm(value: str) -> None:
        try:
            config.confirm_range(value)
            assert config.load()["custom_ports"] == "80"
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=confirm, args=(r,)) for r in ranges]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    settings = config.load()
    assert sorted(settings["confirmed_ranges"]) == sorted(ranges)
    assert settings["enable_cve_lookup"] is False


def test_a_range_saved_by_an_older_version_is_asked_about_once(client):
    config.save({"subnet": "192.168.1.7/24"})
    assert client.get("/api/settings").json["subnet"] == RANGE


# --- What the user agreed to is what runs -----------------------------------------

def test_a_scan_that_would_now_test_passwords_is_refused(client):
    config.save({"try_passwords": True, "confirmed_ranges": [RANGE]})
    refused = start(client, scan_type="full", tries_passwords=False)
    assert refused.status_code == 409 and "changed" in refused.json["error"]
    config.save({"try_passwords": False, "confirmed_ranges": [RANGE]})
    assert start(client, scan_type="full", tries_passwords=False).status_code == 200


@pytest.mark.parametrize("scan_type, status", [
    ("full", 409), ("quick", 409), ("discovery", 200)])
def test_a_scan_that_would_now_contact_nvd_is_refused(client, scan_type, status):
    config.save({"confirmed_ranges": [RANGE]})
    reply = start(client, scan_type=scan_type, looks_up_cves=False)
    assert reply.status_code == status
    if status == 409:
        assert "changed" in reply.json["error"] and "nvd.nist.gov" in reply.json["error"]
        config.save({"enable_cve_lookup": False, "confirmed_ranges": [RANGE]})
        assert start(client, scan_type=scan_type, looks_up_cves=False).status_code == 200


# --- One password test at a time on this computer -----------------------------------

@pytest.fixture
def other_password_scan():
    lock = app_paths.password_lock()
    assert lock.acquire()
    yield lock
    lock.release()


def run_cli(monkeypatch, tmp_path, *args: str) -> int:
    monkeypatch.setattr(sys, "argv", [
        "iot-scanner", "-r", "10.0.0.0/30", "--no-cve-lookup",
        "--db-path", str(tmp_path / "x.db"), *args])
    try:
        cli.main()
    except SystemExit as stopped:
        return stopped.code or 0
    return 0


def test_the_command_line_waits_its_turn_for_password_tests(
        monkeypatch, tmp_path, capsys, other_password_scan):
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: pytest.fail("scanned"))
    assert run_cli(monkeypatch, tmp_path, "-p", "--vuln-check") == 1
    assert "Another scan" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["-p"], ["-p", "--vuln-check", "--dry-run"]])
def test_scans_without_password_tests_do_not_wait(
        monkeypatch, tmp_path, other_password_scan, args):
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])
    assert run_cli(monkeypatch, tmp_path, *args) == 0


def test_the_command_line_holds_the_lock_and_gives_it_back(monkeypatch, tmp_path):
    held = []
    monkeypatch.setattr(
        NetworkDiscovery, "discover_hosts",
        lambda *_a, **_kw: held.append(not app_paths.password_lock().acquire()) or [])
    assert run_cli(monkeypatch, tmp_path, "-p", "--vuln-check") == 0
    assert held == [True]
    lock = app_paths.password_lock()
    assert lock.acquire()
    lock.release()


def test_the_dashboard_waits_its_turn_too(client, other_password_scan):
    config.save({"try_passwords": True, "confirmed_ranges": [RANGE]})
    refused = start(client, scan_type="full")
    assert refused.status_code == 409 and "passwords" in refused.json["error"]
    assert start(client, scan_type="quick").status_code == 200
    join_scans()
    other_password_scan.release()
    assert start(client, scan_type="full").status_code == 200
    join_scans()
    assert other_password_scan.acquire()  # given back when the scan ended


# --- Locks -----------------------------------------------------------------------------

def test_a_lock_that_does_not_work_is_not_taken_for_a_held_one(monkeypatch, tmp_path):
    def broken(_file):
        raise OSError(errno.ENOLCK, "no locks available")
    monkeypatch.setattr(file_lock, "_lock", broken)
    with pytest.raises(OSError, match="no locks"):
        FileLock(tmp_path / "x").acquire()


def test_an_unusable_lock_file_does_not_hide_the_results(client, tmp_path):
    client.get("/")
    with DatabaseManager(db_path=str(tmp_path / "d.db")) as db:
        db.create_scan(RANGE, "full")
    (tmp_path / "d.db.scan-lock").mkdir()
    page = client.get("/").get_data(as_text=True)
    assert "could not be loaded" not in page
    assert client.get("/api/scan/status").status_code == 200


# --- Order of scans -----------------------------------------------------------------------

def test_a_scan_from_a_clock_that_was_ahead_does_not_hide_newer_ones(tmp_path):
    with DatabaseManager(db_path=str(tmp_path / "o.db")) as db:
        db.initialize_schema()
        from scanner.models import DeviceScanResult
        old = db.save_scan("x", "full", [DeviceScanResult(DiscoveredDevice("10.0.0.1"))])
        db._conn.execute("UPDATE scans SET scan_timestamp = '2099-01-01 00:00:00',"
                         " finished_at = NULL")
        db._conn.commit()
        assert db.get_latest_scan()["scan_id"] == old
        new = db.save_scan("x", "full", [DeviceScanResult(DiscoveredDevice("10.0.0.1"))])
        assert db.get_latest_scan()["scan_id"] == new
        assert db.get_device_by_ip("10.0.0.1")["scan_id"] == new


# --- Starting ---------------------------------------------------------------------------------

def test_a_start_while_the_other_one_is_closing_takes_over(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setattr(launcher, "WAIT_FOR_OTHER_SECONDS", 10)
    monkeypatch.setattr(launcher, "_serve", lambda note: 0)
    closing = FileLock(tmp_path / "dashboard.lock")
    assert closing.acquire()
    timer = threading.Timer(0.5, closing.release)
    timer.start()
    begun = time.monotonic()
    assert launcher.run() == 0
    assert time.monotonic() - begun < 5


def test_the_database_folder_is_created_too(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "elsewhere" / "config.json"))
    monkeypatch.setattr(launcher, "_serve", lambda note: 0)
    assert launcher.run() == 0
    assert Path(tmp_path / "local" / "IoTScanner").is_dir()


# --- The question before a scan ------------------------------------------------------------------

def test_the_page_sends_what_it_told_the_user(tmp_path):
    from test_dashboard_safety import NODE, _run_app_js
    if NODE is None:
        pytest.skip("Node.js is not installed")
    for tries in (True, False):
        for cve in (True, False):
            sent, = _run_app_js(tmp_path, "full", tries, True, cve=cve)["bodies"]
            assert sent["tries_passwords"] is tries and sent["looks_up_cves"] is cve


def test_no_scan_starts_when_the_network_is_not_detected(tmp_path):
    """There is nothing to ask the user about, so there is no scan either."""
    from test_dashboard_safety import NODE, _run_app_js
    if NODE is None:
        pytest.skip("Node.js is not installed")
    result = _run_app_js(tmp_path, "full", True, True, subnet="")
    assert result["asked"] == [] and result["posts"] == []
    assert "could not be detected" in result["error"]


def test_a_scan_that_cannot_start_gives_its_locks_back(client, monkeypatch):
    config.save({"try_passwords": True, "confirmed_ranges": [RANGE]})

    def refuse(_thread):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as broken:
        broken.setattr(threading.Thread, "start", refuse)
        reply = start(client, scan_type="full")
    assert reply.status_code == 500 and "can't start" in reply.json["error"]
    state = client.get("/api/scan/status").json
    assert not state["running"] and state["status"] == "failed"
    lock = app_paths.password_lock()
    assert lock.acquire()
    lock.release()
    assert start(client, scan_type="full").status_code == 200


def test_every_damaged_settings_file_is_kept(client, tmp_path):
    for broken in ("{one", "{two"):
        (tmp_path / "config.json").write_text(broken)
        config.save_form({"custom_ports": "80"})
    kept = {p.read_text() for p in tmp_path.glob("config.json.damaged*")}
    assert kept == {"{one", "{two"}
