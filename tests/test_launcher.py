"""
Double-clicking the exe: the program runs without arguments.

The tests marked "loopback" really start the dashboard, on 127.0.0.1.
"""

import json
import socket
import sys
import threading
import urllib.error
import urllib.request

import pytest

import app_paths
import cli
import launcher
from database.db_manager import DatabaseManager
from file_lock import FileLock
from scanner.network_discovery import NetworkDiscovery


@pytest.fixture
def home(tmp_path, monkeypatch):
    """As the standalone program, with its folder inside tmp_path."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("CONFIG_PATH", raising=False)
    monkeypatch.setattr(launcher, "WAIT_FOR_OTHER_SECONDS", 0.3)
    monkeypatch.setattr(launcher, "_pause", lambda: None)
    return tmp_path / "IoTScanner"


class Dashboard:
    """Runs the launcher and calls "visit" as the browser it opens."""

    def __init__(self, monkeypatch, visit) -> None:
        self.urls: list[str] = []
        self.errors: list[BaseException] = []
        make = launcher.make_server

        def keep(*args, **kwargs):
            self.server = make(*args, **kwargs)
            return self.server

        def browse(url: str) -> bool:
            self.urls.append(url)
            threading.Thread(target=self._visit, args=(visit, url)).start()
            return True

        monkeypatch.setattr(launcher, "make_server", keep)
        monkeypatch.setattr(launcher.webbrowser, "open", browse)

    def _visit(self, visit, url: str) -> None:
        try:
            visit(url)
        except BaseException as e:
            self.errors.append(e)
        finally:
            self.server.shutdown()

    def run(self) -> int:
        code = launcher.run()
        if self.errors:
            raise self.errors[0]
        return code


def get(url: str, host: str = "") -> tuple[int, str]:
    request = urllib.request.Request(url, headers={"Host": host} if host else {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as reply:
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


# --- What starts --------------------------------------------------------------

def test_no_arguments_start_the_dashboard(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["iot-scanner"])
    monkeypatch.setattr(launcher, "run", lambda: 7)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 7


def test_any_argument_stays_on_the_command_line(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-r", "10.0.0.0/30"])
    monkeypatch.setattr(launcher, "run", lambda: pytest.fail("not this one"))
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])
    cli.main()
    assert "Found 0 device(s)" in capsys.readouterr().out


def test_help_says_what_happens_without_arguments(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "--help"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "without any option" in " ".join(capsys.readouterr().out.lower().split())


# --- Where things are kept ------------------------------------------------------

def test_the_exe_keeps_everything_in_its_own_folder(home):
    assert app_paths.database_file() == home / "iot_scanner.db"
    assert app_paths.settings_file() == home / "config.json"


def test_source_and_docker_paths_are_unchanged(monkeypatch):
    monkeypatch.delenv("CONFIG_PATH", raising=False)
    assert str(app_paths.database_file()) == "iot_scanner.db"
    assert app_paths.settings_file().as_posix() == "data/config.json"
    monkeypatch.setenv("CONFIG_PATH", "/data/config.json")
    assert app_paths.settings_file().as_posix() == "/data/config.json"


def test_the_command_line_of_the_exe_uses_the_same_database(home, monkeypatch, capsys):
    from scanner.network_discovery import DiscoveredDevice
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts",
                        lambda *_a, **_kw: [DiscoveredDevice("10.0.0.5")])
    monkeypatch.setattr(sys, "argv", ["iot-scanner", "-r", "10.0.0.0/30", "--save-db"])
    cli.main()
    assert (home / "iot_scanner.db").exists()
    assert str(home) in capsys.readouterr().out


# --- Running it -------------------------------------------------------------------

@pytest.mark.loopback
def test_it_serves_the_dashboard_on_this_computer_only(home, monkeypatch, capsys):
    def visit(url: str) -> None:
        assert dashboard.server.socket.getsockname()[0] == "127.0.0.1"
        port = url.split(":")[2].strip("/")
        status, text = get(url)
        assert status == 200 and "No scan yet" in text
        # The Host check follows the port that is really used.
        assert get(url, f"localhost:{port}")[0] == 200
        assert get(url, "evil.example")[0] == 403
        assert get(url, f"localhost:{int(port) + 1}")[0] == 403

    dashboard = Dashboard(monkeypatch, visit)
    assert dashboard.run() == 0
    out = capsys.readouterr().out
    assert dashboard.urls[0] in out and dashboard.urls[0].startswith("http://127.0.0.1:")
    assert "To stop" in out and "close this window" in out.lower()
    assert (home / "iot_scanner.db").exists()
    assert not (home / "dashboard.json").exists()


@pytest.mark.loopback
def test_another_port_is_used_when_the_usual_one_is_taken(home, monkeypatch):
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        taken = other.getsockname()[1]
        monkeypatch.setattr(launcher, "PORT", taken)
        dashboard = Dashboard(monkeypatch, lambda url: get(url))
        assert dashboard.run() == 0
    assert not dashboard.urls[0].endswith(f":{taken}/")


@pytest.mark.loopback
def test_a_second_start_opens_the_running_one(home, monkeypatch, capsys):
    codes = []

    def visit(url: str) -> None:
        opened = []
        monkeypatch.setattr(launcher.webbrowser, "open", opened.append)
        codes.append(launcher.run())
        assert opened == [url]

    dashboard = Dashboard(monkeypatch, visit)
    assert dashboard.run() == 0 and codes == [0]
    assert "already running" in capsys.readouterr().out


@pytest.mark.loopback
def test_it_starts_again_after_being_killed(home, monkeypatch):
    home.mkdir()
    (home / "dashboard.json").write_text('{"port": 1, "instance": "old"}')
    (home / "dashboard.lock").write_bytes(b"")
    assert Dashboard(monkeypatch, lambda url: get(url)).run() == 0


@pytest.mark.loopback
def test_a_running_one_that_does_not_answer_is_explained(home, monkeypatch, capsys):
    """Never opens a page that something else serves on that port."""
    home.mkdir()
    monkeypatch.setattr(launcher.webbrowser, "open",
                        lambda url: pytest.fail("opened a stranger's page"))
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))  # refuses connections
        (home / "dashboard.json").write_text(json.dumps(
            {"port": other.getsockname()[1], "instance": "x"}))
        lock = FileLock(home / "dashboard.lock")
        assert lock.acquire()
        try:
            assert launcher.run() == 1
        finally:
            lock.release()
    assert "already running" in capsys.readouterr().out


# --- When it cannot start ------------------------------------------------------------

def stays_open(monkeypatch) -> list[int]:
    pauses: list[int] = []
    monkeypatch.setattr(launcher, "_pause", lambda: pauses.append(1))
    return pauses


def test_a_folder_that_cannot_be_used_is_explained(tmp_path, home, monkeypatch, capsys):
    (tmp_path / "IoTScanner").write_text("a file, not a folder")
    pauses = stays_open(monkeypatch)
    assert launcher.run() == 1
    out = capsys.readouterr().out
    assert "could not start" in out and str(home) in out
    assert "Traceback" not in out and pauses == [1]


def test_a_damaged_database_is_explained_and_kept(home, monkeypatch, capsys):
    home.mkdir()
    (home / "iot_scanner.db").write_bytes(b"not a database" * 100)
    pauses = stays_open(monkeypatch)
    assert launcher.run() == 1
    out = capsys.readouterr().out
    assert "iot_scanner.db" in out and pauses == [1]
    assert (home / "iot_scanner.db").read_bytes().startswith(b"not a database")


def test_any_other_error_is_shown_too(home, monkeypatch, capsys):
    def broken(*_args, **_kwargs):
        raise RuntimeError("something odd")

    monkeypatch.setattr(launcher, "_listen", broken)
    pauses = stays_open(monkeypatch)
    assert launcher.run() == 1
    assert "something odd" in capsys.readouterr().out and pauses == [1]


def test_the_pause_does_not_hang_without_a_window(monkeypatch):
    monkeypatch.setattr(sys, "stdin", None)
    launcher._pause()


def test_nothing_is_scanned_by_starting(home, monkeypatch):
    monkeypatch.setattr(launcher, "_listen", lambda: (_ for _ in ()).throw(OSError("x")))
    launcher.run()
    with DatabaseManager(db_path=str(home / "iot_scanner.db")) as db:
        assert db.get_scan_history() == []
