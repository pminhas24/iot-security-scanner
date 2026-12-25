"""
What runs when the program is started without arguments, for example with a
double-click: the dashboard, opened in the browser.

It listens on this computer only. There is one per user: starting it again
opens the page of the one that is running.
"""

import http.client
import json
import logging
import os
import socket
import sys
import time
import uuid
import webbrowser
from pathlib import Path

from werkzeug.serving import make_server

import app_paths
from file_lock import FileLock

HOST = "127.0.0.1"
PORT = 5000
# How long a second start waits for the first one to be ready.
WAIT_FOR_OTHER_SECONDS = 15


class StartError(Exception):
    """The dashboard cannot start; the message is meant for the user."""


def run() -> int:
    """Run the dashboard until it is stopped. Returns the exit code."""
    try:
        return _run()
    except KeyboardInterrupt:
        return 0
    except StartError as e:
        reason = str(e)
    except Exception as e:
        reason = f"{type(e).__name__}: {e}"
    print(f"\n  IoT Scanner could not start.\n\n  {reason}\n")
    _pause()
    return 1


def _run() -> int:
    folder = app_paths.settings_file().parent
    note = folder / "dashboard.json"
    lock = FileLock(folder / "dashboard.lock")
    deadline = time.monotonic() + WAIT_FOR_OTHER_SECONDS
    while True:
        try:
            for needed in (folder, app_paths.database_file().parent):
                folder = needed
                needed.mkdir(parents=True, exist_ok=True)
            first = lock.acquire()
        except OSError as e:
            raise StartError(f"It cannot use the folder {folder}, where it "
                             f"keeps your results and settings: {e}")
        if first:
            try:
                return _serve(note)
            finally:
                lock.release()
        # Another one has the lock: running, still starting, or closing.
        if _open_the_running_one(note):
            return 0
        if time.monotonic() >= deadline:
            raise StartError(
                "It is already running, but does not answer. Close its other "
                "window, or restart the computer, and try again.")
        time.sleep(0.2)


def _serve(note: Path) -> int:
    from api.app import create_app

    # The page is all most users look at, so only problems are printed here.
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    database = app_paths.database_file()
    _check_database(database)
    listener = _listen()
    port = listener.getsockname()[1]
    app = create_app({"db_type": "sqlite", "db_path": str(database)}, web_host=HOST)
    app.config["INSTANCE"] = uuid.uuid4().hex
    server = make_server(HOST, port, app, threaded=True, fd=listener.fileno())
    listener.close()  # the server has its own copy

    url = f"http://{HOST}:{port}/"
    note.write_text(json.dumps({"port": port, "instance": app.config["INSTANCE"]}))
    print(f"\n  IoT Scanner is running. It opens in your browser:\n\n"
          f"      {url}\n\n"
          f"  If no page opens, copy that address into your browser.\n"
          f"  To stop IoT Scanner, close this window or press Ctrl+C.\n", flush=True)
    try:
        _open_browser(url)
        server.serve_forever()
    finally:
        note.unlink(missing_ok=True)
        server.server_close()
    return 0


def _check_database(path: Path) -> None:
    from database.db_manager import DatabaseError, DatabaseManager
    try:
        with DatabaseManager(db_type="sqlite", db_path=str(path)) as db:
            db.initialize_schema()
    except DatabaseError as e:
        raise StartError(f"It cannot read its results in {path}: {e}\n\n"
                         f"  To start with an empty list, rename or move that file.")


def _listen() -> socket.socket:
    """A socket on the usual port, or on a free one if that is taken."""
    problem: OSError = OSError("no port")
    for port in (PORT, 0):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name == "nt":
                # Otherwise Windows can let two programs use the same port.
                listener.setsockopt(
                    socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, port))
            listener.listen(128)
            return listener
        except OSError as e:
            listener.close()
            problem = e
    raise StartError(f"This computer did not let it open a local page: {problem}")


def _open_the_running_one(note: Path) -> bool:
    """Open its page, if it answers."""
    try:
        running = json.loads(note.read_text())
        if not _is_running(int(running["port"]), running["instance"]):
            return False
    except (OSError, ValueError, KeyError, TypeError):
        return False
    url = f"http://{HOST}:{running['port']}/"
    print(f"\n  IoT Scanner is already running. Opening {url}\n")
    _open_browser(url)
    return True


def _is_running(port: int, instance: str) -> bool:
    """True if that very dashboard answers, not another program."""
    connection = http.client.HTTPConnection(HOST, port, timeout=2)
    try:
        connection.request("GET", "/api/ping")
        reply = json.loads(connection.getresponse().read(1000))
        return isinstance(reply, dict) and reply.get("instance") == instance
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def _open_browser(url: str) -> None:
    if os.environ.get("SCANNER_NO_BROWSER"):  # automatic tests
        return
    try:
        webbrowser.open(url)
    except Exception as e:  # the address is on the screen as well
        logging.getLogger(__name__).warning(f"Could not open a browser: {e}")


def _pause() -> None:
    """Keep the window of a double-clicked program open."""
    if sys.stdin is not None and sys.stdin.isatty():
        try:
            input("  Press Enter to close this window.")
        except (EOFError, KeyboardInterrupt):
            pass
