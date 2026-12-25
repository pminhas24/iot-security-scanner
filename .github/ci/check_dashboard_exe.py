"""
Start the built exe without arguments, as a double-click does, and check the
dashboard on demo data. Never starts a scan.

Usage: python .github/ci/check_dashboard_exe.py dist/iot-scanner.exe
"""

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.append(os.getcwd())
import dev_run  # noqa: E402

exe = str(Path(sys.argv[1]).resolve())
home = Path(tempfile.mkdtemp())
folder = home / "IoTScanner"
folder.mkdir()
database = folder / "iot_scanner.db"
dev_run.seed_demo_data(str(database))
env = {**os.environ, "LOCALAPPDATA": str(home), "SCANNER_NO_BROWSER": "1"}


def ask(url: str, body: dict | None = None, **headers: str) -> tuple[int, str]:
    data = json.dumps(body).encode() if body is not None else None
    if data:
        headers["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(
                urllib.request.Request(url, data, headers), timeout=20) as reply:
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def check(what: str, ok: bool) -> None:
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        raise SystemExit(1)


taken = socket.socket()
try:
    taken.bind(("127.0.0.1", 5000))
    taken.listen()
except OSError:
    pass  # something else has it, which is as good
running = subprocess.Popen([exe], env=env, stdin=subprocess.DEVNULL, cwd=home)
try:
    note = folder / "dashboard.json"
    deadline = time.time() + 90
    while not note.exists() and time.time() < deadline and running.poll() is None:
        time.sleep(0.5)
    check("it starts", note.exists())
    time.sleep(1)
    port = json.loads(note.read_text())["port"]
    url = f"http://127.0.0.1:{port}"
    check("it uses a free port when 5000 is taken", port != 5000)
    status, page = ask(url + "/")
    check("main page", status == 200 and "ipcam-front-door" in page)
    status, page = ask(url + "/device/192.168.1.42")
    check("device page", status == 200 and "What to do" in page)
    for name in ("app.css", "app.js", "vendor/htmx-1.9.12.min.js"):
        check(name, ask(f"{url}/static/{name}")[0] == 200)
    check("a foreign Host is refused", ask(url, Host="evil.example")[0] == 403)
    start = url + "/api/scan/start"
    check("a foreign Origin is refused",
          ask(start, {}, Origin="http://evil.example")[0] == 403)
    check("a public range is refused",
          ask(start, {"network_range": "8.8.8.0/24"})[0] == 400)
    check("a scan needs a confirmation",
          ask(start, {"network_range": "192.168.1.0/24"})[0] == 428)
    second = subprocess.run([exe], env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=90)
    check("a second start finds the first",
          second.returncode == 0 and "already running" in second.stdout)
    rows = sqlite3.connect(database).execute("SELECT COUNT(*) FROM scans")
    check("no scan was started", rows.fetchone()[0] == 1)
finally:
    subprocess.run(["taskkill", "/T", "/F", "/PID", str(running.pid)])

blocked = Path(tempfile.mkdtemp())
(blocked / "IoTScanner").write_text("a file, not a folder")
broken = subprocess.run([exe], env={**env, "LOCALAPPDATA": str(blocked)},
                        stdin=subprocess.DEVNULL, capture_output=True, text=True,
                        timeout=90)
check("a start error is explained", broken.returncode == 1
      and "could not start" in broken.stdout and "Traceback" not in broken.stderr)
