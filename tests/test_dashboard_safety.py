"""
Safety defaults of the web dashboard: who can reach it, which requests it
accepts, and when it may attempt a login.

No test here opens a real connection or attempts a login: sockets, the
server start and the credential tests are all replaced with fakes.
"""

import json
import re
import shutil
import socket
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

import cli
import dev_run
from api import config
from api.app import create_app
from scanner.models import PortInfo, PortScanResult
from scanner.network_discovery import DiscoveredDevice, NetworkDiscovery
from scanner.vulnerability_checker import VulnerabilityChecker

ROOT = Path(__file__).resolve().parent.parent
TARGET = "10.0.0.9"
OPEN_PORTS = (22, 23, 80)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    app = create_app({"db_path": str(tmp_path / "d.db")})
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


# ---------------------------------------------------------------------------
# 1. Local-only by default, debugger never on
# ---------------------------------------------------------------------------

@pytest.fixture
def server_start(monkeypatch):
    """Record Flask.run's arguments instead of starting a server."""
    seen: dict = {}
    monkeypatch.setattr("flask.Flask.run", lambda self, **kw: seen.update(kw))
    return seen


def _start_web(monkeypatch, tmp_path, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", [
        "iot-scanner", "--web", "--db-path", str(tmp_path / "w.db"), *args,
    ])
    cli.main()


def test_web_listens_on_loopback_by_default(monkeypatch, tmp_path, server_start):
    _start_web(monkeypatch, tmp_path)
    assert server_start["host"] == "127.0.0.1"


def test_web_host_flag_allows_network_access_and_warns(
    monkeypatch, tmp_path, server_start, capsys
):
    _start_web(monkeypatch, tmp_path, "--web-host", "0.0.0.0")
    assert server_start["host"] == "0.0.0.0"
    assert "no login" in capsys.readouterr().out.lower()


def test_verbose_never_turns_on_the_debugger(monkeypatch, tmp_path, server_start):
    _start_web(monkeypatch, tmp_path, "-v")
    assert server_start["debug"] is False


def test_dev_server_is_loopback_only_without_debugger(
    monkeypatch, tmp_path, server_start
):
    monkeypatch.setattr(sys, "argv", [
        "dev_run.py", "--no-seed", "--debug", "--db", str(tmp_path / "dev.db"),
    ])
    dev_run.main()
    assert server_start["host"] == "127.0.0.1"
    assert server_start["debug"] is False


def test_docker_binds_loopback_on_the_host_network():
    """Host networking keeps subnet auto-detect; the bind keeps it local."""
    compose = "\n".join(
        line.split("#")[0]
        for line in (ROOT / "docker-compose.yml").read_text("utf-8").splitlines()
    )
    assert re.search(r"^\s+network_mode: host\s*$", compose, re.MULTILINE)
    dockerfile = (ROOT / "Dockerfile").read_text("utf-8")
    assert re.findall(r'"--bind", "([^"]+)"', dockerfile) == ["127.0.0.1:5000"]


# ---------------------------------------------------------------------------
# 2. POST endpoints: JSON only, same origin only
# ---------------------------------------------------------------------------

POST_PATHS = ("/api/settings", "/api/scan/start")


@pytest.fixture
def no_scan(monkeypatch):
    """Fail loudly if a rejected request still starts a scan."""
    started: list = []
    monkeypatch.setattr(
        "threading.Thread.start", lambda self: started.append(self)
    )
    return started


@pytest.mark.parametrize("path", POST_PATHS)
@pytest.mark.parametrize("content_type", [
    None, "text/plain", "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=x",
])
def test_post_requires_json_content_type(client, no_scan, path, content_type):
    config.save({"dry_run": True, "subnet": "10.0.0.0/24"})
    r = client.post(path, data='{"dry_run": false}', content_type=content_type)
    assert r.status_code == 415
    assert no_scan == []
    assert config.load()["dry_run"] is True
    assert config.load()["subnet"] == "10.0.0.0/24"


@pytest.mark.parametrize("path", POST_PATHS)
@pytest.mark.parametrize("body", ["", "{oops", "[]", "null"])
def test_post_rejects_a_body_that_is_not_a_json_object(
    client, no_scan, path, body
):
    config.save({"subnet": "10.0.0.0/24"})
    r = client.post(path, data=body, content_type="application/json")
    assert r.status_code == 400
    assert no_scan == []
    assert config.load()["subnet"] == "10.0.0.0/24"


@pytest.mark.parametrize("path", POST_PATHS)
@pytest.mark.parametrize("origin", [
    "https://evil.example", "http://localhost:9999", "null",
    "http://localhost.evil.example",
])
def test_post_rejects_a_foreign_origin(client, no_scan, path, origin):
    r = client.post(path, json={"dry_run": False}, headers={"Origin": origin})
    assert r.status_code == 403
    assert no_scan == []
    assert config.load()["dry_run"] is True


@pytest.mark.parametrize("headers", [
    {},  # curl and other non-browser clients send no Origin
    {"Origin": "http://localhost"},
    {"Host": "127.0.0.1:5000", "Origin": "http://127.0.0.1:5000"},
])
def test_post_accepts_same_origin_json(client, headers):
    port = "5000" if "Host" in headers else "80"
    r = client.post("/api/settings", json={"subnet": "10.0.0.0/24"}, headers=headers,
                    environ_overrides={"SERVER_PORT": port})
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# 3. Quick scan never runs password tests
# ---------------------------------------------------------------------------

@pytest.fixture
def login_attempts(monkeypatch):
    """
    One host with SSH, Telnet and HTTP open, and spies at the point where
    each password test would first contact the device.
    """
    attempts: list = []

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def sendall(self, data: bytes) -> None:
            pass

        def recv(self, size: int) -> bytes:
            return b""

    def connect(address, timeout=None, **kwargs):
        if address[0] == TARGET and address[1] in OPEN_PORTS:
            return _Conn()
        raise socket.timeout()

    def no_dns(ip):
        raise socket.herror()

    class _SSHClient:
        def set_missing_host_key_policy(self, policy) -> None:
            pass

        def connect(self, **kwargs) -> None:
            attempts.append("ssh")

        def close(self) -> None:
            pass

    class _TelnetSocket:
        def __init__(self, *args) -> None:
            attempts.append("telnet")
            raise OSError("no real sockets in tests")

    def http_get(url, **kwargs):
        # Fingerprinting also uses device_http.get; only the checker's
        # calls (no User-Agent header) are password tests.
        if "headers" not in kwargs:
            attempts.append("http")
        import requests
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(socket, "gethostbyaddr", no_dns)
    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", lambda s: "10.0.0.2")
    # A whole fake module: other test files may have stubbed paramiko already.
    fake_paramiko = types.ModuleType("paramiko")
    fake_paramiko.SSHClient = _SSHClient
    fake_paramiko.AutoAddPolicy = object
    fake_paramiko.SSHException = type("SSHException", (Exception,), {})
    fake_paramiko.AuthenticationException = type(
        "AuthenticationException", (fake_paramiko.SSHException,), {}
    )
    fake_paramiko.BadAuthenticationType = type(
        "BadAuthenticationType", (fake_paramiko.AuthenticationException,), {}
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)
    monkeypatch.setattr("scanner.device_http.get", http_get)

    real_telnet = VulnerabilityChecker._test_telnet_credentials

    def telnet(self, ip_address, port=23):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(socket, "socket", _TelnetSocket)
            return real_telnet(self, ip_address, port)

    monkeypatch.setattr(VulnerabilityChecker, "_test_telnet_credentials", telnet)
    real_init = VulnerabilityChecker.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **{**kwargs, "attempt_delay": 0})

    monkeypatch.setattr(VulnerabilityChecker, "__init__", init)
    return attempts


def _scan(client, scan_type: str) -> dict:
    r = client.post("/api/scan/start", json={
        "scan_type": scan_type, "network_range": f"{TARGET}/32",
        "confirmed_range": f"{TARGET}/32",
    })
    assert r.status_code == 200
    deadline = time.time() + 15
    while time.time() < deadline:
        if not client.get("/api/scan/status").get_json()["running"]:
            break
        time.sleep(0.02)
    return client.get(f"/api/devices/{TARGET}").get_json()


@pytest.mark.parametrize("dry_run", [True, False])
def test_quick_scan_never_tests_passwords(client, login_attempts, dry_run):
    config.save({"dry_run": dry_run, "enable_cve_lookup": False})
    device = _scan(client, "quick")
    assert login_attempts == []
    kinds = {v["vuln_type"] for v in device["vulnerabilities"]}
    # Port findings stay; nothing claims a password test was or would be run.
    assert {"dangerous_port", "insecure_protocol"} <= kinds
    assert "default_credentials_check" not in kinds


def test_full_scan_still_tests_passwords_when_dry_run_is_off(
    client, login_attempts
):
    """Control: proves the spies above would notice a password test."""
    config.save({"dry_run": False, "enable_cve_lookup": False})
    _scan(client, "full")
    assert set(login_attempts) == {"ssh", "telnet", "http"}


def test_checker_can_run_without_credential_tests(login_attempts):
    ports = [PortInfo(p) for p in OPEN_PORTS]
    report = VulnerabilityChecker(test_credentials=False).check(
        DiscoveredDevice(TARGET), PortScanResult(TARGET, open_ports=ports)
    )
    assert login_attempts == []
    assert [v.vuln_type for v in report.vulnerabilities] == ["insecure_protocol"]


def test_quick_option_says_it_runs_no_password_tests(client):
    page = client.get("/").get_data(as_text=True)
    option = re.search(r'<option value="quick">(.*?)</option>', page).group(1)
    assert "no password tests" in option.lower()


# ---------------------------------------------------------------------------
# 4. Dry run is on unless a readable settings file turns it off
# ---------------------------------------------------------------------------

def test_dry_run_is_on_when_there_is_no_settings_file(client):
    assert config.load()["dry_run"] is True


@pytest.mark.parametrize("content", [
    b"", b'{"dry_run": fal', b"not json", b"[]", b"null", b"\xff\xfe\x00bad",
    b'{"subnet": "10.0.0.0/24"}',
    b'{"dry_run": null}', b'{"dry_run": 0}', b'{"dry_run": "false"}',
])
def test_dry_run_stays_on_unless_explicitly_false(client, tmp_path, content):
    (tmp_path / "config.json").write_bytes(content)
    assert config.load()["dry_run"] is True


def test_dry_run_can_be_turned_off_on_purpose(client, tmp_path):
    client.post("/api/settings", json={"dry_run": False})
    assert json.loads((tmp_path / "config.json").read_text())["dry_run"] is False
    assert config.load()["dry_run"] is False


def test_full_scan_with_no_settings_file_attempts_no_login(
    client, login_attempts
):
    device = _scan(client, "full")
    assert login_attempts == []
    assert "default_credentials_check" in {
        v["vuln_type"] for v in device["vulnerabilities"]
    }


def test_dry_run_box_is_ticked_before_settings_load(client):
    """If loading settings fails, saving the form must not turn it off."""
    page = client.get("/").get_data(as_text=True)
    box = re.search(r'<input id="setting-dryrun"[^>]*>', page).group(0)
    assert "checked" in box.split()


def test_dry_run_setting_says_what_it_holds_back(client):
    """Worded to be true whether the box is ticked or not."""
    page = " ".join(client.get("/").get_data(as_text=True).split())
    assert ("Recommended. While this is on, no passwords are tried and no CVEs "
            "are looked up. If you turn it off,") in page


def test_the_question_before_a_scan_warns_about_passwords(client):
    page = " ".join(client.get("/").get_data(as_text=True).split())
    warning = re.search(r'<p id="confirm-passwords"([^>]*)>(.*?)</p>', page)
    assert "hidden" in warning.group(1)
    assert "try default passwords on every device it finds" in warning.group(2)
    assert "at most 3 wrong tries per device" in warning.group(2)


# ---------------------------------------------------------------------------
# 5. A scan that will try passwords says so and asks first
# ---------------------------------------------------------------------------

NODE = shutil.which("node")

# Runs the real app.js against a minimal fake page. Prints what was asked,
# which requests were sent, and whether the settings warning is hidden.
APP_JS_HARNESS = """
const fs = require('fs'), vm = require('vm');
const { settings, answer } = JSON.parse(process.argv[2]);
const elements = {}, asked = [], posts = [], bodies = [];
function element(id) {
  const classes = new Set(['hidden']);
  return elements[id] ??= {
    value: '', checked: false, textContent: '', disabled: false,
    listeners: {}, setAttribute() {}, focus() {},
    addEventListener(name, fn) { this.listeners[name] = fn; },
    classList: {
      add: c => classes.add(c), remove: c => classes.delete(c),
      contains: c => classes.has(c),
      toggle(c, force) {
        const on = force === undefined ? !classes.has(c) : force;
        on ? classes.add(c) : classes.delete(c);
      },
    },
  };
}
const context = {
  document: {
    getElementById: id => id === 'detected-network' ? null : element(id),
    querySelectorAll: () => [] },
  window: {}, console,
  EventSource: function () { this.addEventListener = () => {}; },
  fetch: async (url, options) => {
    if (options) { posts.push(url); bodies.push(JSON.parse(options.body)); }
    return { ok: true, status: 200, json: async () => url === '/api/settings' ? settings : {} };
  },
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), context);
const settle = () => new Promise(resolve => setTimeout(resolve, 20));
const warningHidden = () =>
  element('password-warning').classList.contains('hidden');
(async () => {
  context.toggleSettings();
  await settle();
  const onLoad = warningHidden();
  element('setting-dryrun').checked = !element('setting-dryrun').checked;
  element('setting-dryrun').listeners.change();
  const afterDryRunFlipped = warningHidden();
  context.startScan();
  await settle();
  const shown = id => !element(id).classList.contains('hidden');
  if (shown('scan-confirm')) {
    asked.push({ range: element('confirm-range').textContent,
                 passwords: shown('confirm-passwords'), owner: shown('confirm-owner') });
    // The browser itself would refuse to send the form without the tick.
    context.confirmScan({ preventDefault() {} });
    await settle();
    if (element('confirm-box').required && posts.length) throw new Error('no tick');
    element('confirm-box').checked = true;
    if (answer) context.confirmScan({ preventDefault() {} }); else context.cancelScan();
    await settle();
  }
  const error = element('scan-error').textContent;
  console.log(JSON.stringify({ asked, posts, bodies, error, onLoad, afterDryRunFlipped }));
})();
"""


def _run_app_js(tmp_path: Path, depth: str, dry_run: bool, answer: bool,
                confirmed: tuple = (), subnet: str = "10.0.0.0/24") -> dict:
    harness = tmp_path / "harness.js"
    harness.write_text(APP_JS_HARNESS, encoding="utf-8")
    script = ROOT / "src" / "frontend" / "static" / "app.js"
    state = {"answer": answer, "settings": {
        "subnet": subnet, "scan_depth": depth, "dry_run": dry_run,
        "confirmed_ranges": confirmed,
    }}
    done = subprocess.run(
        [NODE, str(harness), json.dumps(state), str(script)],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


needs_node = pytest.mark.skipif(
    NODE is None, reason="needs Node to run app.js (tests only, not the app)")


@needs_node
@pytest.mark.parametrize("answer, posts", [
    (False, []), (True, ["/api/scan/start"]),
])
def test_scan_that_tries_passwords_asks_first(tmp_path, answer, posts):
    result = _run_app_js(tmp_path, "full", False, answer)
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": True, "owner": True}]
    assert result["posts"] == posts
    assert [b["confirmed_range"] for b in result["bodies"]] == ["10.0.0.0/24"] * answer


@needs_node
def test_passwords_are_asked_about_even_on_a_confirmed_network(tmp_path):
    result = _run_app_js(tmp_path, "full", False, False, ("10.0.0.0/24",))
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": True, "owner": False}]


@needs_node
@pytest.mark.parametrize("answer", [True, False])
def test_a_new_network_is_asked_about_even_in_a_dry_run(tmp_path, answer):
    result = _run_app_js(tmp_path, "full", True, answer, ("10.0.1.0/24",))
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": False, "owner": True}]
    assert len(result["posts"]) == answer


@needs_node
@pytest.mark.parametrize("depth, dry_run", [
    ("full", True), ("quick", True), ("quick", False),
])
def test_scan_that_tries_no_passwords_starts_without_asking(
    tmp_path, depth, dry_run
):
    result = _run_app_js(tmp_path, depth, dry_run, False, ("10.0.0.0/24",))
    assert result["asked"] == []
    assert result["posts"] == ["/api/scan/start"]


@needs_node
@pytest.mark.parametrize("depth, dry_run, on_load, after_flip", [
    ("full", False, "shown", "hidden"),
    ("full", True, "hidden", "shown"),
    ("quick", False, "hidden", "hidden"),
    ("quick", True, "hidden", "hidden"),
])
def test_settings_warning_follows_depth_and_dry_run(
    tmp_path, depth, dry_run, on_load, after_flip
):
    result = _run_app_js(tmp_path, depth, dry_run, False)
    assert result["onLoad"] is (on_load == "hidden")
    assert result["afterDryRunFlipped"] is (after_flip == "hidden")


def test_password_warning_is_on_the_page_and_hidden_at_first(client):
    page = " ".join(client.get("/").get_data(as_text=True).split())
    warning = re.search(r'<p id="password-warning"([^>]*)>(.*?)</p>', page)
    assert "hidden" in warning.group(1)
    assert "try default passwords on every device it finds" in warning.group(2)
