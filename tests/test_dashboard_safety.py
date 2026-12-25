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
    config.save({"try_passwords": False, "subnet": "10.0.0.0/24"})
    r = client.post(path, data='{"try_passwords": true}', content_type=content_type)
    assert r.status_code == 415
    assert no_scan == []
    assert config.load()["try_passwords"] is False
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
    r = client.post(path, json={"try_passwords": True}, headers={"Origin": origin})
    assert r.status_code == 403
    assert no_scan == []
    assert config.load()["try_passwords"] is False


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


@pytest.mark.parametrize("try_passwords", [True, False])
def test_quick_scan_never_tests_passwords(client, login_attempts, try_passwords):
    config.save({"try_passwords": try_passwords, "enable_cve_lookup": False})
    device = _scan(client, "quick")
    assert login_attempts == []
    kinds = {v["vuln_type"] for v in device["vulnerabilities"]}
    # Port findings stay; nothing claims a password test was or would be run.
    assert {"dangerous_port", "insecure_protocol"} <= kinds
    assert "default_credentials_check" not in kinds


def test_full_scan_tests_passwords_when_that_is_turned_on(
    client, login_attempts
):
    """Control: proves the spies above would notice a password test."""
    config.save({"try_passwords": True, "enable_cve_lookup": False})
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
# 4. No passwords are tried unless the user turned that on
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("content", [
    None, b"", b'{"try_passwords": tru', b"not json", b"[]", b"null",
    b"\xff\xfe\x00bad", b'{"subnet": "10.0.0.0/24"}',
    b'{"try_passwords": null}', b'{"try_passwords": 1}',
    b'{"try_passwords": "true"}', b'{"try_passwords": [true]}',
    # Older versions. v0.1.0 saved "dry_run": false without being asked, so
    # it does not say that the user wanted passwords to be tried.
    b'{"dry_run": false}', b'{"dry_run": true}',
    b'{"dry_run": false, "scan_depth": "full", "enable_cve_lookup": true}',
])
def test_only_an_explicit_true_tries_passwords(
        client, login_attempts, tmp_path, content):
    if content is not None:
        (tmp_path / "config.json").write_bytes(content)
    assert config.load()["try_passwords"] is False
    assert client.get("/api/settings").get_json()["try_passwords"] is False


@pytest.mark.parametrize("old", [True, False])
def test_a_full_scan_with_old_settings_attempts_no_login(
        client, login_attempts, tmp_path, old):
    (tmp_path / "config.json").write_text(json.dumps(
        {"dry_run": old, "enable_cve_lookup": False}))
    device = _scan(client, "full")
    assert login_attempts == []
    assert device["password_check"] == (
        "Password check: skipped (turned off in Settings)")


def test_an_old_page_cannot_turn_passwords_on(client):
    """A page still open from an older version sends dry_run."""
    client.post("/api/settings", json={"dry_run": False})
    assert config.load()["try_passwords"] is False


def test_passwords_can_be_turned_on_on_purpose(client, tmp_path):
    client.post("/api/settings", json={"try_passwords": True})
    saved = json.loads((tmp_path / "config.json").read_text())
    assert saved["try_passwords"] is True and "dry_run" not in saved
    assert config.load()["try_passwords"] is True


def test_a_network_confirmed_under_dry_run_is_asked_about_again(client, tmp_path):
    """The question then did not say that anything is sent to NVD."""
    (tmp_path / "config.json").write_text(json.dumps({
        "dry_run": True, "confirmed_ranges": ["10.0.0.0/24"]}))
    assert client.get("/api/settings").get_json()["confirmed_ranges"] == []
    config.confirm_range("10.0.0.0/24")
    assert config.load()["confirmed_ranges"] == ["10.0.0.0/24"]


@pytest.mark.parametrize("stored, used", [
    ("{}", True), ('{"enable_cve_lookup": true}', True),
    ('{"enable_cve_lookup": false}', False),
    ('{"enable_cve_lookup": "false"}', False),
    ('{"enable_cve_lookup": null}', False),
    ('{"dry_run": true}', True), ('{"dry_run": true, "enable_cve_lookup": false}', False),
])
def test_the_cve_check_is_on_unless_it_was_turned_off(client, tmp_path, stored, used):
    (tmp_path / "config.json").write_text(stored)
    assert config.load()["enable_cve_lookup"] is used


def test_full_scan_with_no_settings_file_attempts_no_login(
    client, login_attempts, monkeypatch
):
    monkeypatch.setattr("scanner.cve_cache.lookup_cves", lambda *a, **k: [])
    device = _scan(client, "full")
    assert login_attempts == []
    assert "default_credentials_check" not in {
        v["vuln_type"] for v in device["vulnerabilities"]
    }


def _page(client) -> str:
    return " ".join(client.get("/").get_data(as_text=True).split())


def test_the_password_box_is_not_ticked_and_replaces_dry_run(client):
    page = _page(client)
    box = re.search(r'<input id="setting-passwords"[^>]*>', page).group(0)
    assert "checked" not in box
    assert "<span>Try default passwords</span>" in page
    assert "dry run" not in page.lower() and "setting-dryrun" not in page


def test_the_password_setting_says_what_it_does(client):
    text = re.search(r'<p id="passwords-help"[^>]*>(.*?)</p>', _page(client)).group(1)
    for plain in ("Off by default", "factory passwords", "at most 3 wrong", "Full"):
        assert plain in text
    assert "CVE" not in text  # that is the other box


def test_the_question_says_whether_passwords_and_nvd_are_used(client):
    page = _page(client)

    def line(name: str) -> str:
        return re.search(rf'<p id="{name}"[^>]*>(.*?)</p>', page).group(1)

    assert "will not try any passwords" in line("confirm-no-passwords")
    sent = line("confirm-cve")
    assert "names and versions" in sent and "nvd.nist.gov" in sent
    assert "not looked up" in line("confirm-no-cve")
    assert "nothing is sent to nvd.nist.gov" in line("confirm-no-cve")


@pytest.mark.parametrize("name", ["app.css", "../styles/app.css"])
def test_the_question_has_room_between_its_parts(client, name):
    css = (ROOT / "src" / "frontend" / "static" / name).read_text("utf-8")
    assert re.search(r"\.confirm-parts\s*\{[^}]*gap:", css)
    assert re.search(r'<form [^>]*class="[^"]*confirm-parts', _page(client))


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
const { settings, answer, save, unconfirmed } = JSON.parse(process.argv[2]);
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
    if (unconfirmed && url === '/api/scan/start' && !bodies.at(-1).confirmed_range)
      return { ok: false, status: 428, json: async () => (
        { needs_confirmation: true, network_range: unconfirmed }) };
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
  if (save) {
    context.saveSettings({ preventDefault() {} });
    await settle();
    console.log(JSON.stringify({ posts, bodies }));
    return;
  }
  const onLoad = warningHidden();
  element('setting-passwords').checked = !element('setting-passwords').checked;
  element('setting-passwords').listeners.change();
  const afterFlip = warningHidden();
  context.startScan();
  await settle();
  const shown = id => !element(id).classList.contains('hidden');
  while (shown('scan-confirm')) {
    const before = posts.length;
    asked.push({ range: element('confirm-range').textContent,
                 passwords: shown('confirm-passwords'), owner: shown('confirm-owner'),
                 cve: shown('confirm-cve') });
    // Exactly one of each pair of sentences is shown.
    for (const what of ['passwords', 'cve'])
      if (shown(`confirm-${what}`) === shown(`confirm-no-${what}`)) throw new Error(what);
    // The browser itself would refuse to send the form without the tick.
    if (element('confirm-box').required) {
      context.confirmScan({ preventDefault() {} });
      await settle();
      if (posts.length > before) throw new Error('no tick');
    }
    element('confirm-box').checked = true;
    if (answer) context.confirmScan({ preventDefault() {} }); else context.cancelScan();
    await settle();
  }
  const error = element('scan-error').textContent;
  console.log(JSON.stringify({ asked, posts, bodies, error, onLoad, afterFlip }));
})();
"""


def _run_app_js(tmp_path: Path, depth: str, try_passwords: bool, answer: bool,
                confirmed: tuple = (), subnet: str = "10.0.0.0/24",
                cve: bool = True, **state: object) -> dict:
    harness = tmp_path / "harness.js"
    harness.write_text(APP_JS_HARNESS, encoding="utf-8")
    script = ROOT / "src" / "frontend" / "static" / "app.js"
    state |= {"answer": answer, "settings": {
        "subnet": subnet, "scan_depth": depth,
        "try_passwords": try_passwords, "enable_cve_lookup": cve,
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
    result = _run_app_js(tmp_path, "full", True, answer)
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": True, "owner": True, "cve": True}]
    assert result["posts"] == posts
    assert [b["confirmed_range"] for b in result["bodies"]] == ["10.0.0.0/24"] * answer


@needs_node
@pytest.mark.parametrize("cve", [True, False])
@pytest.mark.parametrize("tries", [True, False])
def test_saving_the_form_unchanged_changes_neither_box(tmp_path, tries, cve):
    sent, = _run_app_js(tmp_path, "full", tries, True, cve=cve, save=True)["bodies"]
    assert sent["try_passwords"] is tries and sent["enable_cve_lookup"] is cve


@needs_node
@pytest.mark.parametrize("cve", [True, False])
@pytest.mark.parametrize("tries", [True, False])
def test_the_question_asked_by_the_server_says_the_same(tmp_path, tries, cve):
    """The server can ask for a confirmation the page thought it had."""
    result = _run_app_js(tmp_path, "full", tries, True, ("10.0.0.0/24",), cve=cve,
                         unconfirmed="10.0.0.0/24")
    assert result["asked"][-1] == {
        "range": "10.0.0.0/24", "passwords": tries, "owner": True, "cve": cve}
    assert len(result["bodies"]) == 2
    for sent in result["bodies"]:
        assert sent["tries_passwords"] is tries and sent["looks_up_cves"] is cve


@needs_node
def test_passwords_are_asked_about_even_on_a_confirmed_network(tmp_path):
    result = _run_app_js(tmp_path, "full", True, False, ("10.0.0.0/24",))
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": True, "owner": False, "cve": True}]


@needs_node
@pytest.mark.parametrize("cve", [True, False])
@pytest.mark.parametrize("answer", [True, False])
def test_a_new_network_is_asked_about_even_without_passwords(tmp_path, answer, cve):
    result = _run_app_js(
        tmp_path, "full", False, answer, ("10.0.1.0/24",), cve=cve)
    assert result["asked"] == [
        {"range": "10.0.0.0/24", "passwords": False, "owner": True, "cve": cve}]
    assert len(result["posts"]) == answer
    assert [b["looks_up_cves"] for b in result["bodies"]] == [cve] * answer


@needs_node
@pytest.mark.parametrize("depth, try_passwords", [
    ("full", False), ("quick", True), ("quick", False),
])
def test_scan_that_tries_no_passwords_starts_without_asking(
    tmp_path, depth, try_passwords
):
    result = _run_app_js(tmp_path, depth, try_passwords, False, ("10.0.0.0/24",))
    assert result["asked"] == []
    assert result["posts"] == ["/api/scan/start"]


@needs_node
@pytest.mark.parametrize("depth, try_passwords, on_load, after_flip", [
    ("full", True, "shown", "hidden"),
    ("full", False, "hidden", "shown"),
    ("quick", False, "hidden", "hidden"),
    ("quick", True, "hidden", "hidden"),
])
def test_settings_warning_follows_depth_and_password_box(
    tmp_path, depth, try_passwords, on_load, after_flip
):
    result = _run_app_js(tmp_path, depth, try_passwords, False)
    assert result["onLoad"] is (on_load == "hidden")
    assert result["afterFlip"] is (after_flip == "hidden")


def test_password_warning_is_on_the_page_and_hidden_at_first(client):
    page = " ".join(client.get("/").get_data(as_text=True).split())
    warning = re.search(r'<p id="password-warning"([^>]*)>(.*?)</p>', page)
    assert "hidden" in warning.group(1)
    assert "try default passwords on every device it finds" in warning.group(2)
