"""
Requests to scanned devices: no credentials or proxies from this computer
(#44), a cap on size and time, and never another host (#46).

The transport adapter is replaced, so the real requests.Session runs but
nothing is ever sent.
"""

import io
import socket
import threading
import time

import pytest
import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection
from urllib3.util import parse_url

from login_fakes import install
from scanner import cve_lookup, device_http
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.vulnerability_checker import VulnerabilityChecker

IP = "192.168.1.9"


class Wire:
    """Records requests and answers them from `pages` (url -> response)."""

    def __init__(self) -> None:
        self.sent: list[requests.PreparedRequest] = []
        self.proxies: list[dict] = []
        self.pages: dict[str, tuple[int, dict, object]] = {}

    @property
    def urls(self) -> list[str]:
        return [r.url for r in self.sent]

    def send(self, _adapter: HTTPAdapter, request: requests.PreparedRequest,
             proxies: object = None, **_kw: object) -> requests.Response:
        self.sent.append(request)
        self.proxies.append(dict(proxies or {}))
        status, headers, body = self.pages.get(request.url, (200, {}, b"ok"))
        response = requests.Response()
        response.status_code = status
        response.headers.update(headers)
        response.url = request.url
        response.request = request
        response.raw = io.BytesIO(body) if isinstance(body, bytes) else body
        return response


@pytest.fixture
def wire(monkeypatch) -> Wire:
    wire = Wire()
    monkeypatch.setattr(HTTPAdapter, "send",
                        lambda self, request, **kw: wire.send(self, request, **kw))
    monkeypatch.setattr(cve_lookup, "_throttle", lambda: None)
    return wire


@pytest.fixture
def secrets_in_environment(monkeypatch, tmp_path) -> None:
    netrc = tmp_path / "netrc"
    netrc.write_text("default login me password private\n")
    monkeypatch.setenv("NETRC", str(netrc))
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    # What this computer has set must not matter. The lower-case names win over
    # the others, except on Windows, where the two are the same variable.
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://proxy.example:3128")


def upnp_reply(monkeypatch, location: str, sender: str = IP) -> None:
    class FakeSocket:
        def __enter__(self) -> "FakeSocket":
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def settimeout(self, _seconds: float) -> None:
            pass

        def sendto(self, _data: bytes, _address: tuple) -> None:
            pass

        def recvfrom(self, _size: int) -> tuple[bytes, tuple]:
            return f"HTTP/1.1 200 OK\r\nLOCATION: {location}\r\n".encode(), (sender, 1900)

        def close(self) -> None:
            pass

    monkeypatch.setattr(socket, "socket", lambda *_a: FakeSocket())


# --- #44 -----------------------------------------------------------------------

@pytest.mark.parametrize("probe", [
    lambda: DeviceFingerprinter()._probe_http_headers(IP),
    lambda: DeviceFingerprinter()._probe_upnp(IP),
    lambda: VulnerabilityChecker(attempt_delay=0)._test_http_credentials(IP, 80),
])
def test_devices_get_no_credentials_or_proxy_from_this_computer(
        monkeypatch, wire, secrets_in_environment, probe):
    upnp_reply(monkeypatch, f"http://{IP}:80/desc.xml")
    probe()
    assert wire.sent
    assert all("Authorization" not in r.headers for r in wire.sent)
    assert not any(wire.proxies)


def test_nvd_uses_the_proxy_but_never_netrc(wire, secrets_in_environment):
    wire.pages[cve_lookup.NVD_API_URL + "?x=1"] = (200, {}, b'{"vulnerabilities": []}')
    cve_lookup._query_nvd({"x": "1"})
    assert "Authorization" not in wire.sent[0].headers
    assert wire.proxies[0]["https"] == "http://proxy.example:3128"


def test_nvd_redirects_are_not_followed(wire, monkeypatch):
    # The API key is a header of ours, which requests would send along.
    monkeypatch.setenv("NVD_API_KEY", "secret")
    wire.pages[cve_lookup.NVD_API_URL + "?x=1"] = (
        302, {"Location": "https://elsewhere.example/"}, b"")
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup._query_nvd({"x": "1"})
    assert len(wire.sent) == 1


# --- #46: size and time ---------------------------------------------------------

class Endless(io.RawIOBase):
    def __init__(self, pause: float = 0) -> None:
        super().__init__()
        self.pause, self.served = pause, 0

    def read(self, size: int = -1) -> bytes:
        time.sleep(self.pause)
        self.served += size
        return b"x" * size


def test_a_response_is_cut_off_at_the_size_cap(wire):
    body = Endless()
    wire.pages[f"http://{IP}/"] = (200, {}, body)
    response = device_http.get(f"http://{IP}/", timeout=5)
    assert len(response.content) == device_http.MAX_BYTES
    assert body.served <= device_http.MAX_BYTES + 65536


def test_a_response_that_never_ends_is_dropped_at_the_time_cap(wire, monkeypatch):
    monkeypatch.setattr(device_http, "MAX_SECONDS", 0.2)
    wire.pages[f"http://{IP}/"] = (200, {}, Endless(pause=0.05))
    start = time.monotonic()
    with pytest.raises(requests.exceptions.Timeout):
        device_http.get(f"http://{IP}/", timeout=5)
    assert time.monotonic() - start < 2


def test_headers_that_never_end_are_dropped_too(monkeypatch):
    monkeypatch.setattr(device_http, "MAX_SECONDS", 0.2)
    monkeypatch.setattr(HTTPAdapter, "send", lambda *_a, **_kw: time.sleep(3))
    start = time.monotonic()
    with pytest.raises(requests.exceptions.Timeout):
        device_http.get(f"http://{IP}/", timeout=5)
    assert time.monotonic() - start < 2


# --- #46: staying on the device ----------------------------------------------------

@pytest.mark.parametrize("target", [
    "http://evil.example/", "//192.168.1.1/", "https://192.168.1.10/",
    f"http://{IP}@evil.example/", "file:///etc/passwd", "http://["])
def test_a_redirect_to_another_host_is_not_followed(wire, target):
    wire.pages[f"http://{IP}/"] = (302, {"Location": target}, b"")
    assert device_http.get(f"http://{IP}/", timeout=5).status_code == 302
    assert wire.urls == [f"http://{IP}/"]


def test_a_redirect_on_the_same_device_is_followed(wire):
    wire.pages[f"http://{IP}/"] = (302, {"Location": "/login"}, b"")
    wire.pages[f"http://{IP}/login"] = (
        301, {"Location": f"https://{IP}:8443/x"}, b"")
    assert device_http.get(f"http://{IP}/", timeout=5).url == f"https://{IP}:8443/x"


def test_a_redirect_loop_ends(wire):
    wire.pages[f"http://{IP}/"] = (302, {"Location": "/"}, b"")
    device_http.get(f"http://{IP}/", timeout=5)
    assert len(wire.sent) == 1 + device_http.MAX_REDIRECTS


def test_one_login_attempt_is_one_request(wire):
    # Following a redirect would send the login again.
    url = f"http://{IP}:80/admin"
    wire.pages[f"http://{IP}:80/"] = (302, {"Location": "/admin"}, b"")
    wire.pages[url] = (401, {"WWW-Authenticate": "Basic"}, b"")

    class Redirecting(dict):
        def get(self, key: str, default: object = None) -> object:
            if "Authorization" in wire.sent[-1].headers:
                return 302, {"Location": "/admin"}, b""
            return super().get(key, default)

    wire.pages = Redirecting(wire.pages)
    VulnerabilityChecker(attempt_delay=0)._test_http_credentials(IP, 80)
    logins = [r for r in wire.sent if "Authorization" in r.headers]
    assert 1 <= len(logins) <= 3
    assert {r.url for r in logins} == {url}


@pytest.mark.parametrize("location, sender, fetched", [
    (f"http://{IP}:49152/desc.xml", IP, True),
    ("http://192.168.1.1/desc.xml", IP, False),
    ("http://evil.example/desc.xml", IP, False),
    (f"http://{IP}@evil.example/desc.xml", IP, False),
    ("http://[/desc.xml", IP, False),
    (f"http://{IP}:49152/desc.xml", "192.168.1.66", False),
])
def test_upnp_location_must_be_on_the_device(
        monkeypatch, wire, location, sender, fetched):
    upnp_reply(monkeypatch, location, sender)
    DeviceFingerprinter()._probe_upnp(IP)
    assert wire.urls == ([location] if fetched else [])


def test_urllib3_is_recent_enough():
    with open("requirements.txt", encoding="utf-8") as f:
        pins = dict(line.strip().split("==") for line in f if "==" in line)
    assert tuple(map(int, pins["urllib3"].split("."))) >= (2, 8, 0)


# --- Found in review -----------------------------------------------------------

TRICKS = [
    "http://192.168.1.1\\@" + IP + "/x",      # urlsplit and urllib3 disagree
    "//192.168.1.1\\@" + IP + "/x",
    f"http://admin:guess@{IP}/x",             # would become a login
    f"//admin@{IP}/x",
    f"http://{IP}\t@192.168.1.1/x",
]


@pytest.mark.parametrize("target", TRICKS)
@pytest.mark.parametrize("probe", [
    lambda: DeviceFingerprinter()._probe_http_headers(IP),
    lambda: VulnerabilityChecker(attempt_delay=0)._test_http_credentials(IP, 80),
])
def test_a_tricky_redirect_reaches_no_other_host_and_logs_in_nowhere(
        wire, target, probe):
    class Always(dict):
        def get(self, _key: str, _default: object = None) -> object:
            return 302, {"Location": target}, b""

    wire.pages = Always()
    probe()
    assert wire.sent
    for request in wire.sent:
        assert parse_url(request.url).host == IP
        assert "Authorization" not in request.headers


@pytest.mark.parametrize("target", [t for t in TRICKS if t.startswith("http") and "\t" not in t])
def test_a_tricky_upnp_location_is_ignored(monkeypatch, wire, target):
    upnp_reply(monkeypatch, target)
    DeviceFingerprinter()._probe_upnp(IP)
    assert wire.sent == []


@pytest.mark.parametrize("status", [200, 301, 302, 303, 307, 308])
def test_a_good_login_may_be_answered_with_any_redirect(monkeypatch, status):
    install(monkeypatch,
            http=lambda u, p: status if (u, p) == ("admin", "admin") else 401)
    found = VulnerabilityChecker()._test_http_credentials(IP, 80)
    assert [v.vuln_type for v in found] == ["default_credentials"]


class SilentSocket:
    """Accepts anything and never answers until it is shut down."""

    def __init__(self) -> None:
        self.sent = b""
        self.shut = threading.Event()

    def makefile(self, *_a: object, **_kw: object) -> io.BufferedReader:
        shut = self.shut

        class Raw(io.RawIOBase):
            def readable(self) -> bool:
                return True

            def readinto(self, _buffer: object) -> int:
                shut.wait(10)
                return 0

        return io.BufferedReader(Raw())

    def sendall(self, data: bytes) -> None:
        if self.shut.is_set():
            raise OSError("shut down")
        self.sent += data

    def settimeout(self, _seconds: float) -> None:
        pass

    def shutdown(self, _how: int) -> None:
        self.shut.set()

    def close(self) -> None:
        self.shut.set()


def workers() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "device-http"]


def test_a_timeout_ends_the_connection_and_its_thread(monkeypatch):
    sock = SilentSocket()
    earlier = workers()     # another test may have left one sleeping
    monkeypatch.setattr(device_http, "MAX_SECONDS", 0.2)
    monkeypatch.setattr(HTTPConnection, "_new_conn", lambda self: sock)
    with pytest.raises(requests.exceptions.Timeout):
        device_http.get(f"http://{IP}/", timeout=5)
    mine = [w for w in workers() if w not in earlier]
    for worker in mine:
        worker.join(2)
    assert sock.shut.is_set() and not any(w.is_alive() for w in mine)


def test_a_login_is_never_sent_after_its_timeout(monkeypatch):
    sock = SilentSocket()

    def slow_connect(_self: object) -> SilentSocket:
        time.sleep(0.5)
        return sock

    monkeypatch.setattr(device_http, "MAX_SECONDS", 0.1)
    monkeypatch.setattr(HTTPConnection, "_new_conn", slow_connect)
    with pytest.raises(requests.exceptions.Timeout):
        device_http.get(f"http://{IP}/", timeout=5, auth=("admin", "admin"))
    for worker in workers():
        worker.join(2)
    assert sock.sent == b""
