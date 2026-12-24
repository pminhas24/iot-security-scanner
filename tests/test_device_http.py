"""
Requests to scanned devices: no credentials or proxies from this computer
(#44), a cap on size and time, and never another host (#46).

The transport adapter is replaced, so the real requests.Session runs but
nothing is ever sent.
"""

import io
import socket
import time

import pytest
import requests
from requests.adapters import HTTPAdapter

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
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)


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
