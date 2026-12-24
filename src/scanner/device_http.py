"""
HTTP requests to scanned devices. Every one of them goes through get().

A scanned device is not trusted, so a request to it:
- carries nothing from this computer: no .netrc login, no proxy (#44)
- reads a limited amount, for a limited time (#46)
- stays on that device, whatever it redirects to (#46)
"""

import logging
import socket
import threading
from typing import Optional
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

logger = logging.getLogger(__name__)

# Enough for any login page or UPnP description.
MAX_BYTES = 512 * 1024
# For the whole request, redirects included. The timeout that requests
# takes starts again with every byte, so a slow device could hold it open.
MAX_SECONDS = 10.0
MAX_REDIRECTS = 4

_CHUNK = 8192


def get(
    url: str,
    timeout: float,
    auth: Optional[tuple[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
) -> requests.Response:
    """
    Fetch a page from a scanned device.

    With auth, redirects are not followed: each one would send the login
    again, and one attempt must be one login.

    Args:
        url: Address of the page, by IP.
        timeout: Longest wait for a connection or for the next data.
        auth: Optional HTTP Basic user name and password.
        headers: Extra request headers.

    Returns:
        The response, its content cut off at MAX_BYTES. A redirect that
        leads off the device is returned as it is.

    Raises:
        requests.exceptions.RequestException: As requests does, and a
            Timeout when MAX_SECONDS pass.
    """
    outcome: list = []
    connections = _Connections()

    def work() -> None:
        try:
            outcome.append(_fetch(url, timeout, auth, headers, connections))
        except BaseException as e:  # handed to the caller below
            outcome.append(e)

    # A thread, because nothing else bounds a server that sends its headers
    # one byte at a time. A daemon, so that it cannot keep the program open.
    worker = threading.Thread(target=work, name="device-http", daemon=True)
    worker.start()
    worker.join(MAX_SECONDS)
    if not outcome:
        connections.cut()
        raise requests.exceptions.Timeout(
            f"no complete answer from {url} within {MAX_SECONDS:g} s")
    if isinstance(outcome[0], BaseException):
        raise outcome[0]
    return outcome[0]


class _Connections:
    """The open connections of one request, so that a timeout can cut them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self.is_cut = False

    def add(self, sock: socket.socket) -> None:
        """Register a new connection; refuse it if time is already up, so
        that nothing, least of all a login, is sent late."""
        with self._lock:
            if not self.is_cut:
                self._sockets.append(sock)
                return
        sock.close()
        raise OSError("the request has already timed out")

    def cut(self) -> None:
        """End every connection; a read that is waiting returns at once."""
        with self._lock:
            self.is_cut = True
            for sock in self._sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # already closed, or handed over to its TLS wrapper


def _adapter(connections: _Connections) -> HTTPAdapter:
    """A transport that registers each connection before anything is sent."""
    class Http(HTTPConnection):
        def connect(self) -> None:
            super().connect()
            connections.add(self.sock)

    class Https(HTTPSConnection):
        def connect(self) -> None:
            super().connect()
            connections.add(self.sock)

    class HttpPool(HTTPConnectionPool):
        ConnectionCls = Http

    class HttpsPool(HTTPSConnectionPool):
        ConnectionCls = Https

    adapter = HTTPAdapter()
    adapter.poolmanager.pool_classes_by_scheme = {
        "http": HttpPool, "https": HttpsPool}
    return adapter


def same_host(url: str, other: str) -> bool:
    """
    True if both are plain http(s) addresses on one host, on any port.

    Uses the parser that also makes the connection: another one can read a
    different host from the same text. An address with a user name in it is
    refused, because requests would turn that into a login.
    """
    if any(c == "\\" or c.isspace() or not c.isprintable() for c in other):
        return False
    try:
        first, second = parse_url(url), parse_url(other)
    except LocationParseError:
        return False
    return (second.scheme in ("http", "https")
            and second.auth is None and "@" not in (second.netloc or "")
            and first.host is not None and first.host == second.host)


def _no_login(request: requests.PreparedRequest) -> requests.PreparedRequest:
    """An auth handler that adds nothing."""
    return request


def _fetch(
    url: str,
    timeout: float,
    auth: Optional[tuple[str, str]],
    headers: Optional[dict[str, str]],
    connections: _Connections,
) -> requests.Response:
    with requests.Session() as session:
        session.trust_env = False
        for scheme in ("http://", "https://"):
            session.mount(scheme, _adapter(connections))
        # requests looks at redirects even when told not to follow them, and
        # fails on a malformed one.
        session.get_redirect_target = lambda _response: None
        for redirects_left in range(MAX_REDIRECTS, -1, -1):
            response = session.get(
                url, auth=auth or _no_login, headers=headers, timeout=timeout,
                verify=False, allow_redirects=False, stream=True,
            )
            location = response.headers.get("Location")
            if auth or not redirects_left or not (
                    response.is_redirect and location):
                break
            try:
                target = urljoin(url, location)
            except ValueError:
                break
            if connections.is_cut or not same_host(url, target):
                logger.debug(f"Not following {url} to {location}")
                break
            response.close()
            url = target
        body = b""
        for chunk in response.iter_content(_CHUNK):
            body += chunk
            if len(body) >= MAX_BYTES or connections.is_cut:
                break
        response.close()
        # What .content and .text are made from.
        response._content = body[:MAX_BYTES]
        response._content_consumed = True
        return response
