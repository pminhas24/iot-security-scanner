"""
Fake SSH, Telnet and web services for the password-check tests.

Nothing here opens a connection. Each fake records every login it is sent,
in order, so a test can count them.
"""

import io
import socket
from typing import Callable, Optional

import paramiko
import pytest
import requests

# Decides whether a login is accepted, or returns an HTTP status code.
Accept = Callable[[str, str], object]


def reject_all(username: str, password: str) -> bool:
    return False


class Logins:
    """What the fake services were sent."""

    def __init__(self) -> None:
        self.ssh: list[tuple[str, str]] = []
        self.telnet: list[tuple[str, str]] = []
        self.http: list[tuple[str, str]] = []
        self.sleeps: list[float] = []
        self.connections = 0

    @property
    def total(self) -> int:
        return len(self.ssh) + len(self.telnet) + len(self.http)


def install(
    monkeypatch: pytest.MonkeyPatch,
    ssh: Accept = reject_all,
    telnet: Accept = reject_all,
    http: Accept = reject_all,
    telnet_refusal: bytes = b"\r\nLogin incorrect\r\nlogin: ",
    telnet_welcome: bytes = b"\r\nBusyBox v1.19\r\n# ",
    http_headers: Optional[dict[str, str]] = None,
    http_refusal: int = 401,
    http_open_status: int = 401,
) -> Logins:
    """Replace the three network layers the password check uses."""
    logins = Logins()

    class FakeSSHClient:
        def set_missing_host_key_policy(self, _policy: object) -> None:
            pass

        def connect(self, username: str, password: str, **_kw: object) -> None:
            logins.connections += 1
            logins.ssh.append((username, password))
            outcome = ssh(username, password)
            if isinstance(outcome, Exception):
                raise outcome
            if not outcome:
                raise paramiko.AuthenticationException("no")

        def close(self) -> None:
            pass

    class FakeTelnetSocket:
        def __init__(self, *_args: object, **_kw: object) -> None:
            self._reply = b"router login: "
            self._sent: list[str] = []

        def settimeout(self, _seconds: float) -> None:
            pass

        def connect(self, _address: tuple) -> None:
            logins.connections += 1

        def recv(self, _size: int) -> bytes:
            reply, self._reply = self._reply, b""
            if not reply:
                raise socket.timeout()
            return reply

        def sendall(self, data: bytes) -> None:
            self._sent.append(data.decode().strip())
            if len(self._sent) == 1:
                self._reply = b"Password: "
                return
            username, password = self._sent
            logins.telnet.append((username, password))
            outcome = telnet(username, password)
            if isinstance(outcome, Exception):
                raise outcome
            self._reply = telnet_welcome if outcome else telnet_refusal

        def close(self) -> None:
            pass

    def fake_request(_session: object, method: str, url: str,
                     auth: object = None, **_kw: object) -> requests.Response:
        logins.connections += 1
        response = requests.Response()
        response.url = url
        response.raw = io.BytesIO(b"")
        response.headers.update(
            {"WWW-Authenticate": 'Basic realm="x"'} if http_headers is None
            else http_headers)
        if not isinstance(auth, tuple):
            response.status_code = http_open_status
            return response
        logins.http.append(auth)
        outcome = http(*auth)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is True:
            response.status_code = 200
        elif outcome is False:
            response.status_code = http_refusal
        else:
            response.status_code = int(outcome)
        return response

    monkeypatch.setattr(paramiko, "SSHClient", FakeSSHClient)
    monkeypatch.setattr(socket, "socket", FakeTelnetSocket)
    monkeypatch.setattr(requests.Session, "request", fake_request)
    monkeypatch.setattr("time.sleep", logins.sleeps.append)
    return logins
