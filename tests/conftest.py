"""
Suite-wide guard: no test may touch the network or this computer's ARP table.

Tests marked "loopback" may use real sockets on 127.0.0.1, to start the
dashboard and talk to it.
"""

import socket

import pytest

import app_paths
from scanner import arp_table


class RealSocketError(AssertionError):
    """A test tried to open a real socket."""


@pytest.fixture(autouse=True)
def own_password_lock(tmp_path_factory, monkeypatch) -> None:
    """Keep tests apart from each other and from real scans."""
    folder = tmp_path_factory.mktemp("lock")
    monkeypatch.setattr(app_paths, "_lock_folder", lambda: folder)


@pytest.fixture(autouse=True)
def no_real_network(request, monkeypatch):
    """
    Fail any test that creates a real socket (#27), including one whose
    code under test swallows the error: every attempt is recorded and
    checked again when the test ends.
    """
    attempts: list[str] = []
    if "loopback" in request.keywords:
        class LoopbackSocket(socket.socket):
            def _check(self, address: tuple) -> None:
                if address[0] != "127.0.0.1":
                    attempts.append(f"address {address}")
                    raise RealSocketError(f"{address} is not this computer")

            def connect(self, address: tuple) -> None:
                self._check(address)
                super().connect(address)

            def bind(self, address: tuple) -> None:
                self._check(address)
                super().bind(address)

        monkeypatch.setattr(socket, "socket", LoopbackSocket)
        yield attempts
        assert attempts == [], "this test left this computer"
        return

    class GuardedSocket(socket.socket):
        def __init__(self, *args: object, **kwargs: object) -> None:
            attempts.append(f"socket{args}")
            raise RealSocketError("a test tried to open a real socket")

    monkeypatch.setattr(socket, "socket", GuardedSocket)

    def refuse_lookup(*args: object, **_kwargs: object) -> None:
        attempts.append(f"name lookup {args}")
        raise RealSocketError("a test tried a real name lookup")

    for name in ("gethostbyaddr", "gethostbyname", "gethostbyname_ex",
                 "getaddrinfo"):
        monkeypatch.setattr(socket, name, refuse_lookup)

    if "real_arp_reader" not in request.keywords:
        monkeypatch.setattr(arp_table, "read_neighbours", lambda: {})

    yield attempts
    if "expects_socket_attempt" not in request.keywords:
        assert attempts == [], "this test reached for the real network"
