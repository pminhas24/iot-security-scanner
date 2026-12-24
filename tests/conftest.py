"""
Suite-wide guard: no test may touch the network or this computer's ARP table.
"""

import socket

import pytest

from scanner import arp_table


class RealSocketError(AssertionError):
    """A test tried to open a real socket."""


@pytest.fixture(autouse=True)
def no_real_network(request, monkeypatch):
    """
    Fail any test that creates a real socket (#27), including one whose
    code under test swallows the error: every attempt is recorded and
    checked again when the test ends.
    """
    attempts: list[str] = []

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
