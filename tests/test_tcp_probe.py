"""
Tests for the TCP probe — the one module that owns socket semantics.

This is the *only* test module that patches socket.create_connection.
The probe maps a connect attempt to a tri-state:

    connect succeeds        -> ProbeResult.OPEN
    ConnectionRefusedError  -> ProbeResult.REFUSED   (RST: host up, port closed)
    timeout / OSError       -> ProbeResult.CLOSED    (no usable response)

Callers own the *policy* over these results (liveness reads REFUSED as
"host up", the port scan reads it as "port closed") and are tested
against a fake probe at their own seam — never against a real socket.
"""

import os
import socket
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')
sys.path.insert(0, SRC)

# Register a lightweight 'scanner' package stub before importing tcp_probe
# so we skip scanner/__init__.py, which eagerly imports
# vulnerability_checker (paramiko/requests) that this stdlib-only probe
# does not need.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner import tcp_probe as tp_mod  # noqa: E402
from scanner.tcp_probe import probe, ProbeResult, read_banner  # noqa: E402


class _Conn:
    """Minimal context-manager stand-in for a live socket connection."""

    def __enter__(self) -> "_Conn":
        return self

    def __exit__(self, *a) -> bool:
        return False


class _FakeSocket(_Conn):
    """Fake connected socket recording sendall() and scripting recv()."""

    def __init__(self, recv_value: bytes = b"", recv_error: Exception = None) -> None:
        self.sent: bytes = b""
        self._recv_value = recv_value
        self._recv_error = recv_error

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv(self, bufsize: int) -> bytes:
        if self._recv_error is not None:
            raise self._recv_error
        return self._recv_value[:bufsize]


def test_open_on_successful_connect(monkeypatch) -> None:
    monkeypatch.setattr(
        tp_mod.socket, "create_connection",
        lambda addr, timeout=None: _Conn(),
    )
    assert probe("192.168.1.5", 80, 0.5) is ProbeResult.OPEN


def test_refused_on_rst(monkeypatch) -> None:
    def _refused(addr, timeout=None):
        raise ConnectionRefusedError()

    monkeypatch.setattr(tp_mod.socket, "create_connection", _refused)
    assert probe("192.168.1.5", 80, 0.5) is ProbeResult.REFUSED


def test_closed_on_timeout(monkeypatch) -> None:
    def _timeout(addr, timeout=None):
        raise socket.timeout()

    monkeypatch.setattr(tp_mod.socket, "create_connection", _timeout)
    assert probe("192.168.1.5", 80, 0.5) is ProbeResult.CLOSED


def test_closed_on_unreachable(monkeypatch) -> None:
    # A no-route / unreachable OSError is "no usable response" -> CLOSED,
    # distinct from an RST, which is REFUSED.
    def _unreachable(addr, timeout=None):
        raise OSError("network is unreachable")

    monkeypatch.setattr(tp_mod.socket, "create_connection", _unreachable)
    assert probe("192.168.1.5", 80, 0.5) is ProbeResult.CLOSED


def test_tristate_members_are_distinct() -> None:
    assert len({ProbeResult.OPEN, ProbeResult.CLOSED, ProbeResult.REFUSED}) == 3


# --- read_banner ------------------------------------------------------------


def test_read_banner_passive_port_reads_without_sending(monkeypatch) -> None:
    fake = _FakeSocket(recv_value=b"SSH-2.0-OpenSSH_8.9p1\r\n")
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    result = read_banner("192.168.1.5", 22, 0.5)
    assert result == b"SSH-2.0-OpenSSH_8.9p1\r\n"
    assert fake.sent == b""


def test_read_banner_active_probe_port_sends_minimal_get(monkeypatch) -> None:
    fake = _FakeSocket(recv_value=b"HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n")
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    result = read_banner("192.168.1.5", 80, 0.5)
    assert result == b"HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n"
    assert fake.sent == b"GET / HTTP/1.0\r\nHost: 192.168.1.5\r\n\r\n"


def test_read_banner_unclassified_port_takes_passive_path(monkeypatch) -> None:
    fake = _FakeSocket(recv_value=b"some banner")
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    result = read_banner("192.168.1.5", 12345, 0.5)
    assert result == b"some banner"
    assert fake.sent == b""


def test_read_banner_unclassified_port_returns_none_on_empty_response(monkeypatch) -> None:
    fake = _FakeSocket(recv_value=b"")
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    assert read_banner("192.168.1.5", 12345, 0.5) is None


def test_read_banner_returns_none_on_timeout(monkeypatch) -> None:
    fake = _FakeSocket(recv_error=socket.timeout())
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    assert read_banner("192.168.1.5", 22, 0.5) is None


def test_read_banner_returns_none_on_connection_error(monkeypatch) -> None:
    def _refused(addr, timeout=None):
        raise ConnectionRefusedError()

    monkeypatch.setattr(tp_mod.socket, "create_connection", _refused)
    assert read_banner("192.168.1.5", 22, 0.5) is None


def test_read_banner_caps_read_at_2048_bytes(monkeypatch) -> None:
    fake = _FakeSocket(recv_value=b"a" * 5000)
    monkeypatch.setattr(
        tp_mod.socket, "create_connection", lambda addr, timeout=None: fake,
    )
    result = read_banner("192.168.1.5", 22, 0.5)
    assert result is not None
    assert len(result) == 2048
