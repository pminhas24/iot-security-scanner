"""
Tests for the pure-Python PortScanner (no nmap).

Port scanning is a stdlib TCP-connect scan: a port is "open" only when a
connect succeeds. A connect scan cannot do service version detection, so
product/version are always empty and cpe is always None — the dangerous-
port classification still runs off the port number and a static service-
name table.

The socket layer is patched and the open/closed decision is faked via the
_is_port_open seam: no test opens a real connection. See GOAL.md (Cycle 1).
"""

import os
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')
sys.path.insert(0, SRC)

# Register a lightweight 'scanner' package stub before importing
# port_scanner so we skip scanner/__init__.py, which eagerly imports
# vulnerability_checker (and thus paramiko/scapy) that we don't need here.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner import port_scanner as ps_mod  # noqa: E402
from scanner.port_scanner import PortScanner  # noqa: E402
from scanner.models import Severity  # noqa: E402


def _scanner_with_open(open_ports: set) -> PortScanner:
    """A PortScanner whose connect probe reports `open_ports` as open."""
    scanner = PortScanner()
    scanner._is_port_open = (  # type: ignore[method-assign]
        lambda ip, port: port in open_ports
    )
    return scanner


def test_module_does_not_import_nmap():
    assert 'nmap' not in dir(ps_mod), "port_scanner must not import nmap"


def test_scan_reports_only_open_ports():
    scanner = _scanner_with_open({22, 80})
    result = scanner.scan_device("192.168.1.50", ports=[22, 80, 443])

    assert result.ip_address == "192.168.1.50"
    assert {p.port for p in result.open_ports} == {22, 80}
    assert result.scan_timestamp  # ISO timestamp set


def test_connect_scan_has_no_version_or_cpe():
    scanner = _scanner_with_open({22})
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert port.service == "ssh"       # from the static service table
    assert port.product == ""          # no -sV equivalent
    assert port.version == ""
    assert port.cpe is None
    assert port.protocol == "tcp"


def test_unknown_port_service_defaults_to_unknown():
    scanner = _scanner_with_open({12345})
    port = scanner.scan_device("192.168.1.50", ports=[12345]).open_ports[0]
    assert port.service == "unknown"


def test_dangerous_port_still_classified():
    scanner = _scanner_with_open({23})
    result = scanner.scan_device("192.168.1.50", ports=[23])

    telnet = result.open_ports[0]
    assert telnet.is_dangerous is True
    assert telnet.severity == Severity.CRITICAL
    assert result.dangerous_ports == [telnet]


def test_safe_port_not_flagged():
    scanner = _scanner_with_open({443})
    result = scanner.scan_device("192.168.1.50", ports=[443])

    assert result.open_ports[0].is_dangerous is False
    assert result.dangerous_ports == []


def test_default_ports_used_when_none_given(monkeypatch):
    seen = []

    def _probe(ip, port):
        seen.append(port)
        return False

    scanner = PortScanner()
    scanner._is_port_open = _probe  # type: ignore[method-assign]
    scanner.scan_device("192.168.1.50")
    assert seen == PortScanner.DEFAULT_PORTS


def test_scan_devices_multiple():
    scanner = _scanner_with_open({80})
    results = scanner.scan_devices(["192.168.1.5", "192.168.1.6"], ports=[80, 22])

    assert [r.ip_address for r in results] == ["192.168.1.5", "192.168.1.6"]
    assert all(len(r.open_ports) == 1 for r in results)


def test_is_port_open_true_on_connect(monkeypatch):
    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        ps_mod.socket, "create_connection",
        lambda addr, timeout=None: _Conn(),
    )
    assert PortScanner()._is_port_open("192.168.1.5", 80) is True


def test_is_port_open_false_on_refused(monkeypatch):
    def _refused(addr, timeout=None):
        raise ConnectionRefusedError()

    monkeypatch.setattr(ps_mod.socket, "create_connection", _refused)
    assert PortScanner()._is_port_open("192.168.1.5", 80) is False


def test_is_port_open_false_on_timeout(monkeypatch):
    import socket as _socket

    def _timeout(addr, timeout=None):
        raise _socket.timeout()

    monkeypatch.setattr(ps_mod.socket, "create_connection", _timeout)
    assert PortScanner()._is_port_open("192.168.1.5", 80) is False
