"""
Tests for the pure-Python NetworkDiscovery (no nmap, no scapy).

Host discovery is done via a stdlib TCP "ping" sweep — the sole path.
Port detail comes from stdlib TCP-connect scans.

None of these tests may open a real socket: the socket layer is patched
and liveness is faked at the _is_host_alive seam. See GOAL.md (Cycle 1).
"""

import os
import socket
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')
sys.path.insert(0, SRC)

# Register a lightweight 'scanner' package stub before importing
# network_discovery so we skip scanner/__init__.py, which eagerly imports
# device_fingerprinting/vulnerability_checker (requests/paramiko) we don't
# need here.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner import network_discovery as nd_mod  # noqa: E402
from scanner.network_discovery import (  # noqa: E402
    NetworkDiscovery,
    DiscoveredDevice,
)


def _make() -> NetworkDiscovery:
    return NetworkDiscovery()


# ---------------------------------------------------------------------------
# The module must no longer depend on nmap or scapy.
# ---------------------------------------------------------------------------

def test_module_does_not_import_nmap():
    assert 'nmap' not in dir(nd_mod), "network_discovery must not import nmap"
    assert not hasattr(nd_mod, 'NmapNotFoundError'), \
        "NmapNotFoundError should be removed now that nmap is gone"


def test_module_does_not_depend_on_scapy():
    assert 'scapy' not in dir(nd_mod), "network_discovery must not import scapy"
    assert not hasattr(nd_mod, 'ScapyUnavailableError'), \
        "ScapyUnavailableError should be removed now that the ARP path is gone"
    assert not hasattr(nd_mod, '_run_arp_scan'), \
        "the ARP sweep helper should be removed"


# ---------------------------------------------------------------------------
# discover_hosts: TCP ping sweep is the sole path
# ---------------------------------------------------------------------------

def test_discover_hosts_uses_tcp_ping_sweep(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")

    alive = {"192.168.1.20"}
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive",
        lambda self, ip: ip in alive,
    )

    disco = _make()
    # .16/29 covers .17-.22; only the alive host should appear.
    devices = disco.discover_hosts("192.168.1.16/29")

    assert [d.ip_address for d in devices] == ["192.168.1.20"]
    assert all(d.state == "up" for d in devices)
    assert all(isinstance(d, DiscoveredDevice) for d in devices)
    assert devices[0].mac_address == ""  # TCP sweep can't learn the MAC


# ---------------------------------------------------------------------------
# Liveness / port probing seams (socket layer patched)
# ---------------------------------------------------------------------------

def test_is_host_alive_true_on_connect(monkeypatch):
    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        nd_mod.socket, "create_connection",
        lambda addr, timeout=None: _Conn(),
    )
    assert _make()._is_host_alive("192.168.1.5") is True


def test_is_host_alive_true_on_refused(monkeypatch):
    # A refused connection (RST) still proves the host is up.
    def _refused(addr, timeout=None):
        raise ConnectionRefusedError()

    monkeypatch.setattr(nd_mod.socket, "create_connection", _refused)
    assert _make()._is_host_alive("192.168.1.5") is True


def test_is_host_alive_false_on_timeout(monkeypatch):
    def _timeout(addr, timeout=None):
        raise socket.timeout()

    monkeypatch.setattr(nd_mod.socket, "create_connection", _timeout)
    assert _make()._is_host_alive("192.168.1.5") is False


def test_is_port_open_true_only_on_connect(monkeypatch):
    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        nd_mod.socket, "create_connection",
        lambda addr, timeout=None: _Conn(),
    )
    assert _make()._is_port_open("192.168.1.5", 80) is True


def test_is_port_open_false_on_refused(monkeypatch):
    # For port scanning (as opposed to liveness), refused means CLOSED.
    def _refused(addr, timeout=None):
        raise ConnectionRefusedError()

    monkeypatch.setattr(nd_mod.socket, "create_connection", _refused)
    assert _make()._is_port_open("192.168.1.5", 80) is False


# ---------------------------------------------------------------------------
# scan_device / quick_scan connect scans
# ---------------------------------------------------------------------------

def test_scan_device_reports_open_ports(monkeypatch):
    open_ports = {22, 80}
    monkeypatch.setattr(
        NetworkDiscovery, "_is_port_open",
        lambda self, ip, port: port in open_ports,
    )
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")

    disco = _make()
    device = disco.scan_device("192.168.1.50", ports=[22, 80, 443])

    assert device.ip_address == "192.168.1.50"
    assert device.state == "up"
    got = {p["port"] for p in device.open_ports}
    assert got == {22, 80}
    ssh = next(p for p in device.open_ports if p["port"] == 22)
    assert ssh["service"] == "ssh"
    # A connect scan cannot do version detection.
    assert ssh["product"] == ""
    assert ssh["version"] == ""


def test_scan_device_down_when_no_ports_open(monkeypatch):
    monkeypatch.setattr(
        NetworkDiscovery, "_is_port_open", lambda self, ip, port: False,
    )
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive", lambda self, ip: False,
    )
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")

    device = _make().scan_device("192.168.1.99", ports=[22, 80])
    assert device.open_ports == []
    assert device.state == "down"


def test_quick_scan_discovers_then_scans_ports(monkeypatch):
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive",
        lambda self, ip: ip == "192.168.1.20",
    )
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    monkeypatch.setattr(
        NetworkDiscovery, "_is_port_open",
        lambda self, ip, port: port == 80,
    )

    # .16/29 covers .17-.22; only the alive host is discovered, then scanned.
    devices = _make().quick_scan("192.168.1.16/29")
    assert [d.ip_address for d in devices] == ["192.168.1.20"]
    assert [p["port"] for p in devices[0].open_ports] == [80]
