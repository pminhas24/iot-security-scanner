"""
Tests for the pure-Python NetworkDiscovery (no nmap, no scapy).

Host discovery is done via a stdlib TCP "ping" sweep — the sole path.
Port detail comes from stdlib TCP-connect scans.

None of these tests may open a real socket. The socket-layer mapping
(connect/RST/timeout -> OPEN/REFUSED/CLOSED) lives in test_tcp_probe.py;
here the liveness/openness *policy* is tested by injecting a fake probe
at the NetworkDiscovery seam. See GOAL.md (Cycle 1).
"""

import os
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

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
from scanner.tcp_probe import ProbeResult  # noqa: E402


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
# Liveness / port-open POLICY over the tri-state (fake probe injected)
#
# These assert the caller's interpretation of the probe result — the whole
# reason the return is a tri-state. The socket-to-tri-state mapping itself
# is tested once, in test_tcp_probe.py.
# ---------------------------------------------------------------------------

def _fixed_probe(result: ProbeResult):
    """A fake probe that returns `result` for every (ip, port)."""
    return lambda ip, port, timeout: result


def test_host_alive_when_probe_open() -> None:
    disco = NetworkDiscovery(probe=_fixed_probe(ProbeResult.OPEN))
    assert disco._is_host_alive("192.168.1.5") is True


def test_host_alive_when_probe_refused() -> None:
    # RST on a probe port still proves the host is up.
    disco = NetworkDiscovery(probe=_fixed_probe(ProbeResult.REFUSED))
    assert disco._is_host_alive("192.168.1.5") is True


def test_host_not_alive_when_all_probes_closed() -> None:
    disco = NetworkDiscovery(probe=_fixed_probe(ProbeResult.CLOSED))
    assert disco._is_host_alive("192.168.1.5") is False


def test_port_open_only_on_probe_open() -> None:
    disco = NetworkDiscovery(probe=_fixed_probe(ProbeResult.OPEN))
    assert disco._is_port_open("192.168.1.5", 80) is True


def test_port_closed_when_probe_refused() -> None:
    # For a port scan (unlike liveness) a REFUSED means the port is closed.
    disco = NetworkDiscovery(probe=_fixed_probe(ProbeResult.REFUSED))
    assert disco._is_port_open("192.168.1.5", 80) is False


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


# ---------------------------------------------------------------------------
# Sweep progress callback (#23)
# ---------------------------------------------------------------------------

def test_discover_hosts_reports_progress_for_every_address(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    alive = {"192.168.1.18", "192.168.1.21"}
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive", lambda self, ip: ip in alive,
    )
    seen = []

    devices = _make().discover_hosts(
        "192.168.1.16/29",
        progress=lambda done, total, found, ip: seen.append((done, total, found)),
    )

    # .16/29 has six usable hosts (.17-.22): one call per address, in
    # order, with a running count of devices found so far.
    assert seen == [
        (1, 6, 0), (2, 6, 1), (3, 6, 1), (4, 6, 1), (5, 6, 2), (6, 6, 2),
    ]
    assert [d.ip_address for d in devices] == ["192.168.1.18", "192.168.1.21"]


def test_discover_hosts_without_progress_is_unchanged(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive",
        lambda self, ip: ip == "192.168.1.20",
    )

    devices = _make().discover_hosts("192.168.1.16/29")

    assert [d.ip_address for d in devices] == ["192.168.1.20"]


def test_a_failing_progress_callback_does_not_break_the_sweep(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    monkeypatch.setattr(
        NetworkDiscovery, "_is_host_alive",
        lambda self, ip: ip == "192.168.1.20",
    )

    def broken(done, total, found, ip):
        raise RuntimeError("display went away")

    devices = _make().discover_hosts("192.168.1.16/29", progress=broken)

    assert [d.ip_address for d in devices] == ["192.168.1.20"]


def test_quick_scan_passes_progress_through(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    monkeypatch.setattr(NetworkDiscovery, "_is_host_alive", lambda self, ip: False)
    seen = []

    _make().quick_scan(
        "192.168.1.16/30",
        progress=lambda done, total, found, ip: seen.append((done, total)),
    )

    assert seen == [(1, 2), (2, 2)]
