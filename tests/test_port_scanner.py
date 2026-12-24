"""
Tests for the pure-Python PortScanner (no nmap).

Port scanning is a stdlib TCP-connect scan: a port is "open" only when a
connect succeeds. A connect scan cannot do service version detection, so
product/version are always empty and cpe is always None — the dangerous-
port classification still runs off the port number and a static service-
name table.

No test opens a real connection: the open/closed decision is faked by
injecting a fake probe at the PortScanner seam. The socket-to-tri-state
mapping is tested once, in test_tcp_probe.py. See GOAL.md (Cycle 1).
"""

import os
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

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
from scanner.tcp_probe import ProbeResult  # noqa: E402


def _scanner_with_open(open_ports: set) -> PortScanner:
    """A PortScanner whose probe reports `open_ports` as OPEN, else CLOSED."""
    def _fake_probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if port in open_ports else ProbeResult.CLOSED

    return PortScanner(probe=_fake_probe)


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


def test_default_ports_used_when_none_given():
    seen = []

    def _probe(ip: str, port: int, timeout: float) -> ProbeResult:
        seen.append(port)
        return ProbeResult.CLOSED

    scanner = PortScanner(probe=_probe)
    scanner.scan_device("192.168.1.50")
    assert seen == PortScanner.DEFAULT_PORTS


def test_scan_devices_multiple():
    scanner = _scanner_with_open({80})
    results = scanner.scan_devices(["192.168.1.5", "192.168.1.6"], ports=[80, 22])

    assert [r.ip_address for r in results] == ["192.168.1.5", "192.168.1.6"]
    assert all(len(r.open_ports) == 1 for r in results)


def test_port_open_only_on_probe_open() -> None:
    # PortScanner's policy: a port is open only on a probe OPEN. This is
    # the seam that replaced socket-patching; the socket-to-tri-state
    # mapping (incl. REFUSED/timeout) is covered in test_tcp_probe.py.
    open_scanner = _scanner_with_open({80})
    result = open_scanner.scan_device("192.168.1.5", [22, 80])
    assert [p.port for p in result.open_ports] == [80] and result.answered

    def _refused(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.REFUSED

    result = PortScanner(probe=_refused).scan_device("192.168.1.5", [80])
    assert result.open_ports == [] and result.answered


# --- opt-in fingerprinting ---------------------------------------------------


def test_fingerprint_disabled_by_default_skips_read_banner() -> None:
    calls = []

    def _read_banner(ip: str, port: int, timeout: float) -> bytes:
        calls.append(port)
        return b"SSH-2.0-OpenSSH_8.9p1\r\n"

    scanner = PortScanner(
        probe=_scanner_with_open({22})._probe,
        read_banner=_read_banner,
    )
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert calls == []
    assert port.product == ""
    assert port.version == ""
    assert port.cpe is None


def test_fingerprint_enabled_populates_product_and_version() -> None:
    def _read_banner(ip: str, port: int, timeout: float) -> bytes:
        return b"SSH-2.0-OpenSSH_8.9p1\r\n"

    def _identify_service(port: int, banner: bytes) -> tuple[str, str]:
        assert banner == b"SSH-2.0-OpenSSH_8.9p1\r\n"
        return ("OpenSSH", "8.9p1")

    scanner = PortScanner(
        probe=_scanner_with_open({22})._probe,
        fingerprint=True,
        read_banner=_read_banner,
        identify_service=_identify_service,
    )
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert port.product == "OpenSSH"
    assert port.version == "8.9p1"
    # A recognised, mapped product also gets the CPE name the CVE lookup
    # asks NVD about (#28), and no distro tag for an upstream banner.
    assert port.cpe == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
    assert port.distro == ""


def test_fingerprint_records_a_distribution_build() -> None:
    scanner = PortScanner(
        probe=_scanner_with_open({22})._probe,
        fingerprint=True,
        read_banner=lambda ip, port, timeout:
            b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
    )
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert (port.product, port.version) == ("OpenSSH", "8.9p1")
    assert port.distro == "Ubuntu"
    assert port.to_dict()["distro"] == "Ubuntu"


def test_fingerprinted_but_unmapped_product_has_no_cpe() -> None:
    scanner = PortScanner(
        probe=_scanner_with_open({80})._probe,
        fingerprint=True,
        read_banner=lambda ip, port, timeout:
            b"HTTP/1.0 200 OK\r\nServer: SomeCameraHttpd/3.1\r\n\r\n",
    )
    port = scanner.scan_device("192.168.1.50", ports=[80]).open_ports[0]

    assert (port.product, port.version) == ("SomeCameraHttpd", "3.1")
    assert port.cpe is None  # the lookup falls back to a keyword search


def test_fingerprint_enabled_unrecognized_banner_leaves_product_version_empty() -> None:
    scanner = PortScanner(
        probe=_scanner_with_open({22})._probe,
        fingerprint=True,
        read_banner=lambda ip, port, timeout: b"garbage",
        identify_service=lambda port, banner: None,
    )
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert port.product == ""
    assert port.version == ""
    assert port.cpe is None


def test_fingerprint_enabled_no_banner_leaves_product_version_empty() -> None:
    calls = []

    def _identify_service(port: int, banner: bytes) -> tuple[str, str]:
        calls.append((port, banner))
        return ("should", "not-be-called")

    scanner = PortScanner(
        probe=_scanner_with_open({22})._probe,
        fingerprint=True,
        read_banner=lambda ip, port, timeout: None,
        identify_service=_identify_service,
    )
    port = scanner.scan_device("192.168.1.50", ports=[22]).open_ports[0]

    assert calls == []
    assert port.product == ""
    assert port.version == ""


def test_fingerprint_enabled_non_default_port_completes_without_crash() -> None:
    scanner = PortScanner(
        probe=_scanner_with_open({12345})._probe,
        fingerprint=True,
        read_banner=lambda ip, port, timeout: None,
        identify_service=lambda port, banner: None,
    )
    result = scanner.scan_device("192.168.1.50", ports=[12345])

    port = result.open_ports[0]
    assert port.product == ""
    assert port.version == ""
    assert port.cpe is None


def test_fingerprint_default_off_matches_existing_behavior_regression() -> None:
    # Same scan, with and without the fingerprint kwarg touched, must be
    # identical — fingerprinting off is the untouched status quo.
    baseline = _scanner_with_open({22, 80}).scan_device("192.168.1.50", ports=[22, 80])
    explicit_off = PortScanner(
        probe=_scanner_with_open({22, 80})._probe, fingerprint=False,
    ).scan_device("192.168.1.50", ports=[22, 80])

    assert baseline.open_ports == explicit_off.open_ports
    assert baseline.dangerous_ports == explicit_off.dangerous_ports
