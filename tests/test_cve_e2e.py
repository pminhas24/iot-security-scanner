"""
End-to-end test: real fingerprinting -> real CVE match.

Every other CVE test fakes out one layer (FakeCache in
test_vuln_checker_cve.py, a fake lookup_fn in test_cve_cache.py, a stubbed
'scanner' package everywhere). None of them prove the full chain actually
works together: PortScanner's fingerprinting (#7/#8/#9) populates
PortInfo.product/.version and, for a mapped product such as OpenSSH,
the CPE name (#28). VulnerabilityChecker hands those to a real CveCache
backed by a real SQLite DatabaseManager, which calls the real
cve_lookup.lookup_cves on its CPE path (cpeName + isVulnerable). Only
the outbound NVD HTTP call is faked.
"""

import os
import sys
import types

import pytest

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

# vulnerability_checker imports paramiko at module load for SSH credential
# testing, which this test doesn't exercise; stub it like the other
# checker-integration tests do.
sys.modules.setdefault('paramiko', types.ModuleType('paramiko'))

if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

import requests  # noqa: E402

from database.db_manager import DatabaseManager  # noqa: E402
from scanner import cve_lookup  # noqa: E402
from scanner.cve_cache import CveCache  # noqa: E402
from scanner.network_discovery import DiscoveredDevice  # noqa: E402
from scanner.port_scanner import PortScanner  # noqa: E402
from scanner.tcp_probe import ProbeResult  # noqa: E402
from scanner.vulnerability_checker import VulnerabilityChecker  # noqa: E402


class FakeNvdResponse:
    def __init__(self, payload):
        self._payload = payload
        self.status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _nvd_payload_matching(version: str) -> dict:
    """One NVD 'cve' whose configurations reference `version`, the shape
    NVD returns for a CVE recorded against one exact version.
    """
    return {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2022-99999",
                "descriptions": [
                    {"lang": "en", "value": "Remote code execution in OpenSSH."}
                ],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]
                },
                "configurations": [{
                    "nodes": [{"cpeMatch": [{
                        "criteria": f"cpe:2.3:a:openbsd:openssh:{version}:*:*:*:*:*:*:*",
                        "vulnerable": True,
                    }]}]
                }],
            }
        }]
    }


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    cve_lookup._last_request_time = 0.0


def test_fingerprinted_port_produces_real_cve_match(monkeypatch, tmp_path):
    # 1. Real PortScanner, opt-in fingerprinting on, real banner parser
    #    (service_signatures.identify_service is the default -- not faked).
    # Port 8000: not a credential-testing port (22/23/80/8080/8443), so
    # check() below exercises only the CVE step -- identify_service's
    # SSH pattern isn't port-gated, so an SSH banner still fingerprints here.
    def _probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if port == 8000 else ProbeResult.CLOSED

    def _read_banner(ip: str, port: int, timeout: float) -> bytes:
        return b"SSH-2.0-OpenSSH_8.9p1\r\n"

    scanner = PortScanner(probe=_probe, fingerprint=True, read_banner=_read_banner)
    port_scan = scanner.scan_device("192.168.1.50", ports=[8000])

    fingerprinted = port_scan.open_ports[0]
    assert fingerprinted.product == "OpenSSH"
    assert fingerprinted.version == "8.9p1"
    # OpenSSH is a mapped product, so fingerprinting also builds its CPE.
    assert fingerprinted.cpe == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"

    # 2. Real DB-backed cache, real lookup_cves; only the NVD HTTP call is
    #    faked, on the CPE path.
    calls = []

    def _fake_get(url, params=None, headers=None, timeout=None):
        calls.append(params or {})
        return FakeNvdResponse(_nvd_payload_matching("8.9p1"))

    monkeypatch.setattr(requests, "get", _fake_get)

    db = DatabaseManager(db_type="sqlite", db_path=str(tmp_path / "cve.db"))
    db.connect()
    db.initialize_schema()
    cache = CveCache(db)

    checker = VulnerabilityChecker(cve_cache=cache)
    device = DiscoveredDevice(ip_address="192.168.1.50")

    report = checker.check(device, port_scan, None)
    db.disconnect()

    assert calls, "expected an NVD lookup to have been made"
    # ...and NVD is asked by CPE name, so its version ranges apply (#28).
    assert calls[0].get("cpeName") == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
    assert "isVulnerable" in calls[0]

    cve_findings = [v for v in report.vulnerabilities if v.vuln_type == "cve_match"]
    assert len(cve_findings) == 1
    assert "CVE-2022-99999" in cve_findings[0].details
    assert cve_findings[0].port == 8000
    assert report.risk_score > 0


def test_nvd_timeout_shows_unavailable_then_real_match_on_retry(
    monkeypatch, tmp_path
):
    """
    End to end through the real cache and real SQLite (#20): an NVD
    timeout must surface as "CVE lookup unavailable" and must not be
    stored, so the next scan asks NVD again and gets the real answer.
    """
    def _probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if port == 8000 else ProbeResult.CLOSED

    def _read_banner(ip: str, port: int, timeout: float) -> bytes:
        return b"SSH-2.0-OpenSSH_8.9p1\r\n"

    scanner = PortScanner(probe=_probe, fingerprint=True, read_banner=_read_banner)
    device = DiscoveredDevice(ip_address="192.168.1.50")

    db = DatabaseManager(db_type="sqlite", db_path=str(tmp_path / "cve.db"))
    db.connect()
    db.initialize_schema()

    # --- Scan 1: NVD times out -----------------------------------------
    def _timeout(url, params=None, headers=None, timeout=None):
        raise requests.exceptions.Timeout("read timed out")

    monkeypatch.setattr(requests, "get", _timeout)
    first = VulnerabilityChecker(cve_cache=CveCache(db)).check(
        device, scanner.scan_device("192.168.1.50", ports=[8000]), None
    )

    types_found = [v.vuln_type for v in first.vulnerabilities]
    assert types_found == ["cve_lookup_unavailable"]
    assert db.get_cached_cves("v3:cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*") is None

    # --- Scan 2: NVD is back -------------------------------------------
    cve_lookup._last_request_time = 0.0
    monkeypatch.setattr(
        requests, "get",
        lambda url, params=None, headers=None, timeout=None:
            FakeNvdResponse(_nvd_payload_matching("8.9p1")),
    )
    second = VulnerabilityChecker(cve_cache=CveCache(db)).check(
        device, scanner.scan_device("192.168.1.50", ports=[8000]), None
    )
    db.disconnect()

    assert [v.vuln_type for v in second.vulnerabilities] == ["cve_match"]
    assert "CVE-2022-99999" in second.vulnerabilities[0].details
