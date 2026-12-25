"""
Regression tests for dev_run.py demo data taxonomy.

The seeded demo devices must use only canonical DeviceType values — the
same strings the real fingerprinting pipeline emits (fingerprint.device_type
= DeviceType(...).value). If a demo device uses a type the pipeline can never
produce, the dashboard demonstrates an impossible state and EXPECTED_PORTS /
signature lookups silently miss. These tests guard against that drift.
"""

import os
import sqlite3
import sys
import types

import pytest

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

# Register a lightweight 'scanner' package stub *before* importing
# scanner.models. The real scanner/__init__.py eagerly imports the whole
# pipeline (requests, paramiko, scapy, nmap) just to re-export classes; none
# of that is needed to read the DeviceType enum, and forcing those heavy
# runtime deps onto a pure data test would make it fail to even collect in a
# minimal environment. models.py and its only dependency (network_discovery)
# are stdlib-only, so the submodule imports cleanly on its own.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner.device_fingerprinting import DeviceFingerprinter  # noqa: E402
from scanner.models import (  # noqa: E402
    DeviceFingerprint, DeviceType, PortScanResult, Severity,
    VulnerabilityDetail,
)
from scanner.network_discovery import SERVICE_NAMES, DiscoveredDevice  # noqa: E402
from scanner.port_scanner import PortScanner  # noqa: E402
from scanner.vulnerability_checker import VulnerabilityChecker  # noqa: E402
import dev_run  # noqa: E402


VALID_DEVICE_TYPES = {dt.value for dt in DeviceType}


def test_all_demo_device_types_are_canonical():
    """Every demo device_type must be a real DeviceType enum value."""
    for device in dev_run.DEMO_DEVICES:
        assert device["device_type"] in VALID_DEVICE_TYPES, (
            f"{device['hostname']} uses device_type "
            f"{device['device_type']!r}, which is not a DeviceType value. "
            f"Valid values: {sorted(VALID_DEVICE_TYPES)}"
        )


def test_demo_covers_expected_canonical_types():
    """The demo set should exercise the canonical types we expect to show."""
    seen = {d["device_type"] for d in dev_run.DEMO_DEVICES}
    expected = {
        "router", "camera", "media_player",
        "printer", "computer", "smart_appliance",
    }
    assert expected <= seen, (
        f"Demo data missing expected types: {sorted(expected - seen)}"
    )


# ---------------------------------------------------------------------------
# The demo must look like a real scan (no invented fields, findings or scores)
# ---------------------------------------------------------------------------

def test_demo_has_no_mac_addresses_or_vendors(tmp_path):
    """The TCP sweep cannot learn either, so the demo must not show them."""
    db_path = tmp_path / "demo.db"
    dev_run.seed_demo_data(str(db_path))
    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        "SELECT mac_address, vendor, manufacturer FROM devices").fetchall()
    conn.close()
    assert len(rows) == len(dev_run.DEMO_DEVICES)
    assert set(rows) == {("", "", "")}


@pytest.mark.parametrize("demo", dev_run.DEMO_DEVICES, ids=lambda d: d["hostname"])
def test_demo_device_is_what_the_real_pipeline_would_report(demo):
    """Ports, type, port findings and score all come from the real rules."""
    scanner = PortScanner()
    ports = []
    for number, _, service, product, version, dangerous, reason, severity in (
        demo["ports"]
    ):
        assert number in PortScanner.DEFAULT_PORTS
        real = scanner._classify_port(
            number, SERVICE_NAMES[number], product, version)
        assert (service, bool(dangerous), reason, severity) == (
            real.service, real.is_dangerous, real.danger_reason,
            real.severity.value)
        ports.append(real)

    match = DeviceFingerprinter()._match_hostname_pattern(demo["hostname"])
    assert match is not None and match[0].value == demo["device_type"]

    device = DiscoveredDevice(demo["ip"], hostname=demo["hostname"])
    checker = VulnerabilityChecker(test_credentials=False)
    expected = checker.check(
        device,
        PortScanResult(demo["ip"], ports, [p for p in ports if p.is_dangerous]),
        DeviceFingerprint(demo["ip"], device_type=demo["device_type"],
                          classification_confidence=match[1]),
    )
    expected_rows = {
        (v.vuln_type, v.severity.value, v.details, v.remediation, v.port)
        for v in expected.vulnerabilities
    }
    assert expected_rows <= set(demo["vulns"])

    findings = [
        VulnerabilityDetail(kind, Severity(severity), details, fix, port)
        for kind, severity, details, fix, port in demo["vulns"]
    ]
    assert checker._compute_risk_score(findings) == (
        demo["risk_score"], demo["risk_level"])
