"""
Risk rating must never dilute a CRITICAL finding (#26).

The bug: the "any CRITICAL finding means at least HIGH" rule only lifted
a device whose level would otherwise be "low". CVE findings are capped at
30 points in total, and 30 sits in the "medium" band - so one CRITICAL
CVE (25 points) was lifted to "high", while two CRITICAL CVEs (capped at
30) were left at "medium". Adding a finding lowered the rating. The real
exe run against Apache 2.4.49 showed exactly that: two CRITICAL CVEs,
"Risk Score: 30/100 (MEDIUM)".

The rule now: a device with any CRITICAL finding is rated at least HIGH,
and its score is at least the bottom of the HIGH band, whatever else is
or is not found on it.
"""

import itertools

import pytest

from scanner.models import (
    PortInfo,
    PortScanResult,
    Severity,
    VulnerabilityDetail,
)
from scanner.network_discovery import DiscoveredDevice
from scanner.vulnerability_checker import VulnerabilityChecker

_ORDER = ["low", "medium", "high", "critical"]


def _finding(severity: Severity, vuln_type: str = "dangerous_port") -> VulnerabilityDetail:
    return VulnerabilityDetail(vuln_type=vuln_type, severity=severity, details="x")


def _cve(severity: Severity) -> VulnerabilityDetail:
    return _finding(severity, "cve_match")


def _rate(findings: list[VulnerabilityDetail]) -> tuple[int, str]:
    return VulnerabilityChecker()._compute_risk_score(findings)


# ---------------------------------------------------------------------------
# The four cases asked for
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vuln_type", [
    "default_credentials", "dangerous_port", "cve_match",
])
def test_one_critical_finding_is_at_least_high(vuln_type):
    score, level = _rate([_finding(Severity.CRITICAL, vuln_type)])
    assert level == "high"
    assert score == 50  # bottom of the HIGH band, not the raw 25


def test_two_critical_cves_are_at_least_high():
    # Capped at 30 points between them, which used to mean "medium".
    score, level = _rate([_cve(Severity.CRITICAL), _cve(Severity.CRITICAL)])
    assert level == "high"
    assert score == 50


def test_two_critical_rule_findings_are_at_least_high():
    score, level = _rate([
        _finding(Severity.CRITICAL, "default_credentials"),
        _finding(Severity.CRITICAL, "insecure_protocol"),
    ])
    assert (score, level) == (50, "high")


class _OneBadPortCache:
    """CVE cache double: two CRITICAL CVEs for Apache, nothing for the rest."""

    def get_or_lookup(self, product, version, cpe):
        if product != "Apache":
            return []
        return [
            VulnerabilityDetail(
                vuln_type="cve_match", severity=Severity.CRITICAL,
                details=f"{cve_id}: path traversal", port=None,
            )
            for cve_id in ("CVE-2021-41773", "CVE-2021-42013")
        ]


def test_critical_finding_is_not_washed_out_by_many_clean_ports():
    # Twenty open ports, nineteen of them with nothing wrong at all.
    ports = [
        PortInfo(port=8022, service="unknown", product="Apache", version="2.4.49")
    ] + [
        PortInfo(port=9100 + i, service="unknown", product="CleanThing",
                 version=f"1.{i}")
        for i in range(19)
    ]
    port_scan = PortScanResult(
        ip_address="10.0.0.9", open_ports=ports, dangerous_ports=[],
    )

    report = VulnerabilityChecker(cve_cache=_OneBadPortCache()).check(
        DiscoveredDevice(ip_address="10.0.0.9"), port_scan, None
    )

    assert report.risk_level == "high"
    assert report.risk_score >= 50


def test_exact_case_from_the_real_exe_run():
    """
    dist/iot-scanner.exe -t 127.0.0.1 -p --ports 8022 --vuln-check against
    a service identified as Apache 2.4.49: one open port, two CRITICAL
    CVEs (CVE-2021-41773, CVE-2021-42013). It printed
    "Risk Score: 30/100 (MEDIUM)".
    """
    port_scan = PortScanResult(
        ip_address="127.0.0.1",
        open_ports=[PortInfo(port=8022, service="unknown",
                             product="Apache", version="2.4.49")],
        dangerous_ports=[],
    )

    report = VulnerabilityChecker(cve_cache=_OneBadPortCache()).check(
        DiscoveredDevice(ip_address="127.0.0.1"), port_scan, None
    )

    assert [v.vuln_type for v in report.vulnerabilities] == ["cve_match"] * 2
    assert report.risk_level == "high"
    assert report.risk_score == 50


# ---------------------------------------------------------------------------
# No other dilution
# ---------------------------------------------------------------------------

def test_critical_plus_medium_is_not_medium():
    # 25 + 8 = 33: the old floor left this at "medium".
    assert _rate([_finding(Severity.CRITICAL), _finding(Severity.MEDIUM)])[1] == "high"


def test_adding_a_finding_never_lowers_the_rating_or_the_score():
    pool = [
        _finding(Severity.CRITICAL, "default_credentials"),
        _cve(Severity.CRITICAL), _cve(Severity.CRITICAL),
        _cve(Severity.HIGH), _cve(Severity.MEDIUM),
        _finding(Severity.HIGH), _finding(Severity.MEDIUM),
        _finding(Severity.LOW), _finding(Severity.INFO, "cve_lookup_unavailable"),
    ]
    for size in range(0, 5):
        for combo in itertools.combinations(pool, size):
            base_score, base_level = _rate(list(combo))
            for extra in pool:
                score, level = _rate(list(combo) + [extra])
                assert score >= base_score, (combo, extra)
                assert _ORDER.index(level) >= _ORDER.index(base_level), (combo, extra)


def test_enough_critical_findings_still_reach_critical():
    score, level = _rate([_finding(Severity.CRITICAL, "default_credentials")] * 3)
    assert (score, level) == (75, "critical")


# ---------------------------------------------------------------------------
# What must NOT change
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("findings, expected", [
    ([], (0, "low")),
    ([_finding(Severity.INFO, "cve_lookup_unavailable")], (0, "low")),
    ([_finding(Severity.LOW)], (3, "low")),
    ([_finding(Severity.MEDIUM)], (8, "low")),
    ([_finding(Severity.HIGH)], (15, "low")),
    ([_finding(Severity.HIGH), _finding(Severity.HIGH)], (30, "medium")),
    ([_cve(Severity.HIGH)] * 4, (30, "medium")),          # CVE cap still applies
    ([_finding(Severity.HIGH)] * 4, (60, "high")),
])
def test_ratings_without_a_critical_finding_are_unchanged(findings, expected):
    assert _rate(findings) == expected
