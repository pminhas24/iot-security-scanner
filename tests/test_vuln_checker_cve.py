"""
Integration tests for CVE lookup inside VulnerabilityChecker.check().

The checker imports paramiko at module load (used only for SSH credential
testing, which these tests deliberately avoid by using a non-credential
port). paramiko isn't installed in this environment, so we register an
empty stub module before importing the checker.

A FakeCache stands in for the real CveCache so no NVD calls happen; we
assert the CVE step runs after the existing checks, stamps the port, and
feeds the risk score.
"""

import os
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

# Stub paramiko (import-time dependency of the checker we don't exercise).
sys.modules.setdefault('paramiko', types.ModuleType('paramiko'))

if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner.vulnerability_checker import VulnerabilityChecker  # noqa: E402
from scanner.models import (  # noqa: E402
    PortInfo,
    PortScanResult,
    Severity,
    VulnerabilityDetail,
)
from scanner.network_discovery import DiscoveredDevice  # noqa: E402


class FakeCache:
    """Stand-in for CveCache. Returns fresh (port=None) details per call."""

    def __init__(self, results):
        self._results = results
        self.calls = []

    def get_or_lookup(self, product, version, cpe):
        self.calls.append((product, version, cpe))
        return [
            VulnerabilityDetail(
                vuln_type=v.vuln_type, severity=v.severity,
                details=v.details, remediation=v.remediation, port=None,
                cvss_score=v.cvss_score,
            )
            for v in self._results
        ]


def _device():
    return DiscoveredDevice(ip_address="192.168.1.10")


def _port_scan(port_info):
    return PortScanResult(
        ip_address="192.168.1.10",
        open_ports=[port_info],
        dangerous_ports=[],
    )


# Port 8000 is not a credential port (22/23/80/8080/8443) and not in the
# dangerous-ports table, so check() runs only the CVE step on it.
def _versioned_port():
    return PortInfo(
        port=8000, service="http-alt", product="lighttpd", version="1.4.55",
        cpe="cpe:2.3:a:lighttpd:lighttpd:1.4.55:*:*:*:*:*:*:*",
    )


def _cve_detail():
    return VulnerabilityDetail(
        vuln_type="cve_match", severity=Severity.HIGH,
        details="CVE-2024-1234: heap overflow", remediation="Patch.",
        port=None,
    )


def test_check_adds_cve_findings_with_port_stamped():
    cache = FakeCache([_cve_detail()])
    vc = VulnerabilityChecker(cve_cache=cache)

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    cve_findings = [v for v in report.vulnerabilities if v.vuln_type == "cve_match"]
    assert len(cve_findings) == 1
    assert cve_findings[0].port == 8000  # stamped from the open port
    assert cache.calls == [
        ("lighttpd", "1.4.55", "cpe:2.3:a:lighttpd:lighttpd:1.4.55:*:*:*:*:*:*:*")
    ]
    # A HIGH CVE contributes its weight (15) to the risk score.
    assert report.risk_score >= 15


def test_check_without_cve_cache_adds_no_cve_findings():
    vc = VulnerabilityChecker()  # default: caching/lookup disabled

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    assert not any(v.vuln_type == "cve_match" for v in report.vulnerabilities)


def test_dry_run_skips_cve_lookup():
    cache = FakeCache([_cve_detail()])
    vc = VulnerabilityChecker(cve_cache=cache, dry_run=True)

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    assert cache.calls == []
    assert not any(v.vuln_type == "cve_match" for v in report.vulnerabilities)


def test_ports_without_version_info_are_skipped():
    bare_port = PortInfo(port=8000, service="unknown", product="", version="")
    cache = FakeCache([_cve_detail()])
    vc = VulnerabilityChecker(cve_cache=cache)

    vc.check(_device(), _port_scan(bare_port), None)

    assert cache.calls == []  # nothing to look up


def _cve(severity):
    return VulnerabilityDetail(
        vuln_type="cve_match", severity=severity,
        details="cve", remediation="", port=80,
    )


def test_cves_truncated_to_top_5_by_severity_with_note():
    # 7 CVEs of mixed severity on one port.
    results = [
        _cve(Severity.LOW), _cve(Severity.CRITICAL), _cve(Severity.MEDIUM),
        _cve(Severity.HIGH), _cve(Severity.INFO), _cve(Severity.CRITICAL),
        _cve(Severity.HIGH),
    ]
    cache = FakeCache(results)
    vc = VulnerabilityChecker(cve_cache=cache)

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    cve_findings = [v for v in report.vulnerabilities if v.vuln_type == "cve_match"]
    assert len(cve_findings) == 5
    # Sorted most-severe first; lowest two (LOW, INFO) dropped.
    severities = [v.severity for v in cve_findings]
    assert severities[0] == Severity.CRITICAL
    assert severities.count(Severity.CRITICAL) == 2
    assert severities.count(Severity.HIGH) == 2
    assert severities.count(Severity.MEDIUM) == 1
    assert Severity.LOW not in severities
    assert Severity.INFO not in severities
    # All shown findings keep the real port stamped.
    assert all(v.port == 8000 for v in cve_findings)

    notes = [v for v in report.vulnerabilities if v.vuln_type == "cve_truncated"]
    assert len(notes) == 1
    assert "5 of 7 CVEs shown" in notes[0].details
    assert notes[0].port == 8000
    assert notes[0].severity == Severity.INFO


def test_cves_not_truncated_when_five_or_fewer():
    cache = FakeCache([_cve(Severity.HIGH) for _ in range(5)])
    vc = VulnerabilityChecker(cve_cache=cache)

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    cve_findings = [v for v in report.vulnerabilities if v.vuln_type == "cve_match"]
    assert len(cve_findings) == 5
    assert not any(v.vuln_type == "cve_truncated" for v in report.vulnerabilities)


def _rule(severity, vuln_type="default_credentials"):
    return VulnerabilityDetail(
        vuln_type=vuln_type, severity=severity,
        details="rule", remediation="", port=22,
    )


def test_cve_contribution_capped_at_30():
    vc = VulnerabilityChecker()
    # 5 HIGH CVEs = 75 uncapped, but capped to 30. (HIGH, not CRITICAL: a
    # CRITICAL finding additionally floors the score at 50 - see
    # tests/test_risk_scoring.py - which would hide the cap being tested.)
    score, _ = vc._compute_risk_score([_cve(Severity.HIGH) for _ in range(5)])
    assert score == 30


def test_critical_cves_are_capped_then_floored_at_high():
    vc = VulnerabilityChecker()
    # 5 CRITICAL CVEs: capped to 30 points, then lifted to the HIGH floor.
    score, level = vc._compute_risk_score(
        [_cve(Severity.CRITICAL) for _ in range(5)]
    )
    assert (score, level) == (50, "high")


def test_rule_based_findings_are_not_capped():
    vc = VulnerabilityChecker()
    # 3 CRITICAL credential findings = 75, uncapped.
    score, _ = vc._compute_risk_score([_rule(Severity.CRITICAL) for _ in range(3)])
    assert score == 75


def test_capped_cve_adds_on_top_of_rule_based():
    vc = VulnerabilityChecker()
    findings = [_rule(Severity.CRITICAL)] + [_cve(Severity.CRITICAL) for _ in range(5)]
    # 25 (rule, uncapped) + min(125, 30) (cve, capped) = 55.
    score, _ = vc._compute_risk_score(findings)
    assert score == 55


def test_cve_contribution_below_cap_is_unchanged():
    vc = VulnerabilityChecker()
    # One HIGH CVE = 15, below the cap, so unaffected.
    score, _ = vc._compute_risk_score([_cve(Severity.HIGH)])
    assert score == 15


# ---------------------------------------------------------------------------
# A failed lookup shows as "CVE lookup unavailable", never as clean (#20)
# ---------------------------------------------------------------------------

class FailingCache:
    """Stand-in for CveCache whose lookups always fail."""

    def __init__(self, message="NVD request timed out"):
        self._message = message
        self.calls = []

    def get_or_lookup(self, product, version, cpe):
        self.calls.append((product, version, cpe))
        raise RuntimeError(self._message)


def _versioned(port):
    return PortInfo(
        port=port, service="http-alt", product="lighttpd",
        version=f"1.4.{port}",
    )


def test_failed_lookup_is_reported_as_unavailable_not_clean():
    vc = VulnerabilityChecker(cve_cache=FailingCache())

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    unavailable = [
        v for v in report.vulnerabilities
        if v.vuln_type == "cve_lookup_unavailable"
    ]
    assert len(unavailable) == 1
    finding = unavailable[0]
    assert finding.port == 8000
    assert "CVE lookup unavailable" in finding.details
    assert "lighttpd 1.4.55" in finding.details
    assert "NVD request timed out" in finding.details
    # The device must not read as checked-and-clean.
    assert "not checked" in finding.details.lower()
    assert report.vulnerabilities != []
    # ...but an unanswered question is not evidence of risk either.
    assert finding.severity == Severity.INFO
    assert report.risk_score == 0


def test_successful_lookup_with_no_matches_adds_no_finding():
    cache = FakeCache([])
    vc = VulnerabilityChecker(cve_cache=cache)

    report = vc.check(_device(), _port_scan(_versioned_port()), None)

    assert len(cache.calls) == 1
    assert report.vulnerabilities == []  # looked up, genuinely nothing


def test_lookups_stop_after_repeated_failures_but_every_port_is_reported():
    cache = FailingCache()
    vc = VulnerabilityChecker(cve_cache=cache)
    ports = [_versioned(p) for p in (8000, 8001, 8002, 8003, 8004)]
    port_scan = PortScanResult(
        ip_address="192.168.1.10", open_ports=ports, dangerous_ports=[],
    )

    report = vc.check(_device(), port_scan, None)

    # NVD is not asked again once it has failed three times running...
    assert len(cache.calls) == VulnerabilityChecker.CVE_LOOKUP_FAILURE_LIMIT
    # ...but all five services are still flagged as not checked.
    unavailable = [
        v for v in report.vulnerabilities
        if v.vuln_type == "cve_lookup_unavailable"
    ]
    assert sorted(v.port for v in unavailable) == [8000, 8001, 8002, 8003, 8004]


def test_a_successful_lookup_resets_the_failure_count():
    class Flaky:
        def __init__(self):
            self.calls = 0

        def get_or_lookup(self, product, version, cpe):
            self.calls += 1
            if self.calls % 2:
                raise RuntimeError("NVD request timed out")
            return []

    cache = Flaky()
    vc = VulnerabilityChecker(cve_cache=cache)
    ports = [_versioned(p) for p in range(8000, 8008)]
    port_scan = PortScanResult(
        ip_address="192.168.1.10", open_ports=ports, dangerous_ports=[],
    )

    vc.check(_device(), port_scan, None)

    assert cache.calls == 8  # never three failures in a row, so never cut off


def test_cached_cves_are_still_reported_after_the_cut_off():
    """Once NVD is given up on, answers already in the cache still count."""
    class PartlyCached:
        def __init__(self):
            self.lookups = []

        def get_or_lookup(self, product, version, cpe):
            self.lookups.append(version)
            raise RuntimeError("NVD request timed out")

        def get_cached(self, product, version, cpe):
            if version == "1.4.9000":
                return [VulnerabilityDetail(
                    vuln_type="cve_match", severity=Severity.CRITICAL,
                    details="CVE-2020-0001: cached finding", port=None,
                )]
            return None

    cache = PartlyCached()
    vc = VulnerabilityChecker(cve_cache=cache)
    ports = [_versioned(p) for p in (8000, 8001, 8002, 8003, 9000)]
    port_scan = PortScanResult(
        ip_address="192.168.1.10", open_ports=ports, dangerous_ports=[],
    )

    report = vc.check(_device(), port_scan, None)

    by_port = {v.port: v.vuln_type for v in report.vulnerabilities}
    assert by_port[9000] == "cve_match"            # served from the cache
    assert by_port[8003] == "cve_lookup_unavailable"  # not cached, cut off
    assert len(cache.lookups) == 3                  # NVD not asked again
    assert report.risk_level == "high"              # CRITICAL floor applies


# ---------------------------------------------------------------------------
# Confidence: version match vs lower confidence vs distro build (#28)
# ---------------------------------------------------------------------------

from scanner.cve_lookup import (  # noqa: E402
    LABEL_ALL_VERSIONS,
    LABEL_VERSION,
)


def _version_match(cve_id="CVE-2023-0001", severity=Severity.HIGH):
    return VulnerabilityDetail(
        vuln_type="cve_match", severity=severity,
        details=f"{cve_id}: {LABEL_VERSION}: description", port=None,
    )


def _all_versions_match(cve_id="CVE-2008-3844", severity=Severity.CRITICAL):
    return VulnerabilityDetail(
        vuln_type="cve_possible", severity=severity,
        details=f"{cve_id}: {LABEL_ALL_VERSIONS}: description", port=None,
    )


def _ssh_port(distro=""):
    return PortInfo(
        port=8000, service="unknown", product="OpenSSH", version="8.9p1",
        cpe="cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", distro=distro,
    )


def test_upstream_build_keeps_version_matches_as_cve_match():
    vc = VulnerabilityChecker(cve_cache=FakeCache([_version_match()]))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    finding = report.vulnerabilities[0]
    assert finding.vuln_type == "cve_match"
    assert "may be affected (based on version)" in finding.details


def test_distro_build_downgrades_version_matches_and_says_why():
    vc = VulnerabilityChecker(cve_cache=FakeCache([_version_match()]))

    report = vc.check(_device(), _port_scan(_ssh_port(distro="Ubuntu")), None)

    finding = report.vulnerabilities[0]
    assert finding.vuln_type == "cve_possible"
    assert finding.details.startswith(
        "CVE-2023-0001: may be affected - Ubuntu may have backported fixes "
        "(based on version): "
    )
    assert "vulnerable" not in finding.details.lower()


def test_distro_build_leaves_already_lower_confidence_findings_alone():
    vc = VulnerabilityChecker(cve_cache=FakeCache([_all_versions_match()]))

    report = vc.check(_device(), _port_scan(_ssh_port(distro="Debian")), None)

    finding = report.vulnerabilities[0]
    assert finding.vuln_type == "cve_possible"
    assert LABEL_ALL_VERSIONS in finding.details


def test_version_matches_are_listed_before_lower_confidence_ones():
    # A CRITICAL "every version" match must not push real version matches
    # out of the five that are shown.
    results = [_all_versions_match(f"CVE-ALL-{i}") for i in range(4)] + [
        _version_match(f"CVE-VER-{i}", Severity.MEDIUM) for i in range(4)
    ]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    shown = [v for v in report.vulnerabilities if v.vuln_type.startswith("cve_")
             and v.vuln_type != "cve_truncated"]
    assert [v.vuln_type for v in shown] == ["cve_match"] * 4 + ["cve_possible"]
    note = [v for v in report.vulnerabilities if v.vuln_type == "cve_truncated"]
    assert len(note) == 1 and "5 of 8" in note[0].details


def test_lower_confidence_critical_does_not_trigger_the_critical_floor():
    # Otherwise CVE-2008-3844 alone would rate every OpenSSH device HIGH.
    vc = VulnerabilityChecker(cve_cache=FakeCache([_all_versions_match()]))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    assert report.risk_level == "low"
    assert 0 < report.risk_score < 30


def test_distro_build_with_critical_version_matches_is_not_rated_high():
    # A fully patched Ubuntu server must not be rated HIGH on its banner,
    # but an end-of-life Raspbian carries the same tag, so not "low"
    # either: CRITICAL version matches on a distro build rate MEDIUM.
    results = [_version_match(f"CVE-{i}", Severity.CRITICAL) for i in range(5)]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port(distro="Ubuntu")), None)

    assert all(v.vuln_type == "cve_possible" for v in report.vulnerabilities)
    assert report.risk_level == "medium"
    assert report.risk_score == VulnerabilityChecker.MEDIUM_BAND_MIN


def test_distro_build_without_critical_matches_keeps_the_low_cap():
    results = [_version_match(f"CVE-{i}", Severity.HIGH) for i in range(5)]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port(distro="Debian")), None)

    assert report.risk_level == "low"
    assert report.risk_score == VulnerabilityChecker.CVE_POSSIBLE_SCORE_CAP


def test_version_nvd_does_not_list_is_unchecked_and_not_an_outage():
    # NVD answered every time; it just has no record of these versions.
    # Each service is reported as not checked (never clean), and the
    # scan keeps asking: this is not the three-failures-in-a-row outage.
    from scanner.cve_lookup import CveNotListedError

    class NotListed:
        def __init__(self):
            self.calls = 0

        def get_or_lookup(self, product, version, cpe):
            self.calls += 1
            raise CveNotListedError("NVD does not list thing 1.0", 404)

    cache = NotListed()
    vc = VulnerabilityChecker(cve_cache=cache)
    ports = [_versioned(p) for p in (8000, 8001, 8002, 8003, 8004)]
    port_scan = PortScanResult(
        ip_address="192.168.1.10", open_ports=ports, dangerous_ports=[],
    )

    report = vc.check(_device(), port_scan, None)

    assert cache.calls == 5
    kinds = [v.vuln_type for v in report.vulnerabilities]
    assert kinds == ["cve_lookup_unavailable"] * 5
    assert all("does not list" in v.details for v in report.vulnerabilities)


def test_lower_confidence_findings_share_the_overall_cve_cap():
    vc = VulnerabilityChecker()
    findings = [_version_match(f"V{i}", Severity.HIGH) for i in range(3)] + [
        _all_versions_match(f"A{i}", Severity.HIGH) for i in range(3)
    ]
    score, level = vc._compute_risk_score(findings)
    assert (score, level) == (30, "medium")  # never more than 30 from CVEs


# ---------------------------------------------------------------------------
# Per-port cap: the most severe are the ones shown
# ---------------------------------------------------------------------------

def _scored(cve_id, score, severity, vuln_type="cve_match"):
    return VulnerabilityDetail(
        vuln_type=vuln_type, severity=severity,
        details=f"{cve_id}: {LABEL_VERSION}: description", port=None,
        cvss_score=score,
    )


def test_shown_cves_are_the_highest_cvss_in_descending_order():
    # 8 matches of mixed severity, deliberately out of order, including
    # three CRITICALs whose order only the CVSS score can settle.
    results = [
        _scored("CVE-H75", 7.5, Severity.HIGH),
        _scored("CVE-C98", 9.8, Severity.CRITICAL),
        _scored("CVE-M50", 5.0, Severity.MEDIUM),
        _scored("CVE-C91", 9.1, Severity.CRITICAL),
        _scored("CVE-L20", 2.0, Severity.LOW),
        _scored("CVE-H88", 8.8, Severity.HIGH),
        _scored("CVE-C100", 10.0, Severity.CRITICAL),
        _scored("CVE-H70", 7.0, Severity.HIGH),
    ]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    shown = [v for v in report.vulnerabilities if v.vuln_type == "cve_match"]
    assert [v.details.split(":")[0] for v in shown] == [
        "CVE-C100", "CVE-C98", "CVE-C91", "CVE-H88", "CVE-H75",
    ]
    assert [v.cvss_score for v in shown] == [10.0, 9.8, 9.1, 8.8, 7.5]

    note = [v for v in report.vulnerabilities if v.vuln_type == "cve_truncated"]
    assert len(note) == 1
    assert note[0].details.startswith("+3 more")
    assert "5 of 8 CVEs shown" in note[0].details


def test_no_more_note_when_nothing_is_truncated():
    results = [_scored(f"CVE-{i}", 9.0 - i, Severity.HIGH) for i in range(5)]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    assert not any("more" in v.details for v in report.vulnerabilities)
    assert len(report.vulnerabilities) == 5


def test_findings_without_a_cvss_score_sort_by_severity_band():
    # Rows cached before the score was stored have none; they must still
    # sort CRITICAL first and never crash the comparison.
    results = [
        _scored("CVE-OLD-HIGH", None, Severity.HIGH),
        _scored("CVE-NEW-HIGH", 8.0, Severity.HIGH),
        _scored("CVE-OLD-CRIT", None, Severity.CRITICAL),
    ]
    vc = VulnerabilityChecker(cve_cache=FakeCache(results))

    report = vc.check(_device(), _port_scan(_ssh_port()), None)

    assert [v.details.split(":")[0] for v in report.vulnerabilities] == [
        "CVE-OLD-CRIT", "CVE-NEW-HIGH", "CVE-OLD-HIGH",
    ]
