"""
CVE accuracy: Windows builds, unparseable versions, platform-only CVEs.

#34  OpenSSH for Windows was read as version "for_Windows_10.4".
#43  An empty keyword search was reported as "no known CVEs found".
#50  A Linux/musl-only CVE counted against OpenSSH on Windows.

No live NVD calls: every response below is written by hand in the shape of
NVD's CVE API 2.0. CVE-2026-123158's real record was not available offline,
so its configuration here is a reconstruction, not a recording.
"""

import argparse

import pytest

import cli
from scanner import cve_lookup
from scanner.cve_cache import CveCache, InMemoryCveStore
from scanner.cve_status import cve_check_line, cve_counts
from scanner.models import (
    DeviceScanResult, PortScanResult, VulnerabilityReport,
)
from scanner.network_discovery import DiscoveredDevice
from scanner.port_scanner import PortScanner
from scanner.service_signatures import identify_service
from scanner.tcp_probe import ProbeResult
from scanner.vulnerability_checker import VulnerabilityChecker

IP = "192.168.1.50"
WINDOWS_BANNER = b"SSH-2.0-OpenSSH_for_Windows_10.4\r\n"
OPENSSH_ANY = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
LINUX = {"criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
         "vulnerable": False}
WINDOWS = {"criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*",
           "vulnerable": False}
MUSL = {"criteria": "cpe:2.3:a:musl-libc:musl:-:*:*:*:*:*:*:*",
        "vulnerable": False}


class _Response:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._payload = payload
        self.status_code = status

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise cve_lookup.requests.exceptions.HTTPError(self.status_code)

    def json(self) -> dict:
        return self._payload


def _entry(criteria: str = OPENSSH_ANY, **extra: object) -> dict:
    return {"criteria": criteria, "vulnerable": True,
            "versionEndExcluding": "10.7", **extra}


def _cve(cve_id: str, score: float, configurations: list,
         description: str = "A flaw in sshd.") -> dict:
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
        "configurations": configurations,
    }


def _limited_to(*platforms: dict) -> list:
    """OpenSSH before 10.7 AND running on one of these platforms."""
    return [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [_entry()]},
        {"operator": "OR", "cpeMatch": list(platforms)},
    ]}]


ANYWHERE = [{"nodes": [{"operator": "OR", "cpeMatch": [_entry()]}]}]


@pytest.fixture
def nvd(monkeypatch):
    """Answer NVD requests with the given CVEs; records the parameters."""
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda _s: None)
    calls: list[dict] = []
    cves: list[dict] = []

    def fake_get(url, params=None, **_kwargs):
        calls.append(params)
        return _Response({"vulnerabilities": [{"cve": c} for c in cves]})

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)

    class Nvd:
        pass

    Nvd.calls, Nvd.cves = calls, cves
    return Nvd


def _scan(banner: bytes, port: int = 8000) -> PortScanResult:
    scanner = PortScanner(
        probe=lambda *_a: ProbeResult.OPEN, fingerprint=True,
        read_banner=lambda *_a: banner,
    )
    return scanner.scan_device(IP, ports=[port])


def _check(scan: PortScanResult, cache: CveCache | None = None) -> VulnerabilityReport:
    checker = VulnerabilityChecker(
        cve_cache=cache or CveCache(InMemoryCveStore()), test_credentials=False)
    return checker.check(DiscoveredDevice(ip_address=IP), scan)


def _kinds(report: VulnerabilityReport) -> list[str]:
    return [v.vuln_type for v in report.vulnerabilities]


def _cve_line(scan: PortScanResult, report: VulnerabilityReport) -> str:
    return cve_check_line(DeviceScanResult(
        device=DiscoveredDevice(ip_address=IP), port_scan=scan,
        vulnerability_report=report), "on")


# --- #34: parsing ---------------------------------------------------------

@pytest.mark.parametrize("banner, version", [
    (WINDOWS_BANNER, "10.4"),
    (b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", "8.1"),
    (b"SSH-2.0-OpenSSH_for_Windows_9.5p1\r\n", "9.5p1"),
])
def test_openssh_for_windows_is_its_own_product(banner, version):
    assert identify_service(22, banner) == ("OpenSSH for Windows", version)


def test_openssh_for_windows_is_looked_up_by_cpe(nvd):
    report = _check(_scan(WINDOWS_BANNER))

    assert [c.get("cpeName") for c in nvd.calls] == [
        "cpe:2.3:a:openbsd:openssh:10.4:*:*:*:*:*:*:*"]
    assert report.vulnerabilities == []


def test_a_match_on_a_microsoft_build_is_lower_confidence(nvd):
    # Microsoft's version numbers are not upstream's, so a version match is
    # weaker evidence - but a CRITICAL one must not read as "low" either.
    nvd.cves.append(_cve("CVE-2026-0001", 9.8, ANYWHERE))

    report = _check(_scan(WINDOWS_BANNER))

    assert _kinds(report) == ["cve_possible"]
    assert "Microsoft" in report.vulnerabilities[0].details
    assert report.risk_level == "medium"


# --- #34 / #43: "not checked", never "no known CVEs" ----------------------

@pytest.mark.parametrize("banner", [
    b"SSH-2.0-SomethingElse_1.2\r\n",          # not in the CPE map (#43)
    b"SSH-2.0-OpenSSH_weird-build\r\n",        # mapped, version unusable
    b"SSH-2.0-dropbear\r\n",                   # named, no version at all
    b"HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n",
    b"SSH-2.0-OpenSSH_for_Windows\r\n",
])
def test_a_service_that_could_not_be_looked_up_is_not_clean(nvd, banner):
    scan = _scan(banner)
    report = _check(scan)

    assert _kinds(report) == ["cve_lookup_unavailable"]
    assert "NOT checked" in report.vulnerabilities[0].details
    line = _cve_line(scan, report)
    assert "INCOMPLETE" in line and "1 of 1" in line
    assert "no known CVEs" not in line


def test_the_scan_summary_counts_a_named_but_unversioned_service(nvd):
    scan = _scan(b"SSH-2.0-dropbear\r\n")
    result = DeviceScanResult(device=DiscoveredDevice(ip_address=IP),
                              port_scan=scan, vulnerability_report=_check(scan))
    identified, _matches, unavailable, _possible = cve_counts(result)
    assert (identified, unavailable) == (1, 1)


def test_unversioned_service_is_never_sent_to_nvd(nvd):
    _check(_scan(b"SSH-2.0-dropbear\r\n"))
    assert nvd.calls == []


def test_server_text_in_a_page_body_does_not_name_a_product():
    assert identify_service(
        80, b"HTTP/1.0 200 OK\r\n\r\n<p>\r\nServer: broken\r\n") is None


def test_retrying_is_not_suggested_when_nvd_has_no_answer(nvd):
    report = _check(_scan(b"SSH-2.0-SomethingElse_1.2\r\n"))
    assert "again later" not in report.vulnerabilities[0].remediation


def test_an_unlisted_service_is_asked_about_once_per_scan(nvd):
    cache = CveCache(InMemoryCveStore())
    scan = _scan(b"SSH-2.0-SomethingElse_1.2\r\n")
    first, second = _check(scan, cache), _check(scan, cache)

    assert len(nvd.calls) == 1
    assert _kinds(first) == _kinds(second) == ["cve_lookup_unavailable"]


def test_clean_results_cached_by_v0_1_0_are_not_reused(nvd):
    store = InMemoryCveStore()
    for old_key in ("v2:kw:SomethingElse|1.2",):
        store.upsert_cve_cache(old_key, None, "SomethingElse", "1.2", "[]")

    report = _check(_scan(b"SSH-2.0-SomethingElse_1.2\r\n"), CveCache(store))

    assert _kinds(report) == ["cve_lookup_unavailable"]


# --- #50: CVEs for another platform ---------------------------------------

@pytest.mark.parametrize("configurations, description", [
    (_limited_to(LINUX), "A flaw."),
    (_limited_to(LINUX, MUSL), "A flaw."),
    ([{"nodes": [{"operator": "AND", "cpeMatch": [_entry(), MUSL]}]}], "A flaw."),
    ([{"nodes": [{"cpeMatch": [_entry(
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:linux:*:*")]}]}], "A flaw."),
    (ANYWHERE, "sshd built against musl libc mishandles a buffer."),
])
def test_linux_only_cve_does_not_raise_a_windows_device(
        nvd, configurations, description):
    nvd.cves.append(_cve("CVE-2026-123158", 9.8, configurations, description))

    report = _check(_scan(b"SSH-2.0-OpenSSH_for_Windows_10.6\r\n"))

    assert _kinds(report) == ["cve_possible"]
    assert "Linux" in report.vulnerabilities[0].details
    assert "Windows" in report.vulnerabilities[0].details
    assert report.risk_level == "low"


@pytest.mark.parametrize("configurations", [
    ANYWHERE,
    _limited_to(LINUX, WINDOWS),
    _limited_to(LINUX) + ANYWHERE,
    # A second product, not a platform: says nothing about Windows.
    _limited_to({"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                 "vulnerable": False}),
])
def test_cve_that_can_apply_to_windows_still_counts(nvd, configurations):
    nvd.cves.append(_cve("CVE-2026-0002", 9.8, configurations))
    report = _check(_scan(WINDOWS_BANNER))
    assert report.risk_level == "medium"


def test_linux_only_cve_still_counts_in_full_elsewhere(nvd):
    nvd.cves.append(_cve("CVE-2026-123158", 9.8, _limited_to(LINUX)))
    report = _check(_scan(b"SSH-2.0-OpenSSH_10.6\r\n"))
    assert _kinds(report) == ["cve_match"]
    assert report.risk_level == "high"


def test_platform_survives_the_cache(nvd):
    # The same CPE is shared by upstream and Windows builds, so the answer
    # cached for a Linux box must still know the CVE is Linux-only.
    nvd.cves.append(_cve("CVE-2026-123158", 9.8, _limited_to(LINUX)))
    cache = CveCache(InMemoryCveStore())
    _check(_scan(b"SSH-2.0-OpenSSH_10.6\r\n"), cache)

    report = _check(_scan(b"SSH-2.0-OpenSSH_for_Windows_10.6\r\n"), cache)

    assert len(nvd.calls) == 1
    assert report.risk_level == "low"


def test_cve_status_line_is_unchanged_for_a_real_clean_answer(nvd):
    scan = _scan(b"SSH-2.0-OpenSSH_9.9\r\n")
    assert _cve_line(scan, _check(scan)) == (
        "CVE check: 1 service(s) checked, no known CVEs found")
    assert isinstance(cli.build_parser(), argparse.ArgumentParser)


# --- Found in review ------------------------------------------------------

@pytest.mark.parametrize("banner, expected", [
    (b"220 Microsoft FTP Service\r\n", ("Microsoft FTP Service", "")),
    (b"220-FileZilla Server 1.7.0\r\n", ("FileZilla", "1.7.0")),
    (b"220-FileZilla Server version 0.9.41 beta\r\n", ("FileZilla", "0.9.41")),
    (b"220 ProFTPD Server (Debian) [::ffff:10.0.0.1]\r\n", ("ProFTPD", "")),
    (b"220 (vsFTPd)\r\n", ("vsFTPd", "")),
    (b"220---------- Welcome to Pure-FTPd [TLS] ----------\r\n", ("Pure-FTPd", "")),
    (b"220 Welcome to my device\r\n", None),
])
def test_ftp_servers_that_name_themselves_are_noticed(banner, expected):
    assert identify_service(21, banner) == expected


@pytest.mark.parametrize("banner, expected", [
    (b"HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n<p>\r\nServer: lighttpd/1.4.99</p>",
     ("nginx", "")),
    (b"HTTP/1.0 200 OK\r\n\r\nSSH-2.0-OpenSSH_for_Windows_9.5\r\n", None),
    (b"HTTP/1.0 200 OK\r\nX-Backend-Server: foo/1.0\r\nServer: nginx/1.18.0\r\n\r\n",
     ("nginx", "1.18.0")),
])
def test_only_the_real_header_identifies_a_web_server(banner, expected):
    assert identify_service(80, banner) == expected


def test_a_major_version_alone_is_not_enough_to_call_a_service_clean(nvd):
    # "ServerTokens Major" makes Apache announce just "Apache/2".
    report = _check(_scan(b"HTTP/1.0 200 OK\r\nServer: Apache/2\r\n\r\n"))
    assert _kinds(report) == ["cve_lookup_unavailable"]


def test_other_platform_cves_never_push_out_one_that_applies(nvd):
    nvd.cves.extend(_cve(f"CVE-2026-1{i}", 10.0, _limited_to(LINUX))
                    for i in range(5))
    nvd.cves.append(_cve("CVE-2026-9", 9.8, ANYWHERE))

    report = _check(_scan(WINDOWS_BANNER))

    assert report.vulnerabilities[0].details.startswith("CVE-2026-9:")
    assert report.risk_level == "medium"


@pytest.mark.parametrize("configurations, description", [
    (ANYWHERE, "All platforms including Windows; harder to exploit on musl."),
    (ANYWHERE, "On glibc systems exploitation is harder."),
    (_limited_to(LINUX) + [{"nodes": [{"cpeMatch": [
        {"criteria": "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*",
         "vulnerable": True}]}]}], "A flaw."),
    ([{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [_entry()]},
        {"operator": "OR", "negate": True, "cpeMatch": [LINUX]}]}], "A flaw."),
])
def test_a_cve_is_not_played_down_when_windows_may_be_affected(
        nvd, configurations, description):
    nvd.cves.append(_cve("CVE-2026-0003", 9.8, configurations, description))
    assert _check(_scan(WINDOWS_BANNER)).risk_level == "medium"


def test_other_windows_servers_are_not_raised_by_a_linux_only_cve(nvd):
    apache = _entry("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
    nvd.cves.append(_cve("CVE-2026-0004", 9.8, [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [apache]},
        {"operator": "OR", "cpeMatch": [LINUX]}]}]))

    on_windows = _check(_scan(
        b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Win64)\r\n\r\n"))
    elsewhere = _check(_scan(
        b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49\r\n\r\n"))

    assert (on_windows.risk_level, elsewhere.risk_level) == ("low", "high")


def test_windows_and_upstream_openssh_ask_nvd_the_same_question(monkeypatch):
    # They share a cache entry, so the fallback search must match too.
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda _s: None)
    keywords = []

    def fake_get(url, params=None, **_kwargs):
        if "cpeName" in params:
            return _Response({}, 404)
        keywords.append(params["keywordSearch"])
        return _Response({"vulnerabilities": []})

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)
    cache = CveCache(InMemoryCveStore())
    _check(_scan(b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n"), cache)
    _check(_scan(b"SSH-2.0-OpenSSH_9.5\r\n"), cache)
    assert keywords == ["OpenSSH 9.5"]


def test_a_corrupt_cache_row_is_looked_up_again(nvd):
    store = InMemoryCveStore()
    store.upsert_cve_cache(
        "v3:cpe:2.3:a:openbsd:openssh:9.9:*:*:*:*:*:*:*", None, "", "", "{broken")
    _check(_scan(b"SSH-2.0-OpenSSH_9.9\r\n"), CveCache(store))
    assert len(nvd.calls) == 1
