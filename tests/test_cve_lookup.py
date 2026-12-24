"""
Tests for the standalone NVD CVE lookup module.

No real NVD calls are made: requests.get is monkeypatched everywhere, and
time.sleep is captured (never actually slept) so rate-limiting can be
asserted without slowing the suite.

The 'scanner' package is stubbed before import so we skip
scanner/__init__.py (which drags in paramiko/scapy via the checker) and
load cve_lookup, which only needs scanner.models.
"""

import os
import sys
import types

import pytest
import requests

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner import cve_lookup  # noqa: E402
from scanner.models import Severity, VulnerabilityDetail  # noqa: E402


# ---------------------------------------------------------------------------
# Fakes / helpers
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"status {self.status_code}")

    def json(self):
        return self._payload


def _cve(cve_id, score=None, metric="cvssMetricV31",
         description="A vulnerability.", cpe_criteria=None, extra_metrics=None):
    """Build one NVD 'cve' object."""
    cve = {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": description}],
    }
    metrics = {}
    if score is not None:
        metrics[metric] = [{"cvssData": {"baseScore": score}}]
    if extra_metrics:
        metrics.update(extra_metrics)
    if metrics:
        cve["metrics"] = metrics
    if cpe_criteria is not None:
        cve["configurations"] = [
            {"nodes": [{"cpeMatch": [
                {"criteria": cpe_criteria, "vulnerable": True}
            ]}]}
        ]
    return cve


def _payload(*cves):
    return {"vulnerabilities": [{"cve": c} for c in cves]}


def _patch_get(monkeypatch, payload):
    """Patch requests.get to record calls and return a canned payload."""
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None, **_kw):
        calls.append({"url": url, "params": params or {}, "headers": headers or {}})
        return FakeResponse(payload)

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)
    return calls


@pytest.fixture(autouse=True)
def _reset_and_capture_sleep(monkeypatch):
    """Reset rate-limiter state and capture (never perform) sleeps."""
    cve_lookup._last_request_time = 0.0
    sleeps = []
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return sleeps


# ---------------------------------------------------------------------------
# CPE path: NVD applies its own version ranges (#28)
# ---------------------------------------------------------------------------

_OPENSSH_CPE = "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"


def _ranged(cve_id, score, criteria, **bounds):
    """An NVD 'cve' whose configuration is one vulnerable cpeMatch entry."""
    cve = _cve(cve_id, score=score)
    cve["configurations"] = [{"nodes": [{"cpeMatch": [
        {"criteria": criteria, "vulnerable": True, **bounds}
    ]}]}]
    return cve


def test_cpe_path_asks_nvd_by_cpe_name_for_vulnerable_matches(monkeypatch):
    calls = _patch_get(monkeypatch, _payload())

    cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)

    params = calls[0]["params"]
    # cpeName + isVulnerable makes NVD evaluate its version ranges for us.
    assert params.get("cpeName") == _OPENSSH_CPE
    assert "isVulnerable" in params
    assert "keywordSearch" not in params
    assert "virtualMatchString" not in params


def test_range_based_cve_is_reported_as_a_version_match(monkeypatch):
    # The whole point of #28: this CVE names no exact version, only
    # "OpenSSH before 9.6". The old keyword filter dropped it.
    _patch_get(monkeypatch, _payload(_ranged(
        "CVE-2023-48795", 5.9,
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        versionEndExcluding="9.6",
    )))

    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)

    assert len(results) == 1
    v = results[0]
    assert isinstance(v, VulnerabilityDetail)
    assert v.vuln_type == "cve_match"
    assert v.severity == Severity.MEDIUM
    assert v.details.startswith(
        "CVE-2023-48795: may be affected (based on version): "
    )


def test_exact_version_cve_is_reported_as_a_version_match(monkeypatch):
    _patch_get(monkeypatch, _payload(_ranged(
        "CVE-2021-41773", 9.8,
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
    )))

    results = cve_lookup.lookup_cves(
        "Apache", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    )

    assert [v.vuln_type for v in results] == ["cve_match"]
    assert results[0].severity == Severity.CRITICAL


def test_cve_listed_against_every_version_is_lower_confidence(monkeypatch):
    # Real example: CVE-2008-3844 (CVSS 9.3) is about trojaned Red Hat
    # packages from 2008, but NVD records it against openssh with no
    # version bounds at all, so it comes back for every OpenSSH ever.
    _patch_get(monkeypatch, _payload(_ranged(
        "CVE-2008-3844", 9.3, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
    )))

    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)

    assert len(results) == 1
    assert results[0].vuln_type == "cve_possible"
    assert "lower confidence" in results[0].details
    assert "every version" in results[0].details


def test_version_bound_on_any_entry_for_our_product_counts(monkeypatch):
    # Mixed configuration: an unbounded entry for another product and a
    # bounded one for ours. Ours is what matters.
    cve = _cve("CVE-2020-0001", score=7.5)
    cve["configurations"] = [{"nodes": [{"cpeMatch": [
        {"criteria": "cpe:2.3:o:redhat:enterprise_linux:*:*:*:*:*:*:*:*",
         "vulnerable": True},
        {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
         "vulnerable": True, "versionStartIncluding": "8.5",
         "versionEndExcluding": "9.8"},
    ]}]}]
    _patch_get(monkeypatch, _payload(cve))

    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)

    assert results[0].vuln_type == "cve_match"


def test_cve_with_no_readable_configuration_is_lower_confidence(monkeypatch):
    _patch_get(monkeypatch, _payload(_cve("CVE-2024-0009", score=5.0)))

    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)

    assert results[0].vuln_type == "cve_possible"


def test_wording_never_says_vulnerable(monkeypatch):
    _patch_get(monkeypatch, _payload(
        _ranged("CVE-A", 9.8, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                versionEndExcluding="9.6"),
        _ranged("CVE-B", 9.3, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"),
    ))
    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)
    _patch_get(monkeypatch, _payload(_cve(
        "CVE-C", score=5.0,
        cpe_criteria="cpe:2.3:a:vendor:thing:1.4.55:*:*:*:*:*:*:*")))
    results += cve_lookup.lookup_cves("thing", "1.4.55", None)

    assert len(results) == 3
    for v in results:
        # Our own words (the NVD description is theirs, and is "A
        # vulnerability." in this fixture - strip it before checking).
        ours = (v.details.replace("A vulnerability.", "") + v.remediation).lower()
        assert "may be affected" in ours
        assert "vulnerable" not in ours
        assert "is affected" not in ours


def test_cpe_rejected_by_nvd_falls_back_to_keyword_search(monkeypatch):
    # A CPE name NVD refuses (HTTP 404) must not become "lookup
    # unavailable" for that service on every scan; ask by keyword instead.
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None, **_kw):
        calls.append(dict(params or {}))
        if "cpeName" in (params or {}):
            return FakeResponse({}, status=404)
        return FakeResponse(_payload(_cve(
            "CVE-KW", score=5.0,
            cpe_criteria="cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")))

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)

    results = cve_lookup.lookup_cves(
        "nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    )

    assert [("cpeName" in c, "keywordSearch" in c) for c in calls] == [
        (True, False), (False, True),
    ]
    assert [v.vuln_type for v in results] == ["cve_possible"]


def test_cpe_path_failure_other_than_404_is_still_a_failed_lookup(monkeypatch):
    _status_get(monkeypatch, 503)
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)


# ---------------------------------------------------------------------------
# Keyword fallback path
# ---------------------------------------------------------------------------

def test_keyword_fallback_uses_keyword_search(monkeypatch):
    calls = _patch_get(monkeypatch, _payload(
        _cve("CVE-2024-0002", score=5.0,
             cpe_criteria="cpe:2.3:a:vendor:lighttpd:1.4.55:*:*:*:*:*:*:*")
    ))

    cve_lookup.lookup_cves("lighttpd", "1.4.55", None)

    assert calls[0]["params"].get("keywordSearch") == "lighttpd 1.4.55"
    assert "cpeName" not in calls[0]["params"]


def test_keyword_fallback_results_are_labelled_lower_confidence(monkeypatch):
    _patch_get(monkeypatch, _payload(
        _cve("CVE-2024-0002", score=5.0,
             cpe_criteria="cpe:2.3:a:vendor:thing:1.4.55:*:*:*:*:*:*:*")
    ))

    results = cve_lookup.lookup_cves("thing", "1.4.55", None)

    assert results[0].vuln_type == "cve_possible"
    assert "lower confidence" in results[0].details
    assert "product name and version text" in results[0].details


def test_keyword_fallback_matches_the_whole_version_not_a_prefix(monkeypatch):
    # "2.4.4" must not match a CVE recorded against "2.4.49".
    _patch_get(monkeypatch, _payload(
        _cve("CVE-OTHER", score=9.8,
             cpe_criteria="cpe:2.3:a:vendor:thing:2.4.49:*:*:*:*:*:*:*")
    ))

    # Nothing left after the filter means "not checked", never clean (#43).
    with pytest.raises(cve_lookup.CveNotListedError):
        cve_lookup.lookup_cves("thing", "2.4.4", None)


def test_keyword_fallback_filters_out_non_matching_version(monkeypatch):
    # Two CVEs: one references version 1.4.55 in its CPE configs, the other
    # references 1.0.0. Only the matching-version one survives the filter.
    _patch_get(monkeypatch, _payload(
        _cve("CVE-MATCH", score=7.0,
             cpe_criteria="cpe:2.3:a:vendor:lighttpd:1.4.55:*:*:*:*:*:*:*"),
        _cve("CVE-NOPE", score=9.0,
             cpe_criteria="cpe:2.3:a:vendor:lighttpd:1.0.0:*:*:*:*:*:*:*"),
    ))

    results = cve_lookup.lookup_cves("lighttpd", "1.4.55", None)

    ids = [v.details.split(":")[0] for v in results]
    assert ids == ["CVE-MATCH"]


def test_keyword_fallback_without_version_returns_empty(monkeypatch):
    # Without a version we cannot run the false-positive filter, so the
    # fallback path declines to query rather than flood with matches.
    calls = _patch_get(monkeypatch, _payload(_cve("CVE-2024-0003", score=5.0)))

    results = cve_lookup.lookup_cves("lighttpd", "", None)

    assert results == []
    assert calls == []  # no NVD request issued


# ---------------------------------------------------------------------------
# CVSS -> Severity mapping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("score,expected", [
    (10.0, Severity.CRITICAL),
    (9.0, Severity.CRITICAL),
    (8.9, Severity.HIGH),
    (7.0, Severity.HIGH),
    (6.9, Severity.MEDIUM),
    (4.0, Severity.MEDIUM),
    (3.9, Severity.LOW),
    (0.1, Severity.LOW),
    (0.0, Severity.INFO),
])
def test_severity_from_score(score, expected):
    assert cve_lookup._severity_from_score(score) == expected


def test_cvss_version_precedence_prefers_v31(monkeypatch):
    # v3.1 score should win over v3.0 and v2 when all are present.
    cve = _cve(
        "CVE-2024-0004", score=5.0, metric="cvssMetricV31",
        extra_metrics={
            "cvssMetricV30": [{"cvssData": {"baseScore": 9.0}}],
            "cvssMetricV2": [{"cvssData": {"baseScore": 10.0}}],
        },
    )
    assert cve_lookup._extract_cvss_score(cve) == 5.0


def test_cvss_v4_is_used_when_no_v3_score_exists(monkeypatch):
    cve = _cve(
        "CVE-2025-0001", score=9.3, metric="cvssMetricV40",
        extra_metrics={"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]},
    )
    assert cve_lookup._extract_cvss_score(cve) == 9.3


def test_cvss_falls_back_to_v2_when_only_v2_present(monkeypatch):
    cve = _cve("CVE-2024-0005", score=8.0, metric="cvssMetricV2")
    assert cve_lookup._extract_cvss_score(cve) == 8.0


def test_unscored_cve_maps_to_info(monkeypatch):
    _patch_get(monkeypatch, _payload(_cve("CVE-2024-0006", score=None)))

    results = cve_lookup.lookup_cves(
        "thing", "1.0", "cpe:2.3:a:x:thing:1.0:*:*:*:*:*:*:*"
    )

    assert len(results) == 1
    assert results[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def test_rate_limit_delay_without_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert cve_lookup._rate_limit_delay() == 6.0


def test_rate_limit_delay_with_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret")
    assert cve_lookup._rate_limit_delay() == 0.6


def test_apikey_header_sent_only_when_key_present(monkeypatch):
    payload = _payload(_cve("CVE-2024-0007", score=5.0))

    calls = _patch_get(monkeypatch, payload)
    monkeypatch.setenv("NVD_API_KEY", "secret")
    cve_lookup.lookup_cves("x", "1", "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*")
    assert calls[0]["headers"].get("apiKey") == "secret"

    calls2 = _patch_get(monkeypatch, payload)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    cve_lookup.lookup_cves("x", "1", "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*")
    assert "apiKey" not in calls2[0]["headers"]


def test_throttle_sleeps_remaining_gap(monkeypatch, _reset_and_capture_sleep):
    sleeps = _reset_and_capture_sleep
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    # Control monotonic: first call records t=100; second call at t=100.5
    # leaves 6.0 - 0.5 = 5.5s still to wait.
    times = iter([100.0, 100.0, 100.5, 100.5])
    monkeypatch.setattr(cve_lookup.time, "monotonic", lambda: next(times))

    cve_lookup._throttle()   # first request, no prior -> no sleep
    cve_lookup._throttle()   # too soon -> must wait the remaining gap

    assert sleeps == pytest.approx([5.5])


# ---------------------------------------------------------------------------
# Failure is not "no CVEs" (#20)
#
# A lookup that could not be completed must be distinguishable from a
# lookup that completed and matched nothing: the first raises
# CveLookupError, the second returns []. Callers must never treat the
# first as a clean result.
# ---------------------------------------------------------------------------

_CPE = "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*"


def _raising_get(monkeypatch, exc):
    def boom(url, params=None, headers=None, timeout=None, **_kw):
        raise exc

    monkeypatch.setattr(cve_lookup.requests, "get", boom)


def _status_get(monkeypatch, status):
    def fake_get(url, params=None, headers=None, timeout=None, **_kw):
        return FakeResponse({}, status=status)

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)


def test_successful_lookup_with_no_matches_returns_empty_list(monkeypatch):
    _patch_get(monkeypatch, _payload())
    assert cve_lookup.lookup_cves("x", "1", _CPE) == []


def test_timeout_raises_lookup_error(monkeypatch):
    _raising_get(monkeypatch, requests.exceptions.Timeout("read timed out"))
    with pytest.raises(cve_lookup.CveLookupError) as excinfo:
        cve_lookup.lookup_cves("x", "1", _CPE)
    assert "timed out" in str(excinfo.value)


def test_connection_error_raises_lookup_error(monkeypatch):
    _raising_get(
        monkeypatch, requests.exceptions.ConnectionError("network down")
    )
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.lookup_cves("x", "1", _CPE)


def test_http_server_error_raises_lookup_error(monkeypatch):
    _status_get(monkeypatch, 503)
    with pytest.raises(cve_lookup.CveLookupError) as excinfo:
        cve_lookup.lookup_cves("x", "1", _CPE)
    assert "503" in str(excinfo.value)


@pytest.mark.parametrize("status", [403, 429])
def test_rate_limit_response_raises_lookup_error(monkeypatch, status):
    # NVD answers 403 when its rate limit is exceeded; 429 is the generic
    # "too many requests" status.
    _status_get(monkeypatch, status)
    with pytest.raises(cve_lookup.CveLookupError) as excinfo:
        cve_lookup.lookup_cves("x", "1", _CPE)
    assert "rate limit" in str(excinfo.value)


def test_unparseable_response_raises_lookup_error(monkeypatch):
    class BadJson(FakeResponse):
        def json(self):
            raise ValueError("not json")

    monkeypatch.setattr(
        cve_lookup.requests, "get",
        lambda url, params=None, headers=None, timeout=None, **_kw: BadJson({}),
    )
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.lookup_cves("x", "1", _CPE)


def test_keyword_path_failure_also_raises(monkeypatch):
    _raising_get(monkeypatch, requests.exceptions.Timeout("read timed out"))
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.lookup_cves("OpenSSH", "8.9p1", None)


@pytest.mark.parametrize("body", [
    {},                                   # no "vulnerabilities" key at all
    {"message": "Service overloaded"},    # error-shaped body with HTTP 200
    {"error": "rate limited"},
    {"vulnerabilities": None},
    {"vulnerabilities": "oops"},
    {"vulnerabilities": ["not-an-object"]},
    {"vulnerabilities": [{"cve": "not-an-object"}]},
])
def test_http_200_without_a_valid_result_list_raises(monkeypatch, body):
    # A 200 whose body is not a real result set is a failed lookup, not
    # "no CVEs" - otherwise it would be cached as clean for a week.
    _patch_get(monkeypatch, body)
    with pytest.raises(cve_lookup.CveLookupError):
        cve_lookup.lookup_cves("x", "1", _CPE)


def test_cpe_rejected_and_keyword_finds_nothing_is_not_a_clean_result(
    monkeypatch,
):
    # NVD does not know this exact version (HTTP 404 on the CPE name) and
    # the exact-version keyword search is empty. That is "could not
    # check", never "no CVEs": the keyword search misses range-based CVEs.
    def fake_get(url, params=None, headers=None, timeout=None, **_kw):
        if "cpeName" in (params or {}):
            return FakeResponse({}, status=404)
        return FakeResponse(_payload())

    monkeypatch.setattr(cve_lookup.requests, "get", fake_get)

    with pytest.raises(cve_lookup.CveNotListedError) as raised:
        cve_lookup.lookup_cves(
            "nginx", "1.99.0", "cpe:2.3:a:f5:nginx:1.99.0:*:*:*:*:*:*:*"
        )
    assert isinstance(raised.value, cve_lookup.CveLookupError)
    assert "does not list" in str(raised.value)


def test_cvss_score_is_kept_on_the_finding(monkeypatch):
    _patch_get(monkeypatch, _payload(_cve(
        "CVE-SCORED", score=9.1,
        cpe_criteria="cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")))
    results = cve_lookup.lookup_cves("OpenSSH", "8.9p1", _OPENSSH_CPE)
    assert results[0].cvss_score == 9.1
    assert results[0].to_dict()["cvss_score"] == 9.1
