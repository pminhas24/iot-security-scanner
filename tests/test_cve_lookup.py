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

    def fake_get(url, params=None, headers=None, timeout=None):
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
# CPE match path
# ---------------------------------------------------------------------------

def test_cpe_path_uses_virtual_match_string(monkeypatch):
    cpe = "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
    calls = _patch_get(monkeypatch, _payload(_cve("CVE-2024-0001", score=7.5)))

    cve_lookup.lookup_cves("OpenSSH", "8.9p1", cpe)

    assert calls[0]["params"].get("virtualMatchString") == cpe
    assert "keywordSearch" not in calls[0]["params"]


def test_cpe_path_returns_vuln_detail(monkeypatch):
    _patch_get(monkeypatch, _payload(
        _cve("CVE-2024-0001", score=7.5, description="RCE in service.")
    ))

    results = cve_lookup.lookup_cves(
        "OpenSSH", "8.9p1", "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
    )

    assert len(results) == 1
    v = results[0]
    assert isinstance(v, VulnerabilityDetail)
    assert v.vuln_type == "cve_match"
    assert "CVE-2024-0001" in v.details
    assert "RCE in service." in v.details
    assert v.severity == Severity.HIGH


def test_cpe_path_does_not_filter_by_version(monkeypatch):
    # CPE path trusts NVD's match; even with no matching version in the
    # configurations, the result is kept (unlike the keyword fallback).
    _patch_get(monkeypatch, _payload(
        _cve("CVE-2024-0009", score=5.0, cpe_criteria="cpe:2.3:a:x:y:1.0:*")
    ))

    results = cve_lookup.lookup_cves(
        "y", "9.9.9", "cpe:2.3:a:x:y:9.9.9:*:*:*:*:*:*:*"
    )

    assert len(results) == 1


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
    assert "virtualMatchString" not in calls[0]["params"]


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
    def boom(url, params=None, headers=None, timeout=None):
        raise exc

    monkeypatch.setattr(cve_lookup.requests, "get", boom)


def _status_get(monkeypatch, status):
    def fake_get(url, params=None, headers=None, timeout=None):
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
        lambda url, params=None, headers=None, timeout=None: BadJson({}),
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
