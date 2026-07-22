"""
CVE Lookup Module for IoT Security Scanner.

Queries the NVD API 2.0 for known CVEs affecting a service identified by
Nmap's -sV output, and maps each finding into a VulnerabilityDetail.

Matching strategy:
- If a CPE is available (Nmap fingerprinted the service), query NVD with
  ``virtualMatchString=<cpe>`` and trust NVD's matching.
- Otherwise, fall back to ``keywordSearch=<product> <version>`` and keep
  only CVEs whose configurations reference the exact version string, to
  cut down on keyword false positives. Without a version we cannot filter,
  so the fallback declines to query at all.

Rate limiting respects NVD's published limits: 5 requests / 30s without an
API key (~6s spacing) and 50 / 30s with one (~0.6s spacing). Set the key in
the NVD_API_KEY environment variable; it is sent in the ``apiKey`` header.

All network/parse failures degrade to an empty result so a CVE lookup can
never break a scan.
"""

import logging
import os
import time
from typing import Optional

import requests

from .models import Severity, VulnerabilityDetail

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Per-request HTTP timeout (NVD can be slow under load).
REQUEST_TIMEOUT = 30

# Request spacing (seconds) to stay within NVD rate limits.
DELAY_WITHOUT_KEY = 6.0   # 5 requests / 30s
DELAY_WITH_KEY = 0.6      # 50 requests / 30s

# CVSS metric blocks in order of preference (newest / most accurate first).
_CVSS_METRIC_PRECEDENCE = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

# Monotonic timestamp of the last NVD request, for rate limiting.
_last_request_time: float = 0.0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lookup_cves(
    product: str,
    version: str,
    cpe: Optional[str],
) -> list[VulnerabilityDetail]:
    """
    Look up known CVEs for a service and return them as VulnerabilityDetails.

    Args:
        product: Product name from Nmap (e.g., "OpenSSH").
        version: Version string from Nmap (e.g., "8.9p1").
        cpe: CPE identifier from Nmap, or None if not fingerprinted.

    Returns:
        List of VulnerabilityDetail (vuln_type="cve_match"). Empty on any
        failure, when there is nothing to search on, or when no CVEs match.
    """
    if cpe:
        params = {"virtualMatchString": cpe}
        version_filter = False
    else:
        if not product or not version:
            # Need both for a meaningful, filterable keyword search.
            return []
        params = {"keywordSearch": f"{product} {version}".strip()}
        version_filter = True

    data = _query_nvd(params)
    if not data:
        return []

    results: list[VulnerabilityDetail] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        if not cve:
            continue
        if version_filter and not _version_in_configurations(cve, version):
            continue
        results.append(_to_vuln_detail(cve))

    return results


# ---------------------------------------------------------------------------
# NVD querying + rate limiting
# ---------------------------------------------------------------------------

def _rate_limit_delay() -> float:
    """Return the request spacing for the current API-key state."""
    return DELAY_WITH_KEY if os.getenv("NVD_API_KEY") else DELAY_WITHOUT_KEY


def _throttle() -> None:
    """Sleep just long enough to keep request spacing within the NVD limit."""
    global _last_request_time
    wait = _rate_limit_delay() - (time.monotonic() - _last_request_time)
    if wait > 0:
        time.sleep(wait)
    _last_request_time = time.monotonic()


def _query_nvd(params: dict) -> Optional[dict]:
    """Issue a rate-limited NVD request; return parsed JSON or None on error."""
    _throttle()

    headers = {}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    try:
        response = requests.get(
            NVD_API_URL,
            params=params,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        return response.json()
    except (requests.exceptions.RequestException, ValueError) as e:
        logger.warning(f"NVD query failed (params={params}): {e}")
        return None


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _extract_cvss_score(cve: dict) -> Optional[float]:
    """Return the base score from the highest-precedence CVSS block, or None."""
    metrics = cve.get("metrics", {})
    for metric_key in _CVSS_METRIC_PRECEDENCE:
        entries = metrics.get(metric_key)
        if entries:
            try:
                return entries[0]["cvssData"]["baseScore"]
            except (KeyError, IndexError, TypeError):
                continue
    return None


def _severity_from_score(score: float) -> Severity:
    """Map a CVSS base score to our Severity enum using NVD's v3.x bands."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def _english_description(cve: dict) -> str:
    """Return the English CVE description, or the first available one."""
    descriptions = cve.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            return desc.get("value", "")
    if descriptions:
        return descriptions[0].get("value", "")
    return ""


def _version_in_configurations(cve: dict, version: str) -> bool:
    """
    True if the version string appears in any CPE match criteria.

    Used only on the keyword-search fallback path to drop CVEs that the
    keyword matched but that do not actually reference this version.
    """
    if not version:
        return False
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if version in match.get("criteria", ""):
                    return True
    return False


def _to_vuln_detail(cve: dict) -> VulnerabilityDetail:
    """Convert one NVD 'cve' object into a VulnerabilityDetail."""
    cve_id = cve.get("id", "UNKNOWN-CVE")
    description = _english_description(cve)
    score = _extract_cvss_score(cve)
    severity = _severity_from_score(score) if score is not None else Severity.INFO

    details = f"{cve_id}: {description}" if description else cve_id

    return VulnerabilityDetail(
        vuln_type="cve_match",
        severity=severity,
        details=details,
        remediation=(
            f"Review {cve_id} and update the affected service to a "
            f"patched version."
        ),
        port=None,
    )
