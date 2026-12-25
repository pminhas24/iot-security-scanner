"""
CVE Lookup Module for IoT Security Scanner.

Queries the NVD API 2.0 for known CVEs that may affect a service
identified from its banner, and maps each one to a VulnerabilityDetail.

Matching strategy
-----------------
- **CPE path** (products in cpe_map.PRODUCT_CPES): query NVD with
  ``cpeName=<cpe>&isVulnerable``. NVD then applies its own applicability
  rules, including version *ranges* ("before 9.6"), which is how most
  CVEs are recorded. This was checked against the live API: for
  OpenSSH 7.4 it returns 45 CVEs where the old exact-version keyword
  search returned none. (``virtualMatchString`` was rejected: alone it
  finds nothing for "8.9p1", and with versionStart/versionEnd it wrongly
  includes CVEs fixed in the scanned version.)
- **Keyword fallback** (everything else): ``keywordSearch=<product>
  <version>``, keeping only CVEs whose configurations name that exact
  version. Without a version we cannot filter, so nothing is queried.
- If NVD rejects a CPE name outright (HTTP 404), that service falls back
  to the keyword search.
- A keyword search that finds nothing raises CveNotListedError: the
  service is reported as not checked, never as clean, because an empty
  exact-version search proves nothing (#43).

Confidence
----------
A match on a version number is evidence, not proof, so every finding is
worded "may be affected", never "vulnerable". Two grades:

- ``cve_match``    - NVD's version rules for this product cover the
                     version we saw.
- ``cve_possible`` - weaker: either a keyword-only match, or a CVE that
                     NVD lists against *every* version of the product
                     with no bounds at all. The latter are usually tied
                     to a platform or configuration (CVE-2008-3844 is
                     about trojaned Red Hat packages yet is recorded
                     against all of OpenSSH), so they come back for every
                     device running that software.

VulnerabilityChecker further downgrades ``cve_match`` to ``cve_possible``
when the banner shows a distribution build that may carry backported
fixes, or a Windows build. A finding's ``platform`` is set when NVD limits
the CVE to one platform, so a Linux-only CVE does not count against a
Windows service (#50).

Rate limiting respects NVD's published limits: 5 requests / 30s without
an API key (~6s spacing) and 50 / 30s with one (~0.6s spacing). Set the
key in the NVD_API_KEY environment variable; it is sent in the
``apiKey`` header.

A lookup that cannot be completed (timeout, connection error, HTTP error,
rate-limit response, unparseable body) raises CveLookupError. It never
returns an empty list: [] means "NVD answered and nothing matched", and a
caller must be able to tell that apart from "we could not ask" (#20).
Callers decide how to report the failure; VulnerabilityChecker records it
as a "CVE lookup unavailable" finding so the scan carries on.
"""

import logging
import os
import re
import time
from typing import Optional

import requests

from .cpe_map import cpe_vendor_product
from .models import Severity, VulnerabilityDetail, valid_cvss

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Per-request HTTP timeout (NVD can be slow under load).
REQUEST_TIMEOUT = 30

# Request spacing (seconds) to stay within NVD rate limits.
DELAY_WITHOUT_KEY = 6.0   # 5 requests / 30s
DELAY_WITH_KEY = 0.6      # 50 requests / 30s

# CVSS metric blocks in order of preference. v3.x first because it is by
# far the most widely populated; v4.0 before the legacy v2.
_CVSS_METRIC_PRECEDENCE = (
    "cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2",
)

# Monotonic timestamp of the last NVD request, for rate limiting.
_last_request_time: float = 0.0

# HTTP statuses that mean "you are being rate limited". NVD answers 403
# when its request limit is exceeded; 429 is the generic status.
_RATE_LIMIT_STATUSES = (403, 429)

# Finding types, by confidence (see module docstring).
CVE_MATCH = "cve_match"
CVE_POSSIBLE = "cve_possible"

# The words shown to the user for each kind of match. LABEL_VERSION is
# also what VulnerabilityChecker rewrites for distribution builds.
LABEL_VERSION = "may be affected (based on version)"
LABEL_ALL_VERSIONS = (
    "may be affected (lower confidence: NVD lists every version of this "
    "software, so it may depend on platform or configuration)"
)
LABEL_KEYWORD = (
    "may be affected (lower confidence: matched on product name and "
    "version text only)"
)

# musl is a C library for Linux only, so a flaw described in terms of it
# does not apply to a Windows build.
_LINUX_ONLY_TEXT_RE = re.compile(r"\bmusl\b", re.IGNORECASE)

# cpeMatch keys that bound a version range.
_VERSION_BOUND_KEYS = (
    "versionStartIncluding", "versionStartExcluding",
    "versionEndIncluding", "versionEndExcluding",
)


class CveLookupError(Exception):
    """
    Raised when an NVD lookup could not be completed.

    The message is a short, user-readable reason ("NVD request timed
    out", "NVD rate limit reached (HTTP 403)") suitable for showing in a
    scan result. ``status`` is the HTTP status when there was one.
    """

    def __init__(self, reason: str, status: Optional[int] = None) -> None:
        super().__init__(reason)
        self.status = status


class CveNotListedError(CveLookupError):
    """
    NVD answered, but has no record of this exact product version, and
    the exact-version keyword search found nothing either.

    That is "could not check", not "no CVEs": the keyword search misses
    CVEs recorded as version ranges. It is a CveLookupError so it is
    never cached or shown as clean, but it is not an NVD outage, so it
    must not count toward the checker's failure cut-off.
    """


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lookup_cves(
    product: str,
    version: str,
    cpe: Optional[str],
) -> list[VulnerabilityDetail]:
    """
    Look up known CVEs that may affect a service.

    Args:
        product: Product name from the banner (e.g., "OpenSSH").
        version: Version string from the banner (e.g., "8.9p1").
        cpe: CPE name built by cpe_map.build_cpe, or None when the
            product is not mapped or its version could not be parsed.

    Returns:
        List of VulnerabilityDetail with vuln_type "cve_match" or
        "cve_possible" (see module docstring). Empty when there is
        nothing to search on, or when NVD answered and nothing matched.

    Raises:
        CveLookupError: If NVD could not be queried or its answer could
            not be read. Never swallowed into an empty list.
        CveNotListedError: If only a keyword search was possible and it
            found nothing.
    """
    if cpe:
        try:
            return _lookup_by_cpe(cpe)
        except CveLookupError as e:
            if e.status != 404 or not (product and version):
                raise
            logger.warning(
                f"NVD rejected CPE name {cpe}; falling back to a keyword "
                f"search for {product} {version}"
            )
    return _lookup_by_keyword(product, version)


def _lookup_by_cpe(cpe: str) -> list[VulnerabilityDetail]:
    """CVEs NVD considers applicable to this exact CPE name."""
    # isVulnerable takes no value; an empty one is what requests sends
    # and NVD accepts (checked against the live API).
    params = {"cpeName": cpe, "isVulnerable": ""}
    vendor_product = cpe_vendor_product(cpe)

    results: list[VulnerabilityDetail] = []
    for cve in _cve_items(_query_nvd(params), params):
        if vendor_product and _has_version_bound(cve, *vendor_product):
            results.append(_to_vuln_detail(cve, CVE_MATCH, LABEL_VERSION))
        else:
            results.append(
                _to_vuln_detail(cve, CVE_POSSIBLE, LABEL_ALL_VERSIONS)
            )
        if vendor_product:
            results[-1].platform = _only_platform(cve, *vendor_product)
    return results


def _lookup_by_keyword(product: str, version: str) -> list[VulnerabilityDetail]:
    """Lower-confidence fallback for products with no CPE mapping."""
    if not product or not version:
        # Need both for a meaningful, filterable keyword search.
        return []
    params = {"keywordSearch": f"{product} {version}".strip()}

    found = [
        _to_vuln_detail(cve, CVE_POSSIBLE, LABEL_KEYWORD)
        for cve in _cve_items(_query_nvd(params), params)
        if _version_in_configurations(cve, version)
    ]
    if not found:
        # An empty exact-version keyword answer is not evidence of
        # anything; do not let it be cached or read as clean.
        raise CveNotListedError(
            f"NVD does not list {product} {version}, so it could "
            f"not be checked"
        )
    return found


def _cve_items(data: dict, params: dict) -> list[dict]:
    """
    Pull the list of 'cve' objects out of an NVD response.

    A real NVD answer always carries a "vulnerabilities" list, empty when
    nothing matched. An HTTP 200 without one (an error-shaped body such
    as {"message": ...}) is a failed lookup, not "no CVEs".
    """
    items = data.get("vulnerabilities")
    if not isinstance(items, list):
        raise _lookup_failed("NVD returned an unexpected response", params, None)

    total = data.get("totalResults")
    if isinstance(total, int) and total > len(items):
        logger.warning(
            f"NVD returned {len(items)} of {total} results "
            f"(params={params}); the rest are not shown"
        )

    cves: list[dict] = []
    for item in items:
        cve = item.get("cve") if isinstance(item, dict) else None
        # Every real entry is {"cve": {...}}. Anything else means the
        # response is not what we think it is; do not guess.
        if not isinstance(cve, dict) or not cve:
            raise _lookup_failed(
                "NVD returned an unexpected response", params, None
            )
        cves.append(cve)
    return cves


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


def _no_login(request: requests.PreparedRequest) -> requests.PreparedRequest:
    """An auth handler that adds nothing."""
    return request


def _query_nvd(params: dict) -> dict:
    """
    Issue a rate-limited NVD request and return the parsed JSON object.

    Raises:
        CveLookupError: On a timeout, connection error, rate-limit or
            other HTTP error status, or a body that is not a JSON object.
    """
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
            # Unlike requests to devices, this one uses the computer's proxy
            # and certificate settings: some networks need them to get out.
            # A .netrc login is never sent (an explicit auth disables it),
            # and no redirect may carry the API key elsewhere (#44).
            auth=_no_login,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout as e:
        raise _lookup_failed("NVD request timed out", params, e)
    except requests.exceptions.RequestException as e:
        raise _lookup_failed("could not reach NVD", params, e)

    status = getattr(response, "status_code", None)
    if status in _RATE_LIMIT_STATUSES:
        raise _lookup_failed(
            f"NVD rate limit reached (HTTP {status})", params, None, status
        )

    if isinstance(status, int) and 300 <= status < 400:
        raise _lookup_failed(
            f"NVD returned an unexpected redirect (HTTP {status})", params,
            None, status)

    try:
        response.raise_for_status()
    except requests.exceptions.RequestException as e:
        raise _lookup_failed(f"NVD returned HTTP {status}", params, e, status)

    try:
        data = response.json()
    except ValueError as e:
        raise _lookup_failed("NVD returned an unreadable response", params, e)
    if not isinstance(data, dict):
        raise _lookup_failed("NVD returned an unreadable response", params, None)
    return data


def _lookup_failed(
    reason: str,
    params: dict,
    cause: Optional[Exception],
    status: Optional[int] = None,
) -> CveLookupError:
    """Log a failed NVD query and build the error to raise for it."""
    logger.warning(f"NVD query failed (params={params}): {reason}: {cause}")
    error = CveLookupError(reason, status)
    error.__cause__ = cause
    return error


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _extract_cvss_score(cve: dict) -> Optional[float]:
    """Return the base score from the highest-precedence CVSS block, or None."""
    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        return None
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
    if not isinstance(descriptions, list):
        return ""
    for desc in descriptions:
        if isinstance(desc, dict) and desc.get("lang") == "en":
            return desc.get("value", "")
    if descriptions and isinstance(descriptions[0], dict):
        return descriptions[0].get("value", "")
    return ""


def _cpe_matches(cve: dict) -> list[dict]:
    """Every cpeMatch entry in a CVE's configurations, defensively."""
    matches: list[dict] = []
    configurations = cve.get("configurations", [])
    if not isinstance(configurations, list):
        return matches
    for config in configurations:
        nodes = config.get("nodes", []) if isinstance(config, dict) else []
        for node in nodes if isinstance(nodes, list) else []:
            entries = node.get("cpeMatch", []) if isinstance(node, dict) else []
            for entry in entries if isinstance(entries, list) else []:
                if isinstance(entry, dict):
                    matches.append(entry)
    return matches


def _has_version_bound(cve: dict, vendor: str, product: str) -> bool:
    """
    True if the CVE's configuration says something about *which versions*
    of our product are affected: a vulnerable entry for vendor:product
    with a concrete version or a version range.

    False means NVD lists the product with no version limits at all (or
    the configuration could not be read), which is the lower-confidence
    "every version" case described in the module docstring.
    """
    for entry in _cpe_matches(cve):
        if entry.get("vulnerable") is False:
            continue
        criteria = entry.get("criteria", "")
        if not isinstance(criteria, str):
            continue
        fields = criteria.split(":")
        if len(fields) < 6 or (fields[3], fields[4]) != (vendor, product):
            continue
        if fields[5] not in ("*", "-", ""):
            return True
        if any(entry.get(key) for key in _VERSION_BOUND_KEYS):
            return True
    return False


def _only_platform(cve: dict, vendor: str, product: str) -> str:
    """
    The one platform a CVE is limited to for our product, or "".

    NVD records "OpenSSH before 9.8, on Linux" either as an AND of our
    product and an operating system, or in the CPE's target_sw field. The
    CVE is only limited if every entry for our product is. Anything not
    understood counts as not limited, so a CVE is never played down by
    mistake.
    """
    description = _english_description(cve)
    if "windows" in description.lower() or any(
        "windows" in ":".join(_cpe_fields(e)[3:]).lower()
        for e in _cpe_matches(cve)
    ):
        return ""
    if _LINUX_ONLY_TEXT_RE.search(description):
        return "Linux"

    limits: list[str] = []
    configurations = cve.get("configurations", [])
    for config in configurations if isinstance(configurations, list) else []:
        nodes = _cpe_nodes(config)
        if any(node.get("negate") for node, _ in nodes) or (
                nodes and config.get("negate")):
            return ""
        config_is_and = config.get("operator") == "AND" if nodes else False
        for node, entries in nodes:
            ours = [e for e in entries if _is_product(e, vendor, product)
                    and e.get("vulnerable") is not False]
            if not ours:
                continue
            required: list[list[dict]] = []
            if config_is_and:
                required += [other for n, other in nodes if n is not node]
            if node.get("operator") == "AND":
                required += [[e] for e in entries if e not in ours]
            required_names = (_other_platform(group) for group in required)
            node_limit = next(filter(None, required_names), "")
            limits += [node_limit or _target_platform(e) for e in ours]

    if not limits or not all(limits):
        return ""
    return "Linux" if "Linux" in limits else limits[0]


def _cpe_nodes(config: object) -> list[tuple[dict, list[dict]]]:
    """(node, its cpeMatch entries) pairs of one configuration."""
    nodes = config.get("nodes", []) if isinstance(config, dict) else []
    if not isinstance(nodes, list):
        return []
    return [(n, _cpe_matches({"configurations": [{"nodes": [n]}]}))
            for n in nodes if isinstance(n, dict)]


def _cpe_fields(entry: dict) -> list[str]:
    """The 13 fields of an entry's CPE name, or [] if it is malformed."""
    criteria = entry.get("criteria", "")
    # A colon inside a field is escaped as "\:".
    fields = (re.split(r"(?<!\\):", criteria)
              if isinstance(criteria, str) else [])
    return fields if len(fields) == 13 else []


def _is_product(entry: dict, vendor: str, product: str) -> bool:
    return _cpe_fields(entry)[3:5] == [vendor, product]


def _target_platform(entry: dict) -> str:
    """Platform named in a CPE's target_sw field, or ""."""
    fields = _cpe_fields(entry)
    target = fields[10].lower() if fields else ""
    if target in ("", "*", "-"):
        return ""
    return "Linux" if "linux" in target else target


def _other_platform(entries: list[dict]) -> str:
    """
    Name the platform a set of alternatives requires, or "" if one of them
    is not a platform at all.
    """
    names: list[str] = []
    for entry in entries:
        fields = _cpe_fields(entry)
        if not fields:
            return ""
        part, vendor, product = fields[2:5]
        if (vendor, product) == ("musl-libc", "musl") or product == "glibc":
            names.append("Linux")
        elif part != "o":
            return ""
        else:
            names.append("Linux" if "linux" in vendor + product
                         else product.replace("_", " "))
    if not names:
        return ""
    return "Linux" if "Linux" in names else names[0]


def _version_in_configurations(cve: dict, version: str) -> bool:
    """
    True if the configurations name exactly this version.

    Used only on the keyword-search fallback path to drop CVEs that the
    keyword matched but that do not actually reference this version. The
    version is compared against the CPE's version field as a whole, so
    "2.4.4" does not match a CVE recorded against "2.4.49".
    """
    if not version:
        return False
    for entry in _cpe_matches(cve):
        criteria = entry.get("criteria", "")
        if not isinstance(criteria, str):
            continue
        fields = criteria.split(":")
        if len(fields) > 5 and fields[5] == version:
            return True
    return False


def _to_vuln_detail(cve: dict, vuln_type: str, label: str) -> VulnerabilityDetail:
    """
    Convert one NVD 'cve' object into a VulnerabilityDetail.

    Args:
        cve: The NVD 'cve' object.
        vuln_type: CVE_MATCH or CVE_POSSIBLE.
        label: The "may be affected ..." wording for this kind of match.
    """
    cve_id = cve.get("id", "UNKNOWN-CVE")
    description = _english_description(cve)
    score = _extract_cvss_score(cve)
    severity = (
        _severity_from_score(score)
        if isinstance(score, (int, float)) else Severity.INFO
    )

    details = f"{cve_id}: {label}"
    if description:
        details = f"{details}: {description}"

    return VulnerabilityDetail(
        vuln_type=vuln_type,
        severity=severity,
        details=details,
        remediation=(
            f"Check whether this device's software has been updated past "
            f"the versions listed for {cve_id}, and update it if not."
        ),
        port=None,
        cvss_score=valid_cvss(score),
    )
