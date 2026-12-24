"""
CVE Cache wrapper for the IoT Security Scanner.

Wraps the pure lookup_cves() function with a DB-backed cache so repeated
scans don't re-query NVD for the same service. The cache key mirrors how
lookup_cves chooses its query path, so a hit corresponds exactly to what
would otherwise be queried:

- CPE present  -> key = "v3:<cpe>"
- CPE absent   -> key = "v3:kw:<product>|<version>"

A cached row is reused only while it is within the TTL (default 7 days);
an absent or stale row is treated the same — a miss that triggers a fresh
lookup and write-back. Cached results carry port=None; callers stamp the
real port after retrieval.
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from .cve_lookup import CveNotListedError, lookup_cves
from .models import Severity, VulnerabilityDetail, valid_cvss

logger = logging.getLogger(__name__)

DEFAULT_TTL_DAYS = 7


class InMemoryCveStore:
    """
    A cache store that lives only for the current process.

    Offers the two methods CveCache needs from a DatabaseManager. The CLI
    uses it when the user did not ask for results to be saved: several
    devices running the same service still cost one NVD request per scan,
    without the scanner creating a database file nobody asked for.
    """

    def __init__(self) -> None:
        self._rows: dict[str, dict] = {}

    def get_cached_cves(self, cache_key: str) -> Optional[dict]:
        """Return the stored row for a key, or None."""
        return self._rows.get(cache_key)

    def upsert_cve_cache(
        self,
        cache_key: str,
        cpe: Optional[str],
        product: str,
        version: str,
        results_json: str,
    ) -> None:
        """Store a result, stamped with the current UTC time."""
        self._rows[cache_key] = {
            "results_json": results_json,
            "queried_at": datetime.now(timezone.utc).isoformat(),
        }


class CveCache:
    """DB-backed, TTL'd cache in front of lookup_cves()."""

    def __init__(
        self,
        db,
        ttl_days: int = DEFAULT_TTL_DAYS,
        lookup_fn: Callable[..., list[VulnerabilityDetail]] = lookup_cves,
    ):
        """
        Args:
            db: A connected DatabaseManager (provides get_cached_cves /
                upsert_cve_cache).
            ttl_days: How long a cached result stays fresh.
            lookup_fn: The NVD lookup function (injectable for testing).
        """
        self.db = db
        self.ttl = timedelta(days=ttl_days)
        self._lookup = lookup_fn
        # Services NVD had no answer for, kept for this object's life (one
        # scan) only: ten identical devices cost one request, and the next
        # scan asks again.
        self._not_listed: dict[str, CveNotListedError] = {}

    def get_or_lookup(
        self, product: str, version: str, cpe: Optional[str]
    ) -> list[VulnerabilityDetail]:
        """
        Return CVEs for a service, from cache when fresh, else from NVD.

        Returns an empty list when there is nothing to query on (no CPE and
        no product+version), or when NVD answered with no matches.

        Raises:
            CveLookupError: If the NVD lookup failed. Nothing is cached.
        """
        cache_key = self._cache_key(product, version, cpe)
        if cache_key is None:
            return []

        cached = self.db.get_cached_cves(cache_key)
        if cached and self._is_fresh(cached.get("queried_at")):
            stored = self._deserialize(cached.get("results_json"))
            if stored is not None:
                return stored

        # A lookup that fails raises (CveLookupError) and leaves here before
        # the write-back below, so a failure is never stored as "no CVEs"
        # and the next scan asks NVD again (#20).
        if cache_key in self._not_listed:
            raise self._not_listed[cache_key]
        try:
            results = self._lookup(product, version, cpe)
        except CveNotListedError as e:
            self._not_listed[cache_key] = e
            raise
        self.db.upsert_cve_cache(
            cache_key=cache_key, cpe=cpe, product=product,
            version=version, results_json=self._serialize(results),
        )
        return results

    def get_cached(
        self, product: str, version: str, cpe: Optional[str]
    ) -> Optional[list[VulnerabilityDetail]]:
        """
        Return a fresh cached result without ever querying NVD.

        Used once NVD has been given up on for a scan: an answer already
        in the cache is still a real answer and must not be discarded.

        Returns:
            The cached CVE list (possibly empty) when a fresh row exists,
            or None when there is nothing fresh to serve.
        """
        cache_key = self._cache_key(product, version, cpe)
        if cache_key is None:
            return None
        cached = self.db.get_cached_cves(cache_key)
        if cached and self._is_fresh(cached.get("queried_at")):
            return self._deserialize(cached.get("results_json"))
        return None

    @staticmethod
    def _cache_key(
        product: str, version: str, cpe: Optional[str]
    ) -> Optional[str]:
        # The prefix retires rows an older release wrote. "v2" rows (v0.1.0)
        # can hold an empty keyword search stored as "no CVEs" (#43), and do
        # not record which platform a CVE is limited to (#50).
        if cpe:
            return f"v3:{cpe}"
        if product and version:
            return f"v3:kw:{product}|{version}"
        return None

    def _is_fresh(self, queried_at: Optional[str]) -> bool:
        if not queried_at:
            return False
        try:
            ts = datetime.fromisoformat(queried_at)
        except (ValueError, TypeError):
            return False
        # SQLite's datetime('now') default is naive UTC; treat it as such.
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - ts < self.ttl

    @staticmethod
    def _serialize(results: list[VulnerabilityDetail]) -> str:
        return json.dumps([v.to_dict() for v in results])

    @staticmethod
    def _deserialize(
        results_json: Optional[str],
    ) -> Optional[list[VulnerabilityDetail]]:
        """Read a stored result; None (look it up again) if unreadable."""
        try:
            raw = json.loads(results_json)
        except (ValueError, TypeError):
            return None
        if not isinstance(raw, list) or not all(isinstance(i, dict) for i in raw):
            return None
        restored: list[VulnerabilityDetail] = []
        for item in raw:
            try:
                severity = Severity(item.get("severity", "info"))
            except ValueError:
                severity = Severity.INFO
            score = item.get("cvss_score")
            restored.append(VulnerabilityDetail(
                vuln_type=item.get("type", "cve_match"),
                severity=severity,
                details=item.get("details", ""),
                remediation=item.get("remediation", ""),
                port=item.get("port"),
                cvss_score=valid_cvss(score),
                platform=str(item.get("platform") or ""),
            ))
        return restored
