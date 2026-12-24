"""
Tests for CVE caching: the DatabaseManager storage methods and the
CveCache wrapper (TTL hit / miss / expiry, key construction, (de)serialize).

A real on-file SQLite DB exercises the storage methods. The CveCache TTL
logic is tested against a FakeDb and a fake lookup function so no NVD calls
happen and expiry is deterministic.
"""

import json
import os
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from database.db_manager import DatabaseManager  # noqa: E402
from scanner.cve_cache import CveCache  # noqa: E402
from scanner.models import Severity, VulnerabilityDetail  # noqa: E402


def _detail(cve_id="CVE-2024-0001", severity=Severity.HIGH):
    return VulnerabilityDetail(
        vuln_type="cve_match",
        severity=severity,
        details=f"{cve_id}: something bad",
        remediation="Patch it.",
        port=None,
    )


# ---------------------------------------------------------------------------
# DatabaseManager storage methods (real SQLite)
# ---------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    manager = DatabaseManager(
        db_type="sqlite", db_path=str(tmp_path / "cve_cache.db")
    )
    manager.connect()
    manager.initialize_schema()
    yield manager
    manager.disconnect()


def test_upsert_then_get_round_trips(db):
    db.upsert_cve_cache(
        cache_key="cpe:2.3:a:x:y:1.0", cpe="cpe:2.3:a:x:y:1.0",
        product="y", version="1.0", results_json='[{"type": "cve_match"}]',
    )
    row = db.get_cached_cves("cpe:2.3:a:x:y:1.0")
    assert row is not None
    assert row["results_json"] == '[{"type": "cve_match"}]'
    assert row["queried_at"]  # populated by the column default


def test_get_missing_key_returns_none(db):
    assert db.get_cached_cves("not-there") is None


def test_upsert_replaces_existing_row(db):
    db.upsert_cve_cache("k", "cpe", "p", "1", "[]")
    db.upsert_cve_cache("k", "cpe", "p", "1", '[{"updated": true}]')
    row = db.get_cached_cves("k")
    assert row["results_json"] == '[{"updated": true}]'


# ---------------------------------------------------------------------------
# CveCache wrapper (FakeDb + fake lookup)
# ---------------------------------------------------------------------------

class FakeDb:
    def __init__(self, cached=None):
        self._cached = cached
        self.upserts = []

    def get_cached_cves(self, cache_key):
        return self._cached

    def upsert_cve_cache(self, cache_key, cpe, product, version, results_json):
        self.upserts.append({
            "cache_key": cache_key, "cpe": cpe, "product": product,
            "version": version, "results_json": results_json,
        })


def _fake_lookup(returning):
    calls = []

    def lookup(product, version, cpe):
        calls.append((product, version, cpe))
        return list(returning)

    return lookup, calls


def test_fresh_cache_hit_skips_lookup_and_returns_cached():
    cached = {
        "results_json": json.dumps([_detail("CVE-CACHED").to_dict()]),
        "queried_at": datetime.now(timezone.utc).isoformat(),
    }
    lookup, calls = _fake_lookup([_detail("CVE-FRESH")])
    cache = CveCache(FakeDb(cached=cached), lookup_fn=lookup)

    results = cache.get_or_lookup("y", "1.0", "cpe:2.3:a:x:y:1.0")

    assert calls == []  # never hit NVD
    assert len(results) == 1
    assert results[0].details.startswith("CVE-CACHED")
    assert results[0].severity == Severity.HIGH


def test_cache_miss_calls_lookup_and_writes_back():
    db = FakeDb(cached=None)
    lookup, calls = _fake_lookup([_detail("CVE-NEW")])
    cache = CveCache(db, lookup_fn=lookup)

    results = cache.get_or_lookup("lighttpd", "1.4.55", None)

    assert calls == [("lighttpd", "1.4.55", None)]
    assert len(results) == 1
    assert len(db.upserts) == 1
    assert db.upserts[0]["cache_key"] == "v3:kw:lighttpd|1.4.55"


def test_expired_cache_triggers_relookup():
    stale = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    cached = {
        "results_json": json.dumps([_detail("CVE-OLD").to_dict()]),
        "queried_at": stale,
    }
    db = FakeDb(cached=cached)
    lookup, calls = _fake_lookup([_detail("CVE-CURRENT")])
    cache = CveCache(db, lookup_fn=lookup)

    results = cache.get_or_lookup("y", "1.0", "cpe:2.3:a:x:y:1.0")

    assert len(calls) == 1  # stale -> re-queried
    assert results[0].details.startswith("CVE-CURRENT")
    assert len(db.upserts) == 1


def test_naive_sqlite_timestamp_treated_as_utc_and_fresh():
    # The column default stores "YYYY-MM-DD HH:MM:SS" (naive UTC).
    naive_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    cached = {
        "results_json": json.dumps([_detail("CVE-CACHED").to_dict()]),
        "queried_at": naive_now,
    }
    lookup, calls = _fake_lookup([_detail("CVE-FRESH")])
    cache = CveCache(FakeDb(cached=cached), lookup_fn=lookup)

    results = cache.get_or_lookup("y", "1.0", "cpe:x")

    assert calls == []
    assert results[0].details.startswith("CVE-CACHED")


def test_no_lookup_key_returns_empty_and_skips_everything():
    db = FakeDb(cached=None)
    lookup, calls = _fake_lookup([_detail()])
    cache = CveCache(db, lookup_fn=lookup)

    # No CPE and missing version -> nothing to query on.
    results = cache.get_or_lookup("lighttpd", "", None)

    assert results == []
    assert calls == []
    assert db.upserts == []


def test_serialize_deserialize_round_trips_severity_enum():
    serialized = CveCache._serialize([_detail("CVE-1", Severity.CRITICAL)])
    restored = CveCache._deserialize(serialized)
    assert len(restored) == 1
    assert restored[0].vuln_type == "cve_match"
    assert restored[0].severity == Severity.CRITICAL
    assert restored[0].port is None


# ---------------------------------------------------------------------------
# A failed lookup is never cached (#20)
# ---------------------------------------------------------------------------

class LookupFailed(Exception):
    pass


def test_failed_lookup_is_not_cached_and_propagates():
    db = FakeDb(cached=None)

    def failing_lookup(product, version, cpe):
        raise LookupFailed("NVD timed out")

    cache = CveCache(db, lookup_fn=failing_lookup)

    with pytest.raises(LookupFailed):
        cache.get_or_lookup("lighttpd", "1.4.55", None)

    # Nothing written: a failure must not be stored as "no CVEs".
    assert db.upserts == []


def test_failed_lookup_is_retried_on_the_next_call(db):
    """Real SQLite DatabaseManager: fail once, then succeed."""
    outcomes = [LookupFailed("NVD timed out"), [_detail("CVE-RETRY")]]
    calls = []

    def flaky_lookup(product, version, cpe):
        calls.append((product, version, cpe))
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    cache = CveCache(db, lookup_fn=flaky_lookup)

    with pytest.raises(LookupFailed):
        cache.get_or_lookup("lighttpd", "1.4.55", None)
    assert db.get_cached_cves("v3:kw:lighttpd|1.4.55") is None

    results = cache.get_or_lookup("lighttpd", "1.4.55", None)

    assert len(calls) == 2  # the failure did not satisfy the second call
    assert results[0].details.startswith("CVE-RETRY")
    assert db.get_cached_cves("v3:kw:lighttpd|1.4.55") is not None


def test_get_cached_returns_fresh_hit_without_calling_lookup():
    cached = {
        "results_json": json.dumps([_detail("CVE-CACHED").to_dict()]),
        "queried_at": datetime.now(timezone.utc).isoformat(),
    }
    lookup, calls = _fake_lookup([_detail("CVE-FRESH")])
    cache = CveCache(FakeDb(cached=cached), lookup_fn=lookup)

    results = cache.get_cached("y", "1.0", "cpe:2.3:a:x:y:1.0")

    assert calls == []
    assert results[0].details.startswith("CVE-CACHED")


def test_get_cached_returns_none_on_miss_or_stale_and_never_looks_up():
    stale = {
        "results_json": "[]",
        "queried_at": (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
    }
    lookup, calls = _fake_lookup([_detail("CVE-FRESH")])

    assert CveCache(FakeDb(None), lookup_fn=lookup).get_cached("y", "1", None) is None
    assert CveCache(FakeDb(stale), lookup_fn=lookup).get_cached("y", "1", None) is None
    assert calls == []


def test_cvss_score_survives_the_cache(db):
    from scanner.models import VulnerabilityDetail, Severity

    def lookup(product, version, cpe):
        return [VulnerabilityDetail(
            vuln_type="cve_match", severity=Severity.CRITICAL,
            details="CVE-X: text", cvss_score=9.8,
        )]

    cache = CveCache(db, lookup_fn=lookup)
    cache.get_or_lookup("lighttpd", "1.4.55", None)
    again = cache.get_or_lookup("lighttpd", "1.4.55", None)
    assert again[0].cvss_score == 9.8


@pytest.mark.parametrize("bad", [
    float("nan"), float("inf"), -1.0, 10.5, True, "9.8", [9.8], None,
])
def test_an_unusable_cvss_score_is_dropped_not_sorted_on(bad):
    from scanner.models import valid_cvss

    assert valid_cvss(bad) is None


def test_a_real_cvss_score_is_kept():
    from scanner.models import valid_cvss

    assert valid_cvss(9.8) == 9.8
    assert valid_cvss(0) == 0.0
    assert valid_cvss(10) == 10.0
