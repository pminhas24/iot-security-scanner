"""
End-to-end tests through the REAL entry points (#13).

Banner fingerprinting and CVE lookup used to be reachable only from unit
tests: neither cli.py nor the dashboard scan worker ever switched
fingerprinting on, so product/version were always empty and NVD was never
asked. These tests drive the actual entry points - cli.main() with a real
argv, and POST /api/scan/start on the real Flask app - and prove that a
service identified from its banner reaches the NVD lookup and comes out
the other end as a CVE finding in the user-visible output.

Only the outermost edge is faked:
  - socket.create_connection: one fake host answers on one port with an
    SSH banner; everything else is refused. No real connection is opened.
  - socket.gethostbyaddr (reverse DNS) and NetworkDiscovery.get_local_ip
    (subnet auto-detection, which would open a real UDP socket).
  - requests.get: the NVD HTTP call. No real request is sent.
  - cve_lookup._throttle: NVD's request spacing, so nothing really waits.

Everything in between is the real code: NetworkDiscovery, tcp_probe,
PortScanner, service_signatures, VulnerabilityChecker, CveCache,
cve_lookup, DatabaseManager, and the entry point's own wiring and output.

Port 8022 is used because it is not a credential-test port
(22/23/80/8080/8443), so no login is ever attempted, and the SSH banner
pattern is not port-gated.
"""

import json
import socket
import sys
import time

import pytest
import requests

import cli
from scanner import cve_lookup
from scanner.network_discovery import NetworkDiscovery

TARGET = "10.0.0.5"
BANNER_PORT = 8022
BANNER = b"SSH-2.0-OpenSSH_8.9p1\r\n"
UBUNTU_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
CPE = "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
CPE_QUERY = {"cpeName": CPE, "isVulnerable": ""}


class _FakeConnection:
    """A connected socket that hands out one banner."""

    def __enter__(self) -> "_FakeConnection":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        return None

    banner = BANNER

    def recv(self, size: int) -> bytes:
        return self.banner


class _NvdResponse:
    status_code = 200

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


def _nvd_match(version: str) -> dict:
    return {"vulnerabilities": [{"cve": {
        "id": "CVE-2022-99999",
        "descriptions": [
            {"lang": "en", "value": "Remote code execution in OpenSSH."}
        ],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{
            "criteria": f"cpe:2.3:a:openbsd:openssh:{version}:*:*:*:*:*:*:*",
            "vulnerable": True,
        }]}]}],
    }}]}


@pytest.fixture
def fake_network(monkeypatch):
    """One host, one open port with an SSH banner; nothing else answers."""
    connections = []

    def fake_create_connection(address, timeout=None, **kwargs):
        ip, port = address
        connections.append((ip, port))
        if ip == TARGET and port == BANNER_PORT:
            return _FakeConnection()
        if ip == TARGET:
            raise ConnectionRefusedError()  # host is up, port is closed
        raise socket.timeout()              # no such host

    def no_reverse_dns(ip):
        raise socket.herror()

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(socket, "gethostbyaddr", no_reverse_dns)
    # Subnet auto-detection opens a real UDP socket; pin it instead.
    monkeypatch.setattr(
        NetworkDiscovery, "get_local_ip", lambda self: "10.0.0.2"
    )
    return connections


@pytest.fixture
def nvd(monkeypatch):
    """Fake NVD. `nvd.calls` records queries; set `nvd.error` to fail."""
    class Nvd:
        calls: list = []
        error = None

    Nvd.calls = []
    Nvd.error = None

    def fake_get(url, params=None, headers=None, timeout=None, **_kw):
        Nvd.calls.append(dict(params or {}))
        if Nvd.error is not None:
            raise Nvd.error
        return _NvdResponse(_nvd_match("8.9p1"))

    monkeypatch.setattr(requests, "get", fake_get)
    # Never really wait out NVD's request spacing. (Patch the throttle
    # itself, not time.sleep: that would also disable the sleeps in the
    # dashboard test's polling loop.)
    monkeypatch.setattr(cve_lookup, "_throttle", lambda: None)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return Nvd


def _run_cli(monkeypatch, capsys, tmp_path, *extra_args: str) -> tuple[str, list]:
    """Run cli.main() with a real argv; return (stdout, parsed JSON output)."""
    out_file = tmp_path / "results.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "iot-scanner", "-t", TARGET, "-p", "--ports", str(BANNER_PORT),
        "-o", str(out_file), *extra_args,
    ])
    cli.main()
    return capsys.readouterr().out, json.loads(out_file.read_text())


def _findings(results: list) -> list:
    return results[0].get("vulnerability_report", {}).get("vulnerabilities", [])


# ---------------------------------------------------------------------------
# CLI (this is also what the standalone exe runs)
# ---------------------------------------------------------------------------

def test_cli_vuln_check_fingerprints_and_reports_a_cve(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    # The banner was read and parsed into product/version.
    port = results[0]["port_scan"]["open_ports"][0]
    assert (port["port"], port["product"], port["version"]) == (
        BANNER_PORT, "OpenSSH", "8.9p1"
    )
    # That product/version reached NVD as a CPE name, so NVD's own
    # version ranges decide what applies.
    assert nvd.calls == [CPE_QUERY]
    # And the match is in both outputs a user sees.
    cves = [f for f in _findings(results) if f["type"] == "cve_match"]
    assert len(cves) == 1
    assert "CVE-2022-99999" in cves[0]["details"]
    assert cves[0]["port"] == BANNER_PORT
    assert "CVE-2022-99999" in out
    assert "OpenSSH 8.9p1" in out
    # Worded as a possibility, never as "vulnerable".
    assert "CVE-2022-99999: may be affected (based on version)" in out
    assert "vulnerable" not in out.lower()
    # A CRITICAL version match rates the device HIGH (#26).
    assert "Risk Score: 50/100 (HIGH)" in out
    assert results[0]["vulnerability_report"]["risk_level"] == "high"


def test_cli_two_critical_cves_are_never_rated_medium(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    """The real-exe case from #26 through cli.main(): two CRITICAL CVEs.

    Two CRITICAL CVE findings hit the CVE score cap (30 points), which on
    its own is the "medium" band. Before the fix the exe showed exactly
    that ("30/100 (MEDIUM)"). Recorded-style NVD payload, no real request.
    """
    payload = _nvd_match("8.9p1")
    second = json.loads(json.dumps(payload["vulnerabilities"][0]))
    second["cve"]["id"] = "CVE-2022-88888"
    payload["vulnerabilities"].append(second)
    monkeypatch.setattr(
        requests, "get",
        lambda url, params=None, headers=None, timeout=None, **_kw: (
            nvd.calls.append(dict(params or {})) or _NvdResponse(payload)
        ),
    )

    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    cves = [f for f in _findings(results) if f["type"] == "cve_match"]
    assert len(cves) == 2
    assert all(f["severity"].upper() == "CRITICAL" for f in cves)
    report = results[0]["vulnerability_report"]
    assert report["risk_level"] in ("high", "critical")
    assert report["risk_score"] >= 50
    assert "(MEDIUM)" not in out
    assert "(LOW)" not in out


def test_cli_reports_lookup_unavailable_when_nvd_times_out(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    nvd.error = requests.exceptions.Timeout("read timed out")

    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    types = [f["type"] for f in _findings(results)]
    assert types == ["cve_lookup_unavailable"]
    assert "CVE lookup unavailable for OpenSSH 8.9p1" in out
    # The summary must call it out, not leave a quiet "LOW".
    assert "CVE lookup unavailable: 1 device(s)" in out


def test_cli_says_so_when_lookup_ran_and_found_nothing(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    monkeypatch.setattr(
        requests, "get",
        lambda url, params=None, headers=None, timeout=None, **_kw:
            _NvdResponse({"vulnerabilities": []}),
    )

    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    assert _findings(results) == []
    # A real zero must be distinguishable from "could not check".
    assert "CVE check: 1 service(s) checked, no known CVEs found" in out
    assert "unavailable" not in out.lower()


def test_cli_no_cve_lookup_flag_never_contacts_nvd(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    out, results = _run_cli(
        monkeypatch, capsys, tmp_path, "--vuln-check", "--no-cve-lookup"
    )

    assert nvd.calls == []
    assert _findings(results) == []
    # Fingerprinting still runs; only the NVD lookup is skipped.
    assert results[0]["port_scan"]["open_ports"][0]["product"] == "OpenSSH"
    assert "CVE check: skipped (--no-cve-lookup)" in out


def test_cli_dry_run_never_contacts_nvd(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    out, _ = _run_cli(
        monkeypatch, capsys, tmp_path, "--vuln-check", "--dry-run"
    )

    assert nvd.calls == []
    assert "CVE check: skipped (dry run)" in out


def test_cli_without_vuln_check_does_not_fingerprint_or_contact_nvd(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    _, results = _run_cli(monkeypatch, capsys, tmp_path)

    port = results[0]["port_scan"]["open_ports"][0]
    assert (port["product"], port["version"]) == ("", "")
    assert nvd.calls == []
    assert "vulnerability_report" not in results[0]


def test_cli_save_db_persists_the_cve_cache_between_runs(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    db_args = ("--vuln-check", "--save-db", "--db-path", str(tmp_path / "s.db"))

    _run_cli(monkeypatch, capsys, tmp_path, *db_args)
    assert len(nvd.calls) == 1

    _, results = _run_cli(monkeypatch, capsys, tmp_path, *db_args)

    assert len(nvd.calls) == 1  # second run answered from the database
    assert [f["type"] for f in _findings(results)] == ["cve_match"]


# ---------------------------------------------------------------------------
# Dashboard scan worker (POST /api/scan/start on the real Flask app)
# ---------------------------------------------------------------------------

def test_dashboard_scan_fingerprints_and_reports_a_cve(
    monkeypatch, tmp_path, fake_network, nvd
):
    from api.app import create_app

    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    app = create_app({"db_type": "sqlite", "db_path": str(tmp_path / "d.db")})
    app.config["TESTING"] = True

    with app.test_client() as client:
        # Default settings: CVE lookup is on without being asked for.
        assert client.get("/api/settings").get_json()["enable_cve_lookup"] is True
        # Dry run is on by default and skips the lookup, so turn it off.
        client.post("/api/settings", json={
            "custom_ports": str(BANNER_PORT), "dry_run": False,
        })

        started = client.post("/api/scan/start", json={
            "network_range": f"{TARGET}/32", "scan_type": "full",
            "confirmed_range": f"{TARGET}/32",
        })
        assert started.status_code == 200

        deadline = time.time() + 15
        while time.time() < deadline:
            if not client.get("/api/scan/status").get_json().get("running"):
                break
            time.sleep(0.05)

        device = client.get(f"/api/devices/{TARGET}").get_json()
        page = client.get(f"/device/{TARGET}").get_data(as_text=True)

    assert nvd.calls == [CPE_QUERY]
    cves = [
        v for v in device["vulnerabilities"] if v["vuln_type"] == "cve_match"
    ]
    assert len(cves) == 1
    assert "CVE-2022-99999" in cves[0]["details"]
    assert "CVE-2022-99999" in page
    # The dashboard words it as a possibility too, under a neutral heading.
    assert "may be affected (based on version)" in page
    assert "Possible known vulnerability" in page
    assert "cve_match" not in page
    assert "vulnerable" not in page.lower()


# ---------------------------------------------------------------------------
# The CVE-check status must be readable from every output, and honest
# ---------------------------------------------------------------------------

def test_json_output_carries_the_cve_check_status(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    _, checked = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")
    assert checked[0]["cve_check"] == (
        "CVE check: 1 service(s) checked, may be affected by 1 CVE(s)"
    )

    _, skipped = _run_cli(
        monkeypatch, capsys, tmp_path, "--vuln-check", "--no-cve-lookup"
    )
    assert skipped[0]["cve_check"] == "CVE check: skipped (--no-cve-lookup)"

    nvd.error = requests.exceptions.Timeout("read timed out")
    _, failed = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")
    assert failed[0]["cve_check"].startswith("CVE check: INCOMPLETE")


def test_cli_tells_the_user_what_is_sent_to_nvd(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    out, _ = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")
    assert "nvd.nist.gov" in out
    assert "--no-cve-lookup" in out


def test_vuln_check_without_port_scan_says_why_nothing_was_checked(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    out_file = tmp_path / "noports.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "iot-scanner", "-t", TARGET, "--vuln-check", "-o", str(out_file),
    ])
    cli.main()
    out = capsys.readouterr().out

    assert nvd.calls == []
    assert "CVE check: not run - no port scan (add -p)" in out
    assert "no known CVEs found" not in out


# ---------------------------------------------------------------------------
# Confidence labels reach the user (#28)
# ---------------------------------------------------------------------------

def test_cli_distro_build_is_reported_as_possibly_patched_and_not_rated_high(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    monkeypatch.setattr(_FakeConnection, "banner", UBUNTU_BANNER)

    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    port = results[0]["port_scan"]["open_ports"][0]
    assert port["distro"] == "Ubuntu"
    assert "OpenSSH 8.9p1 (Ubuntu build)" in out

    finding = _findings(results)[0]
    assert finding["type"] == "cve_possible"
    assert (
        "CVE-2022-99999: may be affected - Ubuntu may have backported fixes "
        "(based on version)"
    ) in finding["details"]
    assert "CVE check: 1 service(s) checked, may be affected by "\
        "1 CVE(s) (1 lower confidence)" in out
    assert "  Findings (1):" in out
    assert "Vulnerabilities (" not in out
    # The same CRITICAL CVE that rates an upstream build HIGH rates a
    # possibly-patched distro build MEDIUM: not HIGH, but never "low".
    assert results[0]["vulnerability_report"]["risk_level"] == "medium"
    assert "vulnerable" not in out.lower()


def test_cli_unmapped_product_uses_keyword_search_labelled_lower_confidence(
    monkeypatch, capsys, tmp_path, fake_network, nvd
):
    monkeypatch.setattr(
        _FakeConnection, "banner", b"Server: SomeCameraHttpd/3.1\r\n"
    )
    monkeypatch.setattr(
        requests, "get",
        lambda url, params=None, headers=None, timeout=None, **_kw: (
            nvd.calls.append(dict(params or {})) or _NvdResponse(
                {"vulnerabilities": [{"cve": {
                    "id": "CVE-2019-11111",
                    "descriptions": [{"lang": "en", "value": "Overflow."}],
                    "metrics": {"cvssMetricV31": [
                        {"cvssData": {"baseScore": 7.5}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "criteria":
                            "cpe:2.3:a:somecam:httpd:3.1:*:*:*:*:*:*:*",
                        "vulnerable": True,
                    }]}]}],
                }}]}
            )
        ),
    )

    out, results = _run_cli(monkeypatch, capsys, tmp_path, "--vuln-check")

    assert nvd.calls == [{"keywordSearch": "SomeCameraHttpd 3.1"}]
    finding = _findings(results)[0]
    assert finding["type"] == "cve_possible"
    assert "lower confidence" in finding["details"]
    assert "product name and version text only" in finding["details"]
    assert "(1 lower confidence)" in out
