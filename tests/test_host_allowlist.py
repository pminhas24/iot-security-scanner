"""
The dashboard answers only to its own addresses (#48).

With DNS rebinding a website makes its own hostname resolve to 127.0.0.1,
so the browser treats the dashboard as part of that site. The Host header
still carries the site's name.
"""

import sys

import flask
import pytest

import cli
from api import host_guard
from api.app import create_app


def client(tmp_path, monkeypatch, **options: object):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    return create_app({"db_type": "sqlite", "db_path": str(tmp_path / "d.db")},
                      **options).test_client(use_cookies=False)


def status(app_client, host: str, path: str = "/", port: str = "5000") -> int:
    return app_client.get(path, headers={"Host": host},
                          environ_overrides={"SERVER_PORT": port}).status_code


@pytest.mark.parametrize("host", [
    "localhost:5000", "127.0.0.1:5000", "[::1]:5000", "LOCALHOST:5000"])
def test_its_own_addresses_are_served(tmp_path, monkeypatch, host):
    assert status(client(tmp_path, monkeypatch), host) == 200


@pytest.mark.parametrize("host", [
    "evil.example", "evil.example:5000", "localhost.evil.example:5000",
    "localhost:5001", "localhost", "127.0.0.1.evil.example:5000",
    "192.168.1.5:5000", "", "evil.example#localhost:5000",
    "evil.example/@localhost:5000", "localhost@evil.example:5000"])
@pytest.mark.parametrize("path", [
    "/", "/api/devices", "/api/scan/stream", "/static/app.js", "/nothing"])
def test_a_forged_host_is_refused(tmp_path, monkeypatch, host, path):
    assert status(client(tmp_path, monkeypatch), host, path) == 403


@pytest.mark.parametrize("host", ["[::1", "localhost:abc", " localhost:5000", ":5000"])
def test_a_malformed_host_is_refused(host):
    # Flask's test client cannot send these.
    assert not host_guard.is_allowed(host, "127.0.0.1", 5000, False)


def test_a_forged_host_cannot_start_a_scan(tmp_path, monkeypatch):
    response = client(tmp_path, monkeypatch).post(
        "/api/scan/start", json={}, headers={
            "Host": "evil.example:5000", "Origin": "http://evil.example:5000"},
        environ_overrides={"SERVER_PORT": "5000"})
    assert response.status_code == 403


@pytest.mark.parametrize("host, expected", [
    ("192.168.1.5:5000", 200), ("[fe80::1]:5000", 200), ("localhost:5000", 200),
    ("evil.example:5000", 403)])
def test_opened_to_the_network_it_takes_addresses_but_no_names(
        tmp_path, monkeypatch, host, expected):
    # Rebinding needs a name: nobody can make a bare address theirs.
    app_client = client(tmp_path, monkeypatch, web_host="0.0.0.0")
    assert status(app_client, host) == expected


def test_listening_on_one_address_allows_that_address(tmp_path, monkeypatch):
    app_client = client(tmp_path, monkeypatch, web_host="192.168.1.5")
    assert status(app_client, "192.168.1.5:5000") == 200
    assert status(app_client, "192.168.1.6:5000") == 403


def test_more_names_can_be_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_ALLOWED_HOSTS", "scanner.example, nas:8080")
    app_client = client(tmp_path, monkeypatch)
    assert status(app_client, "scanner.example") == 200
    assert status(app_client, "scanner.example:9999") == 200
    assert status(app_client, "nas:8080") == 200
    assert status(app_client, "nas:81") == 403


def test_the_cli_passes_on_where_it_listens(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "--web", "--web-host", "0.0.0.0", "--web-port", "5123",
        "--db-path", str(tmp_path / "d.db")])
    monkeypatch.setattr(flask.Flask, "run",
                        lambda self, **kw: seen.update(app=self, **kw))
    cli.main()
    assert status(seen["app"].test_client(), "192.168.1.5:5123", port="5123") == 200
