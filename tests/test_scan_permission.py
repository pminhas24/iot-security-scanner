"""
The dashboard scans only private networks the user has confirmed, whatever the
page sends.
"""

import re
import sqlite3

import pytest

from api import config
from api.app import create_app
from api.network_range import allowed_range
from scanner.network_discovery import NetworkDiscovery

HOME = "192.168.1.0/24"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", lambda self: "192.168.1.7")
    monkeypatch.setattr(NetworkDiscovery, "discover_hosts", lambda *_a, **_kw: [])
    client = create_app({"db_path": str(tmp_path / "d.db")}).test_client()
    client.get("/api/scan/status")  # creates the tables
    client.scans = lambda: sqlite3.connect(tmp_path / "d.db").execute(
        "SELECT network_range FROM scans").fetchall()
    yield client
    import threading
    for thread in [t for t in threading.enumerate() if t.name == "scan"]:
        thread.join(10)


def start(client, **body):
    return client.post("/api/scan/start", json={"scan_type": "discovery", **body})


@pytest.mark.parametrize("text, expected", [
    (HOME, HOME), (" 192.168.1.9/24 ", HOME), ("10.1.2.3", "10.1.2.3/32"),
    ("172.31.0.0/16", "172.31.0.0/16"), ("169.254.3.0/24", "169.254.3.0/24"),
    ("127.0.0.1", "127.0.0.1/32"),
])
def test_home_networks_are_allowed(text, expected):
    assert allowed_range(text) == expected


@pytest.mark.parametrize("text", [
    "8.8.8.8", "8.8.8.0/24", "0.0.0.0/0", "192.168.0.0/15", "172.32.0.0/24",
    "172.0.0.0/8", "11.0.0.0/8", "100.64.0.0/24", "224.0.0.0/24", "192.0.0.0/8",
])
def test_ranges_that_reach_outside_are_refused(text):
    with pytest.raises(ValueError, match="not a home or office network"):
        allowed_range(text)


@pytest.mark.parametrize("text", [
    "10.0.0.0/8", "10.0.0.0/15"])
def test_ranges_too_big_to_finish_are_refused(text):
    with pytest.raises(ValueError, match="too large"):
        allowed_range(text)


@pytest.mark.parametrize("text", [
    "", "router.local", "192.168.1.1-20", "fe80::/64", "::ffff:8.8.8.8", 3232235777,
    ["192.168.1.0/24"], None, "192.168.1.0/99", "192.168.1.0/24,8.8.8.8"])
def test_anything_else_is_refused(text):
    with pytest.raises(ValueError):
        allowed_range(text)


def test_the_first_scan_needs_a_confirmation_of_the_detected_range(client):
    reply = start(client)
    assert reply.status_code == 428
    assert reply.json["needs_confirmation"] and reply.json["network_range"] == HOME
    assert client.scans() == []

    assert start(client, confirmed_range=HOME).status_code == 200
    assert client.scans() == [(HOME,)]


def test_a_confirmed_range_is_remembered_and_another_one_is_not(client):
    start(client, confirmed_range=HOME)
    [t.join(10) for t in __import__("threading").enumerate() if t.name == "scan"]
    assert start(client, network_range="192.168.1.55/24").status_code == 200
    [t.join(10) for t in __import__("threading").enumerate() if t.name == "scan"]
    assert start(client, network_range="10.0.0.0/24").status_code == 428


@pytest.mark.parametrize("confirmed", [
    "10.0.0.0/24", "192.168.0.0/16", True, "yes", ["192.168.1.0/24"], ""])
def test_only_a_confirmation_of_this_range_counts(client, confirmed):
    assert start(client, confirmed_range=confirmed).status_code == 428
    assert client.scans() == []


@pytest.mark.parametrize("text", ["8.8.8.0/24", "10.0.0.0/8", "nonsense", 5])
def test_a_refused_range_never_starts_even_when_confirmed(client, text):
    reply = start(client, network_range=text, confirmed_range=text)
    assert reply.status_code == 400 and reply.json["error"]
    assert client.scans() == []


def test_a_refused_range_from_an_old_settings_file_never_starts(client):
    config.save({"subnet": "8.8.8.0/24", "confirmed_ranges": ["8.8.8.0/24"]})
    assert start(client, network_range="8.8.8.0/24").status_code == 400


def test_a_public_address_of_this_computer_is_not_scanned(client, monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", lambda self: "8.8.4.4")
    assert start(client, confirmed_range="8.8.4.0/24").status_code == 400
    found = client.get("/api/network/detect").json
    assert found["subnet"] == "" and "not a home or office network" in found["error"]


def test_a_network_that_cannot_be_detected_is_explained(client, monkeypatch):
    def offline(self):
        raise OSError("no route")

    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", offline)
    reply = start(client)
    assert reply.status_code == 400 and "Settings" in reply.json["error"]


def test_settings_refuse_a_public_range_and_tidy_a_good_one(client):
    reply = client.post("/api/settings", json={"subnet": "8.8.8.0/24"})
    assert reply.status_code == 400 and "not a home" in reply.json["error"]
    assert client.post("/api/settings", json={"subnet": "192.168.1.9/24"}).status_code == 200
    assert client.get("/api/settings").json["subnet"] == HOME


def test_saving_settings_neither_loses_nor_adds_a_confirmation(client):
    start(client, confirmed_range=HOME)
    client.post("/api/settings", json={
        "dry_run": True, "confirmed_ranges": ["10.0.0.0/24"]})
    assert client.get("/api/settings").json["confirmed_ranges"] == [HOME]


@pytest.mark.parametrize("stored", ["192.168.1.0/24", None, 7, [1, None]])
def test_a_damaged_confirmation_counts_as_none(client, stored):
    config.save({"confirmed_ranges": stored})
    assert start(client).status_code == 428


def test_the_page_asks_for_permission_and_explains_dry_run(client):
    text = " ".join(client.get("/").get_data(as_text=True).split())
    assert "I own this network, or I have permission to scan it." in text
    box = re.search(r'<input id="confirm-box"[^>]*>', text).group(0)
    assert "required" in box and "checked" not in box
    assert 'id="detected-network"' in text
    help_text = re.search(r'<p id="dryrun-help"[^>]*>(.*?)</p>', text).group(1)
    for plain in ("turn it off", "factory passwords", "3 wrong", "internet"):
        assert plain in help_text.lower()
