"""
The CLI (and exe) must show progress while sweeping a network (#23).

A sweep of a large range can take minutes; before this the program printed
nothing in that time and looked hung.

Runs the real cli.main() with only the socket layer faked - no real
connection is opened.
"""

import socket
import sys

import pytest

import cli
from scanner.network_discovery import NetworkDiscovery

ALIVE = "10.0.0.5"


@pytest.fixture
def fake_network(monkeypatch):
    def fake_create_connection(address, timeout=None, **kwargs):
        ip, _port = address
        if ip == ALIVE:
            raise ConnectionRefusedError()  # host up, port closed
        raise socket.timeout()

    def no_reverse_dns(ip):
        raise socket.herror()

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(socket, "gethostbyaddr", no_reverse_dns)
    monkeypatch.setattr(NetworkDiscovery, "get_local_ip", lambda self: "10.0.0.2")


def _run(monkeypatch, capsys, *args: str) -> str:
    monkeypatch.setattr(sys, "argv", ["iot-scanner", *args])
    cli.main()
    return capsys.readouterr().out


def test_sweep_prints_address_count_progress_and_found_devices(
    monkeypatch, capsys, fake_network
):
    out = _run(monkeypatch, capsys, "-r", "10.0.0.0/26")

    # /26 = 62 usable addresses. The user is told the size of the job...
    assert "Checking 62 address(es)" in out
    # ...and roughly how long it can take (2 rounds of 32, 2.5 s each).
    assert "about 5 seconds if most are unused" in out
    # ...sees each device as it is found, not only at the end...
    assert f"Found device: {ALIVE}" in out
    # ...and gets hosts-done / total lines along the way and at the end.
    assert "16/62 addresses checked" in out
    assert "62/62 addresses checked, 1 device(s) found" in out
    assert "[+] Found 1 device(s)" in out


def test_progress_lines_are_bounded_on_a_large_range(
    monkeypatch, capsys, fake_network
):
    out = _run(monkeypatch, capsys, "-r", "10.0.0.0/22")

    lines = [line for line in out.splitlines() if "addresses checked" in line]
    # 1022 addresses must not mean 1022 lines of output.
    assert 10 <= len(lines) <= 60
    assert "1022/1022 addresses checked" in lines[-1]


def test_single_target_scan_prints_no_sweep_progress(
    monkeypatch, capsys, fake_network
):
    out = _run(monkeypatch, capsys, "-t", ALIVE)

    assert "addresses checked" not in out


def test_a_slow_large_sweep_never_goes_quiet_for_long(capsys):
    """
    On a big range the evenly spaced lines are far apart (a /16 prints
    one per 1311 addresses, nearly an hour at 2.5 s each). A line must
    still appear whenever QUIET_SECONDS pass without one.
    """
    now = [0.0]
    printer = cli._SweepPrinter(clock=lambda: now[0])
    total = 65534

    for done in range(1, 101):       # 100 unused addresses, 2.5 s each
        now[0] += 2.5
        printer(done, total, 0, f"10.0.{done // 256}.{done % 256}")

    lines = [
        line for line in capsys.readouterr().out.splitlines()
        if "addresses checked" in line
    ]
    # 250 s of sweeping: a line every 30 s, none from the step rule yet.
    assert 7 <= len(lines) <= 9
    assert "/65534 addresses checked" in lines[0]


@pytest.mark.parametrize("total, estimate", [
    (2, "about 2 seconds"), (254, "about 20 seconds"), (4094, "about 5 minutes")])
def test_the_estimate_matches_the_number_of_workers(capsys, total, estimate):
    printer = cli._SweepPrinter(clock=lambda: 0.0)
    printer(1, total, 0, "10.0.0.1")
    assert estimate in capsys.readouterr().out
