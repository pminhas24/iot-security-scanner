"""
Reading the OS neighbour (ARP) table after a sweep (#38, decision D1).

Windows reports a refused connection only after the probe has timed out, so
a device with every probed port closed looked like an empty address. By then
the operating system has resolved its MAC address, which proves it is there.

The table is never read for real here: `arp -a` output and /proc/net/arp are
recorded text.
"""

import subprocess
import sys

import pytest

from scanner import arp_table
from scanner.device_fingerprinting import DeviceFingerprinter
from scanner.models import PortInfo, PortScanResult
from scanner.network_discovery import DiscoveredDevice, NetworkDiscovery
from scanner.port_scanner import PortScanner
from scanner.tcp_probe import ProbeResult
from scanner.vulnerability_checker import VulnerabilityChecker

WINDOWS_ARP = """
Interface: 192.168.1.20 --- 0xb
  Internet Address      Physical Address      Type
  192.168.1.1           00-09-5b-aa-bb-cc     dynamic
  192.168.1.77          28-6f-b9-01-02-03     dynamic
  192.168.1.90          00-00-00-00-00-00     invalid
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static

Interface: 172.20.0.1 --- 0x2a
  Internet Address      Physical Address      Type
  172.20.0.9            02-15-5d-01-02-03     dynamic
"""

GERMAN_ARP = """
Schnittstelle: 192.168.1.20 --- 0xb
  Internetadresse       Physische Adresse     Typ
  192.168.1.1           00-09-5b-aa-bb-cc     dynamisch
"""

LINUX_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:09:5b:aa:bb:cc     *        eth0
192.168.1.66     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.67     0x1         0x0         28:6f:b9:01:02:03     *        eth0
"""


def _closed(ip: str, port: int, timeout: float) -> ProbeResult:
    return ProbeResult.CLOSED


def _discovery(neighbours: dict[str, str], probe=_closed) -> NetworkDiscovery:
    nd = NetworkDiscovery(probe=probe, read_neighbours=lambda: neighbours)
    nd._resolve_hostname = lambda ip: ""
    return nd


# --- Parsing ---------------------------------------------------------------

def test_windows_table_keeps_only_real_neighbours():
    assert arp_table.parse_arp_a(WINDOWS_ARP) == {
        "192.168.1.1": "00:09:5B:AA:BB:CC",
        "192.168.1.77": "28:6F:B9:01:02:03",
        "172.20.0.9": "02:15:5D:01:02:03",
    }


def test_windows_table_is_read_whatever_the_language():
    assert arp_table.parse_arp_a(GERMAN_ARP) == {
        "192.168.1.1": "00:09:5B:AA:BB:CC"}


def test_linux_table_skips_unresolved_entries():
    assert arp_table.parse_proc_net_arp(LINUX_ARP) == {
        "192.168.1.1": "00:09:5B:AA:BB:CC"}


@pytest.mark.parametrize("text", ["", "garbage\n1 2 3", "999.1.1.1 00-09-5b-aa-bb-cc x"])
def test_unreadable_tables_are_empty(text):
    assert arp_table.parse_arp_a(text) == {}
    assert arp_table.parse_proc_net_arp(text) == {}


@pytest.mark.real_arp_reader
@pytest.mark.parametrize("error", [
    FileNotFoundError("arp.exe"), PermissionError("no"),
    subprocess.TimeoutExpired("arp", 10),
])
def test_a_table_that_cannot_be_read_never_stops_a_scan(monkeypatch, error):
    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(arp_table.sys, "platform", "win32")
    monkeypatch.setattr(arp_table.subprocess, "run", fail)
    assert arp_table.read_neighbours() == {}


@pytest.mark.real_arp_reader
def test_windows_runs_the_system_arp_program_and_nothing_else(monkeypatch):
    # A full path: an arp.exe in the download folder must never be run.
    seen = []

    def fake_run(command, **kwargs):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, WINDOWS_ARP.encode(), b"")

    monkeypatch.setattr(arp_table.sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(arp_table.subprocess, "run", fake_run)

    assert "192.168.1.77" in arp_table.read_neighbours()
    assert seen == [[r"C:\Windows\System32\arp.exe", "-a"]]


# --- Vendor names ----------------------------------------------------------

@pytest.mark.parametrize("mac, vendor", [
    ("28:6F:B9:01:02:03", "Nokia Shanghai Bell Co., Ltd."),
    ("00:09:5B:AA:BB:CC", "NETGEAR"),
    ("02:15:5D:01:02:03", ""),      # made up by software: no maker to name
    ("", ""),
    ("nonsense", ""),
])
def test_vendor_is_looked_up_from_the_mac(mac, vendor):
    assert arp_table.vendor_for(mac) == vendor


# --- Discovery -------------------------------------------------------------

def test_a_silent_host_in_the_arp_table_is_found():
    devices = _discovery(
        {"192.168.1.2": "00:09:5B:AA:BB:CC"}).discover_hosts("192.168.1.0/29")

    assert [(d.ip_address, d.mac_address, d.vendor, d.state) for d in devices] == [
        ("192.168.1.2", "00:09:5B:AA:BB:CC", "NETGEAR", "up")]


def test_a_host_that_answered_gets_its_mac_and_stays_in_address_order():
    def probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if ip == "192.168.1.3" else ProbeResult.CLOSED

    devices = _discovery({
        "192.168.1.3": "28:6F:B9:01:02:03", "192.168.1.2": "00:09:5B:AA:BB:CC",
    }, probe).discover_hosts("192.168.1.0/29")

    assert [d.ip_address for d in devices] == ["192.168.1.2", "192.168.1.3"]
    assert devices[1].vendor.startswith("Nokia")


def test_neighbours_outside_the_requested_range_are_ignored():
    devices = _discovery(
        {"192.168.2.9": "00:09:5B:AA:BB:CC", "192.168.1.200": "00:09:5B:AA:BB:CD"}
    ).discover_hosts("192.168.1.0/29")
    assert devices == []


def test_the_table_is_read_after_the_sweep():
    # Connecting is what makes the system resolve the addresses.
    events = []

    def probe(ip: str, port: int, timeout: float) -> ProbeResult:
        events.append("probe")
        return ProbeResult.CLOSED

    def read() -> dict[str, str]:
        events.append("read")
        return {}

    NetworkDiscovery(probe=probe, read_neighbours=read).discover_hosts("10.0.0.0/30")
    assert events[-1] == "read" and events.count("read") == 1


def test_a_router_answering_for_every_address_does_not_invent_devices():
    # Proxy ARP: one MAC claims the whole range.
    neighbours = {f"192.168.1.{n}": "00:09:5B:AA:BB:CC" for n in range(1, 7)}

    def probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if ip == "192.168.1.1" else ProbeResult.CLOSED

    devices = _discovery(neighbours, probe).discover_hosts("192.168.1.0/29")
    assert [d.ip_address for d in devices] == ["192.168.1.1"]


def test_a_single_silent_target_in_the_table_is_up():
    device = _discovery(
        {"192.168.1.2": "00:09:5B:AA:BB:CC"}).scan_device("192.168.1.2", ports=[80])
    assert (device.state, device.vendor) == ("up", "NETGEAR")


def test_a_single_silent_target_not_in_the_table_is_down():
    assert _discovery({}).scan_device("192.168.1.2", ports=[80]).state == "down"


# --- Fingerprinting works from the vendor again -----------------------------

def _type_of(vendor: str) -> str:
    return DeviceFingerprinter().fingerprint(
        DiscoveredDevice(ip_address="192.168.1.2", vendor=vendor),
        PortScanResult("192.168.1.2", open_ports=[PortInfo(port=22, service="ssh")]),
    ).device_type


@pytest.mark.parametrize("vendor, device_type", [
    ("NETGEAR", "router"),
    ("ASUSTek COMPUTER INC.", "router"),
    ("Routerboard.com", "router"),
    ("Hangzhou Hikvision Digital Technology Co.,Ltd.", "camera"),
    ("Raspberry Pi Trading Ltd", "computer"),
])
def test_registered_vendor_names_classify_the_device(vendor, device_type):
    assert _type_of(vendor) == device_type


@pytest.mark.parametrize("vendor", [
    "Omega Engineering Inc.",              # not "ring" (a camera maker)
    "Harris Corporation",                  # not "arris" (a router maker)
    "HighPoint Technologies Incorporated",  # not "hp"
    "Intelligent Platforms, LLC.",
])
def test_part_of_a_word_is_not_a_vendor_match(vendor):
    # A wrong type could mark a risky port as "expected" and play it down.
    assert _type_of(vendor) == "unknown"


@pytest.mark.parametrize("vendor, ports, device_type", [
    ("TP-LINK TECHNOLOGIES CO.,LTD.", (23, 554), "camera"),   # Tapo cameras
    ("Huawei Device Co., Ltd.", (23,), "phone"),
    ("Motorola Mobility LLC, a Lenovo Company", (23,), "phone"),
    ("AzureWave Technology Inc.", (23,), "unknown"),          # Wi-Fi modules
])
def test_makers_of_many_things_do_not_look_like_routers(vendor, ports, device_type):
    scan = PortScanner(probe=lambda ip, port, t: ProbeResult.OPEN).scan_device(
        "192.168.1.2", ports=list(ports))
    result = DeviceFingerprinter().fingerprint(
        DiscoveredDevice(ip_address="192.168.1.2", vendor=vendor), scan)
    assert result.device_type == device_type


def test_a_type_guessed_from_the_vendor_alone_never_plays_a_port_down():
    # Which company made a device does not show that a port is normal on it.
    scan = PortScanner(probe=lambda ip, port, t: ProbeResult.OPEN).scan_device(
        "192.168.1.2", ports=[80])
    device = DiscoveredDevice(ip_address="192.168.1.2", vendor="NETGEAR")
    fingerprinter = DeviceFingerprinter()
    fingerprinter._probe_http_headers = lambda *_a, **_kw: {}
    fingerprint = fingerprinter.fingerprint(device, scan)

    found = VulnerabilityChecker()._flag_dangerous_ports(scan, fingerprint)

    assert fingerprint.device_type == "router"
    assert [v.severity.value for v in found] == ["medium"]
    assert "router" not in found[0].details


# --- Found in review --------------------------------------------------------

def test_an_address_that_shares_its_mac_is_not_a_device_of_its_own():
    gateway = "00:09:5B:AA:BB:CC"
    neighbours = {"192.168.1.1": gateway, "192.168.1.5": gateway}

    def probe(ip: str, port: int, timeout: float) -> ProbeResult:
        return ProbeResult.OPEN if ip == "192.168.1.1" else ProbeResult.CLOSED

    disco = _discovery(neighbours, probe)
    assert [d.ip_address for d in disco.discover_hosts("192.168.1.0/29")] == [
        "192.168.1.1"]
    assert disco.scan_device("192.168.1.5", ports=[80]).state == "down"


def test_an_entry_someone_typed_in_does_not_prove_a_device_is_on():
    assert arp_table.parse_proc_net_arp(
        LINUX_ARP.replace("0x1         0x2", "0x1         0x6")) == {}


def test_every_vendor_name_can_be_printed_on_any_console():
    names = arp_table._vendors().values()
    assert len(names) > 50_000
    assert [n for n in names if not n.isascii() or not n.isprintable()] == []


def test_the_cli_explains_devices_the_sweep_did_not_announce(monkeypatch, capsys):
    import cli
    monkeypatch.setattr(sys, "argv", ["cli.py", "-r", "192.168.1.0/30"])
    monkeypatch.setattr(NetworkDiscovery, "_is_host_alive", lambda self, ip: False)
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname", lambda self, ip: "")
    monkeypatch.setattr(arp_table, "read_neighbours",
                        lambda: {"192.168.1.2": "00:09:5B:AA:BB:CC"})
    cli.main()
    out = capsys.readouterr().out
    assert "1 more found in this computer's ARP table" in out
    assert "Found 1 device(s)" in out
