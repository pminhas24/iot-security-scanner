"""
How long does finding devices take, one host at a time and concurrently? (#24)

SIMULATED: no packet is sent. The probe is a fake that waits as long as a real
one would: 0.5 s for an address that does not answer, 5 ms for one that does.
Real networks also need time for name lookups, so real scans take longer.

Usage: python scripts/measure_sweep.py      (takes about 11 minutes)
"""

import time

from scanner.network_discovery import SWEEP_WORKERS, NetworkDiscovery
from scanner.tcp_probe import ProbeResult

RANGE = "192.168.1.0/24"
WEB = {f"192.168.1.{n}" for n in (1, 10, 20, 30, 40, 50, 60, 70)}
SSH = {f"192.168.1.{n}" for n in (100, 110)}
REFUSING = {f"192.168.1.{n}" for n in (150, 160, 170)}
SILENT = {f"192.168.1.{n}": f"00:09:5b:00:00:{n:02x}" for n in (200, 210)}


def probe(ip: str, port: int, timeout: float) -> ProbeResult:
    """Answer like a network with 15 devices."""
    if ip in REFUSING or ip in WEB | SSH:
        time.sleep(0.005)
        is_open = port == 80 and ip in WEB or port == 22 and ip in SSH
        return ProbeResult.OPEN if is_open else ProbeResult.REFUSED
    time.sleep(timeout)
    return ProbeResult.CLOSED


class Simulated(NetworkDiscovery):
    """No name lookups."""

    def _resolve_hostname(self, ip_address: str) -> str:
        return ""


def measure(workers: int) -> tuple[float, list]:
    """(seconds, devices) for one sweep of the simulated network."""
    sweep = Simulated(probe=probe, workers=workers, read_neighbours=lambda: SILENT)
    start = time.perf_counter()
    devices = sweep.discover_hosts(RANGE)
    return time.perf_counter() - start, devices


if __name__ == "__main__":
    fast, concurrent = measure(SWEEP_WORKERS)
    print(f"Simulated {RANGE}, {SWEEP_WORKERS} at a time: {fast:.1f} s", flush=True)
    slow, one_by_one = measure(1)
    print(f"Simulated {RANGE}, one at a time: {slow:.1f} s")
    print(f"Devices: {len(concurrent)} and {len(one_by_one)}, "
          f"same results in the same order: {concurrent == one_by_one}")
