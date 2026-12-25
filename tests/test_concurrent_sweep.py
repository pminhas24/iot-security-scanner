"""
Hosts are discovered concurrently (#24), with the same results as one by one.

Nothing here touches a network: the probe and the ARP table are fakes.
"""

import random
import threading
import time

import pytest

from scanner.network_discovery import NetworkDiscovery
from scanner.tcp_probe import ProbeResult

OPEN, REFUSED, CLOSED = ProbeResult.OPEN, ProbeResult.REFUSED, ProbeResult.CLOSED
RANGE = "192.168.1.0/24"


class Network:
    """A made-up /24 that answers after a random moment."""

    def __init__(self, seed: int = 1) -> None:
        rng = random.Random(seed)
        self.open = {f"192.168.1.{n}": rng.sample([22, 23, 80, 443, 8080], 2)
                     for n in rng.sample(range(1, 255), 12)}
        self.refusing = {f"192.168.1.{n}" for n in rng.sample(range(1, 255), 6)}
        self.silent = {f"192.168.1.{n}": f"00:09:5b:00:00:{n:02x}"
                       for n in rng.sample(range(1, 255), 5)}
        self.lock = threading.Lock()
        self.now: dict[str, int] = {}
        self.most_hosts = self.most_per_host = 0
        self.probes: list[tuple[str, int]] = []

    def probe(self, ip: str, port: int, _timeout: float) -> ProbeResult:
        with self.lock:
            self.probes.append((ip, port))
            self.now[ip] = self.now.get(ip, 0) + 1
            self.most_per_host = max(self.most_per_host, self.now[ip])
            self.most_hosts = max(self.most_hosts,
                                  sum(1 for n in self.now.values() if n))
        time.sleep(random.random() / 2000)
        with self.lock:
            self.now[ip] -= 1
        if port in self.open.get(ip, ()):
            return OPEN
        return REFUSED if ip in self.refusing else CLOSED

    def discovery(self, workers: int) -> NetworkDiscovery:
        return NetworkDiscovery(probe=self.probe, workers=workers,
                                read_neighbours=lambda: dict(self.silent))


@pytest.fixture(autouse=True)
def names(monkeypatch):
    monkeypatch.setattr(NetworkDiscovery, "_resolve_hostname",
                        lambda self, ip: f"host-{ip}")


@pytest.mark.parametrize("scan", ["discover_hosts", "quick_scan"])
@pytest.mark.parametrize("seed", range(4))
def test_same_devices_in_the_same_order_as_one_by_one(scan, seed):
    one, many = Network(seed), Network(seed)
    expected = getattr(one.discovery(1), scan)(RANGE)
    assert len(expected) > 15
    assert getattr(many.discovery(32), scan)(RANGE) == expected
    assert sorted(many.probes) == sorted(one.probes)


def test_the_number_of_workers_is_bounded_and_each_host_gets_one_probe_at_a_time():
    network = Network()
    network.discovery(8).quick_scan(RANGE)
    assert 1 < network.most_hosts <= 8
    assert network.most_per_host == 1


def test_the_default_is_concurrent_but_modest():
    assert 8 <= NetworkDiscovery().workers <= 64


def test_progress_is_reported_in_order_from_the_calling_thread():
    calls = []
    Network().discovery(32).discover_hosts(
        RANGE, lambda *call: calls.append((threading.current_thread(), *call)))
    assert {c[0] for c in calls} == {threading.current_thread()}
    assert [c[1] for c in calls] == list(range(1, 255))
    assert [c[4] for c in calls] == [f"192.168.1.{n}" for n in range(1, 255)]
    found = [c[3] for c in calls]
    assert found == sorted(found) and found[-1] > 10


def test_stopping_the_scan_does_not_wait_for_the_rest():
    network = Network()

    def stop(done, *_rest):
        if done == 5:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        network.discovery(4).discover_hosts("10.0.0.0/16", stop)
    assert len({ip for ip, _port in network.probes}) < 40


def test_an_error_in_a_worker_is_not_swallowed():
    def broken(*_args):
        raise RuntimeError("no more sockets")

    with pytest.raises(RuntimeError, match="no more sockets"):
        NetworkDiscovery(probe=broken, workers=4).discover_hosts(RANGE)
