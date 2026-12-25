"""
Network Discovery Module for IoT Security Scanner.

Discovers devices on the local network using pure Python — no external
nmap binary and no scapy. Host discovery is a stdlib TCP "ping" sweep,
followed by a look at the operating system's own ARP table, which adds
silent devices, MAC addresses and vendors (see arp_table). Port detail
comes from stdlib TCP-connect scans.

This trades away nmap's -sV service/version detection and -O OS detection
(a connect scan only learns that a port is open). In exchange it
needs no bundled binary, no capture driver, and no elevation: it runs
unprivileged anywhere Python does, the right fit for a
download-and-double-click app.
"""

import ipaddress
import logging
import re
import socket
from collections import Counter, deque
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional, TypeVar

from . import arp_table
from .tcp_probe import ProbeResult, probe as _tcp_probe

# Configure module logger
logger = logging.getLogger(__name__)

# Sweep progress callback: (addresses_checked, addresses_total,
# devices_found_so_far, address_just_checked).
SweepProgress = Callable[[int, int, int, str], None]

# Hosts checked at the same time. Each host still gets one probe at a time, so
# no single device sees more traffic than before.
SWEEP_WORKERS = 32

T = TypeVar("T")
R = TypeVar("R")


@dataclass
class DiscoveredDevice:
    """Represents a discovered network device."""
    ip_address: str
    hostname: str = ""
    mac_address: str = ""
    vendor: str = ""
    state: str = "unknown"
    open_ports: list = field(default_factory=list)
    os_guess: str = ""

    def to_dict(self) -> dict:
        """Convert device info to dictionary."""
        return {
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "mac_address": self.mac_address,
            "vendor": self.vendor,
            "state": self.state,
            "open_ports": self.open_ports,
            "os_guess": self.os_guess
        }


class NetworkScanError(Exception):
    """Raised when a network scan fails."""
    pass


# Well-known service names for the ports this scanner cares about. A
# connect scan has no service-detection of its own, so this static table
# stands in for nmap's port->name mapping.
SERVICE_NAMES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    554: "rtsp",
    1883: "mqtt",
    5683: "coap",
    8080: "http-alt",
    8443: "https-alt",
    8883: "secure-mqtt",
    9000: "cslistener",
    49152: "upnp",
}


def _service_name(port: int) -> str:
    """Best-effort service name for a port, or 'unknown'."""
    return SERVICE_NAMES.get(port, "unknown")


class NetworkDiscovery:
    """
    Pure-Python network discovery scanner.

    Discovers active hosts via a stdlib TCP ping sweep and can scan
    individual devices for open ports via stdlib TCP connects.

    The socket semantics live in tcp_probe.probe; this class holds only
    the *policy* over its tri-state result (REFUSED means "host up" for
    liveness but "port closed" for a port scan). The probe is injected so
    tests exercise that policy against a fake at a real seam.

    Attributes:
        connect_timeout: Per-connection timeout for TCP probes, in seconds.
    """

    # Common IoT ports to scan.
    IOT_PORTS = [
        22,     # SSH
        23,     # Telnet
        80,     # HTTP
        443,    # HTTPS
        554,    # RTSP (cameras)
        1883,   # MQTT
        5683,   # CoAP
        8080,   # HTTP Alt
        8443,   # HTTPS Alt
        8883,   # MQTT over SSL
        9000,   # Various IoT
        49152,  # UPnP
    ]

    # Ports probed to decide whether a host is alive during the TCP ping
    # sweep. A refused connection still proves the host is up.
    PING_PROBE_PORTS = [80, 443, 22, 23, 445]

    def __init__(
        self,
        connect_timeout: float = 0.5,
        probe: Callable[[str, int, float], ProbeResult] = _tcp_probe,
        read_neighbours: Optional[Callable[[], dict[str, str]]] = None,
        workers: int = SWEEP_WORKERS,
    ):
        """
        Initialize the NetworkDiscovery scanner.

        Args:
            connect_timeout: Per-connection TCP probe timeout in seconds.
            probe: The TCP probe to use. Defaults to tcp_probe.probe;
                tests inject a fake to script OPEN/CLOSED/REFUSED results.
            read_neighbours: Returns the system's ARP table as {ip: mac}.
                Defaults to arp_table.read_neighbours.
            workers: How many hosts are checked at the same time.
        """
        self.workers = workers
        # What a sweep that is stopped with Ctrl+C had found.
        self.found_so_far: list[DiscoveredDevice] = []
        self.connect_timeout = connect_timeout
        self._probe = probe
        self._read_neighbours = read_neighbours or arp_table.read_neighbours

    def get_local_ip(self) -> str:
        """
        Get the local IP address of this machine.

        Returns:
            Local IP address as string

        Raises:
            NetworkScanError: If unable to determine local IP
        """
        try:
            # Create a socket to determine local IP (no packets are sent;
            # connect() on a UDP socket just picks the outbound route).
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
                logger.debug(f"Local IP detected: {local_ip}")
                return local_ip
        except socket.error as e:
            error_msg = f"Failed to determine local IP address: {e}"
            logger.error(error_msg)
            raise NetworkScanError(error_msg)

    def get_network_range(self) -> str:
        """
        Get the local network range in CIDR notation.

        Returns:
            Network range string (e.g., "192.168.1.0/24")

        Raises:
            NetworkScanError: If unable to determine network range
        """
        try:
            local_ip = self.get_local_ip()
            # Assume /24 subnet (most common for home/small office networks)
            ip_parts = local_ip.split('.')
            network_range = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
            logger.info(f"Network range determined: {network_range}")
            return network_range
        except Exception as e:
            error_msg = f"Failed to determine network range: {e}"
            logger.error(error_msg)
            raise NetworkScanError(error_msg)

    def discover_hosts(
        self,
        network_range: Optional[str] = None,
        progress: Optional[SweepProgress] = None,
    ) -> list[DiscoveredDevice]:
        """
        Discover active hosts on the network via a stdlib TCP ping sweep.

        Each host in the range is TCP-probed on a handful of common ports;
        a connection or an active refusal (RST) proves the host is up. The
        system's ARP table is read afterwards: it adds hosts on the local
        network that never answered a probe, and everyone's MAC address.

        Args:
            network_range: Network range to scan (e.g., "192.168.1.0/24").
                          If None, auto-detects local network.
            progress: Optional callback, called once per address after it
                has been checked, as progress(done, total, found, ip), in
                address order and from the calling thread. It lets a caller
                show that a long sweep is still working. Errors raised by the
                callback are logged and ignored - a display problem never
                stops a scan.

        Returns:
            List of DiscoveredDevice objects for active hosts

        Raises:
            NetworkScanError: If scan fails
        """
        if network_range is None:
            network_range = self.get_network_range()

        logger.info(f"Starting host discovery on {network_range}")

        devices = self._tcp_ping_sweep(network_range, progress)

        logger.info(f"Host discovery complete. Found {len(devices)} devices.")
        return devices

    def scan_device(
        self,
        ip_address: str,
        ports: Optional[list[int]] = None,
    ) -> DiscoveredDevice:
        """
        Perform a TCP-connect port scan of a specific device.

        Args:
            ip_address: IP address of device to scan
            ports: List of ports to scan. If None, uses IOT_PORTS

        Returns:
            DiscoveredDevice with scan results

        Raises:
            NetworkScanError: If scan fails
        """
        if ports is None:
            ports = self.IOT_PORTS

        logger.info(
            f"Scanning device {ip_address} on ports: "
            f"{','.join(str(p) for p in ports)}"
        )

        open_ports: list[dict] = []
        try:
            for port in ports:
                open_ports += self._scan_ports(ip_address, [port])
        except KeyboardInterrupt:
            if open_ports:
                self.found_so_far = [DiscoveredDevice(
                    ip_address, state="up", open_ports=open_ports)]
            raise
        answered = bool(open_ports) or self._is_host_alive(ip_address)
        # Read last: the probes above are what fill the table.
        mac = self._neighbours().get(ip_address, "")

        return self._build_device(
            ip_address, state="up" if answered or mac else "down",
            open_ports=open_ports, mac_address=mac,
        )

    def quick_scan(
        self,
        network_range: Optional[str] = None,
        progress: Optional[SweepProgress] = None,
    ) -> list[DiscoveredDevice]:
        """
        Perform a quick scan: discover hosts and scan common IoT ports.

        Args:
            network_range: Network range to scan. If None, auto-detects.
            progress: Optional sweep-progress callback; see discover_hosts.

        Returns:
            List of DiscoveredDevice objects with port information

        Raises:
            NetworkScanError: If scan fails
        """
        if network_range is None:
            network_range = self.get_network_range()

        logger.info(f"Starting quick scan on {network_range}")

        devices = self.discover_hosts(network_range, progress)
        self.found_so_far = devices
        found = self._concurrently(
            lambda device: self._scan_ports(device.ip_address, self.IOT_PORTS),
            devices)
        for device, open_ports in zip(devices, found):
            device.open_ports = open_ports

        logger.info(f"Quick scan complete. Found {len(devices)} devices.")
        return devices

    # -----------------------------------------------------------------------
    # Internal helpers (mockable seams for tests)
    # -----------------------------------------------------------------------

    def _tcp_ping_sweep(
        self,
        network_range: str,
        progress: Optional[SweepProgress] = None,
    ) -> list[DiscoveredDevice]:
        """Host discovery: TCP-probe every host in the range for liveness."""
        try:
            network = ipaddress.ip_network(network_range, strict=False)
        except ValueError as e:
            raise NetworkScanError(f"Invalid network range {network_range}: {e}")

        hosts = list(network.hosts())
        devices: list[DiscoveredDevice] = []
        self.found_so_far = devices

        def check(host: object) -> Optional[DiscoveredDevice]:
            ip = str(host)
            return self._build_device(ip) if self._is_host_alive(ip) else None

        for done, device in enumerate(self._concurrently(check, hosts), 1):
            ip = str(hosts[done - 1])
            if device is not None:
                devices.append(device)
            if progress is not None:
                try:
                    progress(done, len(hosts), len(devices), ip)
                except Exception as e:
                    logger.debug(f"Sweep progress callback failed: {e}")
        return self._add_neighbours(devices, hosts)

    def _concurrently(
        self, work: Callable[[T], R], items: Iterable[T]
    ) -> Iterator[R]:
        """
        Yield work(item) for every item, in the order of the items.

        At most self.workers run at once. Leaving early, also with Ctrl+C,
        drops what has not started yet.
        """
        pool = ThreadPoolExecutor(self.workers, thread_name_prefix="sweep")
        waiting: deque[Future[R]] = deque()
        try:
            for item in items:
                waiting.append(pool.submit(work, item))
                if len(waiting) >= 2 * self.workers:
                    yield self._result(waiting.popleft())
            while waiting:
                yield self._result(waiting.popleft())
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _result(future: "Future[R]") -> R:
        # In short steps, because Windows does not deliver Ctrl+C to a program
        # that waits without a time limit.
        while not future.done():
            wait([future], timeout=0.2)
        return future.result()

    def _add_neighbours(
        self,
        devices: list[DiscoveredDevice],
        hosts: list,
    ) -> list[DiscoveredDevice]:
        """
        Fill in MAC addresses after a sweep, and add the hosts in range that
        only the ARP table knows about. Returned in address order.
        """
        macs = self._neighbours()
        found = {device.ip_address: device for device in devices}
        known = [ip for ip in map(str, hosts) if ip in macs]
        for ip in known:
            if ip in found:
                self._set_mac(found[ip], macs[ip])
        silent = [ip for ip in known if ip not in found]
        for device in self._concurrently(
                lambda ip: self._build_device(ip, mac_address=macs[ip]), silent):
            logger.debug(f"{device.ip_address} found in the ARP table only")
            found[device.ip_address] = device
        return [found[ip] for ip in map(str, hosts) if ip in found]

    def _neighbours(self) -> dict[str, str]:
        """
        The ARP table, without MACs listed for more than one address.

        Those belong to a router or Wi-Fi extender answering for others: an
        entry proves neither that there is a device nor who made it.
        """
        macs = self._read_neighbours()
        uses = Counter(macs.values())
        return {ip: mac for ip, mac in macs.items()
                if uses[mac] == 1}

    @staticmethod
    def _set_mac(device: DiscoveredDevice, mac: str) -> None:
        device.mac_address = mac
        device.vendor = arp_table.vendor_for(mac)

    def _scan_ports(self, ip_address: str, ports: list[int]) -> list[dict]:
        """TCP-connect scan a list of ports, returning open-port dicts."""
        open_ports = []
        for port in ports:
            if self._is_port_open(ip_address, port):
                open_ports.append({
                    "port": port,
                    "service": _service_name(port),
                    # A connect scan has no service-version detection.
                    "product": "",
                    "version": "",
                })
        return open_ports

    def _is_host_alive(self, ip_address: str) -> bool:
        """True if any probe port is OPEN or REFUSED (an RST still proves
        the host answered, i.e. is up)."""
        for port in self.PING_PROBE_PORTS:
            result = self._probe(ip_address, port, self.connect_timeout)
            if result in (ProbeResult.OPEN, ProbeResult.REFUSED):
                return True
        return False

    def _is_port_open(self, ip_address: str, port: int) -> bool:
        """True only if the port is OPEN. For a port scan a REFUSED (RST)
        means the port is closed — the opposite of the liveness policy."""
        result = self._probe(ip_address, port, self.connect_timeout)
        return result is ProbeResult.OPEN

    def _resolve_hostname(self, ip_address: str) -> str:
        """Best-effort reverse DNS lookup; empty string on failure."""
        try:
            return socket.gethostbyaddr(ip_address)[0]
        except (OSError, UnicodeError):
            return ""

    def _build_device(
        self,
        ip_address: str,
        state: str = "up",
        open_ports: Optional[list[dict]] = None,
        mac_address: str = "",
    ) -> DiscoveredDevice:
        """Assemble a DiscoveredDevice, resolving the hostname best-effort.

        os_guess is left empty: it came from nmap's -O OS detection, which
        a connect scanner cannot reproduce. The field remains on the model
        for callers that still read it.
        """
        device = DiscoveredDevice(
            ip_address=ip_address,
            hostname=self._resolve_hostname(ip_address),
            state=state,
            open_ports=open_ports if open_ports is not None else [],
        )
        if mac_address:
            self._set_mac(device, mac_address)
        return device

    def get_scan_stats(self) -> dict:
        """
        Get static metadata describing the scanner configuration.

        Returns:
            Dictionary with scanner settings (no live nmap stats anymore).
        """
        return {
            "scanner": "pure-python (stdlib TCP connect)",
            "connect_timeout": self.connect_timeout,
        }


def plain(text: object) -> str:
    """
    Text on one line without control characters.

    Devices choose their own names, and could otherwise move the cursor,
    change the window or write lines that look like the scanner's own (#54).
    """
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", str(text))  # colours and such
    return "".join(c if c.isprintable() else " " for c in text)


class _PlainFormatter(logging.Formatter):
    def formatMessage(self, record: logging.LogRecord) -> str:
        if record.name != "werkzeug":  # the web server escapes its own
            record.message = plain(record.message)
        return super().formatMessage(record)


def setup_logging(level: int = logging.INFO, log_file: Optional[str] = None) -> None:
    """
    Configure logging for the network discovery module.

    Args:
        level: Logging level (default: INFO)
        log_file: Optional path to log file
    """
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    for handler in handlers:
        handler.setFormatter(_PlainFormatter(log_format))

    logging.basicConfig(
        level=level,
        handlers=handlers
    )


# Example usage and CLI interface
if __name__ == "__main__":
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="IoT Network Discovery Scanner")
    parser.add_argument(
        "-r", "--range",
        help="Network range to scan (e.g., 192.168.1.0/24)"
    )
    parser.add_argument(
        "-t", "--target",
        help="Specific IP address to scan"
    )
    parser.add_argument(
        "-q", "--quick",
        action="store_true",
        help="Perform quick scan with port detection"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    parser.add_argument(
        "-o", "--output",
        help="Output file for JSON results"
    )
    parser.add_argument(
        "--log-file",
        help="Log file path"
    )

    args = parser.parse_args()

    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    setup_logging(level=log_level, log_file=args.log_file)

    try:
        scanner = NetworkDiscovery()

        if args.target:
            # Scan specific device
            print(f"\nScanning device: {args.target}")
            device = scanner.scan_device(args.target)
            devices = [device]
        elif args.quick:
            # Quick scan with ports
            print("\nPerforming quick scan...")
            devices = scanner.quick_scan(args.range)
        else:
            # Host discovery only
            print("\nDiscovering hosts...")
            devices = scanner.discover_hosts(args.range)

        # Display results
        print(f"\nFound {len(devices)} device(s):\n")
        for device in devices:
            print(plain(f"  IP: {device.ip_address}"))
            print(plain(f"  Hostname: {device.hostname or 'N/A'}"))
            print(plain(f"  MAC: {device.mac_address or 'N/A'}"))
            print(plain(f"  Vendor: {device.vendor or 'N/A'}"))
            print(plain(f"  State: {device.state}"))
            if device.open_ports:
                print("  Open Ports:")
                for port in device.open_ports:
                    print(f"    - {port['port']}/{port['service']} "
                          f"({port['product']} {port['version']})")
            print()

        # Save to file if requested
        if args.output:
            results = [d.to_dict() for d in devices]
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"Results saved to {args.output}")

    except NetworkScanError as e:
        print(f"\nScan Error: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\nScan cancelled by user.")
        sys.exit(0)
