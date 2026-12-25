"""
Port Scanner Module for IoT Security Scanner.

Scans devices for open ports using a pure-Python stdlib TCP-connect scan
(no external nmap binary), then flags dangerous/unnecessary ports with
severity levels.

A connect scan can only tell whether a port is open — it has no service
version detection of its own. By default product/version are empty and
cpe is always None; danger classification runs off the port number and a
static service-name table. This is the deliberate trade for needing no
bundled binary, no driver, and no elevation.

Fingerprinting (``fingerprint=True``; off for a bare PortScanner(), on
whenever the CLI or dashboard runs a vulnerability check) layers
tcp_probe.read_banner + service_signatures.identify_service on top to
populate product/version for OPEN ports where a banner is recognized.
For a recognized service it also sets ``cpe`` (via cpe_map.build_cpe,
when the product is one we can map to NVD's naming) and ``distro`` (via
service_signatures.detect_distro, when the banner shows a distribution
build). The CVE lookup uses both.
"""

import logging
from datetime import datetime, timezone
from typing import Callable, Optional

from .models import PortInfo, PortScanResult, Severity
from .network_discovery import SERVICE_NAMES
from .cpe_map import build_cpe
from .service_signatures import detect_distro, is_windows_build
from .service_signatures import identify_service as _identify_service
from .tcp_probe import ProbeResult, probe as _tcp_probe, read_banner as _read_banner

logger = logging.getLogger(__name__)


class PortScanError(Exception):
    """Raised when a port scan fails."""
    pass


def parse_ports(text: str) -> list[int]:
    """
    Parse a comma-separated port list such as "22,80,443".

    Empty entries are skipped, but at least one port has to be left: "scan
    no ports" would make every device look clean.

    Raises:
        ValueError: If an entry is not a port number from 1 to 65535.
    """
    ports = []
    for entry in filter(None, map(str.strip, text.split(","))):
        if not (entry.isascii() and entry.isdigit() and 1 <= int(entry) <= 65535):
            raise ValueError(f"{entry!r} is not a port number from 1 to 65535")
        ports.append(int(entry))
    if not ports:
        raise ValueError("no port number given")
    return ports


class PortScanner:
    """
    Scans IoT devices for open ports using stdlib TCP connects.

    Classifies ports as dangerous based on a built-in threat database.

    Socket semantics live in tcp_probe.probe; a port is "open" only when
    the probe returns OPEN (a REFUSED/RST means closed here). The probe is
    injected so tests script results at a real seam.

    Attributes:
        DEFAULT_PORTS: Default list of IoT-relevant ports to scan.
        DANGEROUS_PORTS: Mapping of port numbers to danger info.
        connect_timeout: Per-connection timeout in seconds.
    """

    DEFAULT_PORTS: list[int] = [21, 22, 23, 80, 443, 554, 8080, 8443, 9000]

    DANGEROUS_PORTS: dict[int, tuple[str, Severity]] = {
        21: (
            "FTP - unencrypted file transfer protocol, often allows anonymous access",
            Severity.HIGH,
        ),
        23: (
            "Telnet - unencrypted remote shell, credentials sent in plaintext",
            Severity.CRITICAL,
        ),
        80: (
            "HTTP - unencrypted web interface, credentials may be exposed",
            Severity.MEDIUM,
        ),
        554: (
            "RTSP - camera streaming protocol, often unauthenticated",
            Severity.HIGH,
        ),
        8080: (
            "HTTP-Alt - often an admin or debug interface left exposed",
            Severity.MEDIUM,
        ),
        9000: (
            "IoT management port, frequently misconfigured",
            Severity.MEDIUM,
        ),
    }

    def __init__(
        self,
        connect_timeout: float = 0.5,
        probe: Callable[[str, int, float], ProbeResult] = _tcp_probe,
        fingerprint: bool = False,
        read_banner: Callable[[str, int, float], Optional[bytes]] = _read_banner,
        identify_service: Callable[[int, bytes], Optional[tuple[str, str]]] = _identify_service,
    ):
        """
        Initialize the PortScanner.

        Args:
            connect_timeout: Per-connection TCP probe timeout in seconds.
            probe: The TCP probe to use. Defaults to tcp_probe.probe;
                tests inject a fake to script OPEN/CLOSED/REFUSED results.
            fingerprint: Opt-in service fingerprinting. Disabled by default,
                matching the "CVE lookup is opt-in" pattern — when off, scan
                behavior and output are unchanged from a plain connect scan.
            read_banner: Banner reader for fingerprinting. Defaults to
                tcp_probe.read_banner; tests inject a fake.
            identify_service: Banner parser for fingerprinting. Defaults to
                service_signatures.identify_service; tests inject a fake.
        """
        self.connect_timeout = connect_timeout
        self._probe = probe
        self.fingerprint = fingerprint
        self._read_banner = read_banner
        self._identify_service = identify_service

    def scan_device(
        self,
        ip_address: str,
        ports: Optional[list[int]] = None,
    ) -> PortScanResult:
        """
        Scan a single device for open ports via TCP connect.

        A port is reported open only when a TCP connect succeeds. There is
        no service version detection by default, so PortInfo.product,
        version, cpe and distro are empty unless self.fingerprint is
        enabled and the port's banner is recognized.

        Args:
            ip_address: Target IP address to scan.
            ports: List of port numbers to scan. Defaults to DEFAULT_PORTS.

        Returns:
            PortScanResult containing all discovered ports and danger flags.

        Raises:
            PortScanError: If the scan fails entirely.
        """
        if ports is None:
            ports = self.DEFAULT_PORTS

        timestamp = datetime.now(timezone.utc).isoformat()
        logger.info(
            f"Starting port scan on {ip_address} "
            f"(ports: {','.join(str(p) for p in ports)})"
        )

        open_ports: list[PortInfo] = []
        dangerous_ports: list[PortInfo] = []
        answered = False

        for port in ports:
            outcome = self._probe(ip_address, port, self.connect_timeout)
            answered = answered or outcome is not ProbeResult.CLOSED
            if outcome is not ProbeResult.OPEN:
                continue  # a refused connection counts as a closed port
            product, version, distro, is_windows = "", "", "", False
            if self.fingerprint:
                product, version, distro, is_windows = self._fingerprint_port(
                    ip_address, port
                )
            port_info = self._classify_port(
                port=port,
                service=SERVICE_NAMES.get(port, "unknown"),
                product=product,
                version=version,
                cpe=build_cpe(product, version),
            )
            port_info.distro = distro
            port_info.is_windows = is_windows
            open_ports.append(port_info)
            if port_info.is_dangerous:
                dangerous_ports.append(port_info)

        result = PortScanResult(
            ip_address=ip_address,
            open_ports=open_ports,
            dangerous_ports=dangerous_ports,
            scan_timestamp=timestamp,
            answered=answered,
        )

        logger.info(
            f"Port scan complete for {ip_address}: "
            f"{len(open_ports)} open, {len(dangerous_ports)} dangerous"
        )
        return result

    def scan_devices(
        self,
        ip_addresses: list[str],
        ports: Optional[list[int]] = None,
    ) -> list[PortScanResult]:
        """
        Scan multiple devices for open ports.

        Args:
            ip_addresses: List of IP addresses to scan.
            ports: List of port numbers. Defaults to DEFAULT_PORTS.

        Returns:
            List of PortScanResult, one per device.
        """
        results = []
        total = len(ip_addresses)
        for i, ip in enumerate(ip_addresses, 1):
            logger.info(f"Scanning device {i}/{total}: {ip}")
            try:
                result = self.scan_device(ip, ports)
                results.append(result)
            except PortScanError as e:
                logger.error(f"Skipping {ip}: {e}")
                # Return an empty result for failed scans
                results.append(PortScanResult(
                    ip_address=ip,
                    scan_timestamp=datetime.now(timezone.utc).isoformat(),
                    answered=False,
                ))
        return results

    def _fingerprint_port(
        self, ip_address: str, port: int
    ) -> tuple[str, str, str, bool]:
        """
        Best-effort (product, version, distro, is_windows) for an
        already-OPEN port.

        distro is the distribution the banner says packaged the software,
        or "". Returns empty values on no banner or an unrecognized
        banner — this is enrichment, never a reason to fail the scan.
        """
        banner = self._read_banner(ip_address, port, self.connect_timeout)
        if banner is None:
            return "", "", "", False
        match = self._identify_service(port, banner)
        if match is None:
            return "", "", "", False
        product, version = match
        return product, version, detect_distro(banner), is_windows_build(banner)

    def _classify_port(
        self,
        port: int,
        service: str,
        product: str,
        version: str,
        cpe: Optional[str] = None,
    ) -> PortInfo:
        """
        Build a PortInfo and flag if the port is dangerous.

        Args:
            port: Port number.
            service: Service name (from the static SERVICE_NAMES table).
            product: Product string ("" unless fingerprinted).
            version: Version string ("" unless fingerprinted).
            cpe: CPE name (None unless fingerprinted and mapped).

        Returns:
            PortInfo with danger classification applied.
        """
        is_dangerous = False
        danger_reason = ""
        severity = Severity.INFO

        if port in self.DANGEROUS_PORTS:
            reason, sev = self.DANGEROUS_PORTS[port]
            is_dangerous = True
            danger_reason = reason
            severity = sev
        elif service in ("telnet",):
            # Telnet on a non-standard port is still dangerous
            is_dangerous = True
            danger_reason = (
                f"Telnet service on non-standard port {port} - "
                "credentials sent in plaintext"
            )
            severity = Severity.CRITICAL
        elif service in ("ftp",):
            # FTP on a non-standard port
            is_dangerous = True
            danger_reason = (
                f"FTP service on non-standard port {port} - "
                "unencrypted file transfer"
            )
            severity = Severity.HIGH

        return PortInfo(
            port=port,
            protocol="tcp",
            service=service,
            product=product,
            version=version,
            cpe=cpe,
            is_dangerous=is_dangerous,
            danger_reason=danger_reason,
            severity=severity,
        )

    @staticmethod
    def get_severity_for_port(port: int) -> Severity:
        """
        Get the severity level for a known dangerous port.

        Args:
            port: Port number to check.

        Returns:
            Severity level, or INFO if the port is not classified as dangerous.
        """
        if port in PortScanner.DANGEROUS_PORTS:
            return PortScanner.DANGEROUS_PORTS[port][1]
        return Severity.INFO
