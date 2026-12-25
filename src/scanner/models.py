"""
Shared Data Models for the IoT Security Scanner.

Defines dataclasses used across all scanner modules. Each phase adds
its own dataclass; the composite DeviceScanResult aggregates them all.
"""

import logging
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional, TypeVar

# Re-export for backward compatibility
from .network_discovery import DiscoveredDevice

logger = logging.getLogger(__name__)
T = TypeVar("T")

# Risk level of a device that no check could say anything about.
NOT_ASSESSED = "not_assessed"


class Severity(Enum):
    """Severity levels for vulnerabilities and port dangers."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class DeviceType(Enum):
    """Classification categories for IoT devices."""
    ROUTER = "router"
    CAMERA = "camera"
    PRINTER = "printer"
    SMART_SPEAKER = "smart_speaker"
    SMART_DISPLAY = "smart_display"
    SMART_HOME_HUB = "smart_home_hub"
    SMART_APPLIANCE = "smart_appliance"
    MEDIA_PLAYER = "media_player"
    PHONE = "phone"
    COMPUTER = "computer"
    NETWORK_STORAGE = "network_storage"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Phase 2: Port Scanning
# ---------------------------------------------------------------------------

@dataclass
class PortInfo:
    """Detailed information about a single open port."""
    port: int
    protocol: str = "tcp"
    service: str = "unknown"
    product: str = ""
    version: str = ""
    cpe: Optional[str] = None
    is_dangerous: bool = False
    danger_reason: str = ""
    severity: Severity = Severity.INFO
    # Distribution the banner says packaged this software ("Ubuntu",
    # "Debian", ...), or "". Distro builds may carry backported security
    # fixes, so version-based CVE matches against them are weaker.
    distro: str = ""
    # True when the banner says this is a Windows build, so that CVEs for
    # another platform are not held against it.
    is_windows: bool = False

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "cpe": self.cpe,
            "distro": self.distro,
            "is_dangerous": self.is_dangerous,
            "danger_reason": self.danger_reason,
            "severity": self.severity.value,
        }


@dataclass
class PortScanResult:
    """Results of a port scan on a single device."""
    ip_address: str
    open_ports: list[PortInfo] = field(default_factory=list)
    dangerous_ports: list[PortInfo] = field(default_factory=list)
    scan_timestamp: str = ""
    # False if no port was open or refused a connection: then the scan says
    # nothing about the device, not that all its ports are closed.
    answered: bool = True

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "answered": self.answered,
            "open_ports": [p.to_dict() for p in self.open_ports],
            "dangerous_ports": [p.to_dict() for p in self.dangerous_ports],
            "scan_timestamp": self.scan_timestamp,
        }


# ---------------------------------------------------------------------------
# Phase 3: Device Fingerprinting
# ---------------------------------------------------------------------------

@dataclass
class DeviceFingerprint:
    """Classification and identification data for a device."""
    ip_address: str
    device_type: str = "unknown"
    manufacturer: str = ""
    model: str = ""
    firmware_version: str = ""
    classification_confidence: float = 0.0
    # True when only the MAC vendor suggests device_type. Makers sell many
    # kinds of device, so this is too weak to call an open port expected.
    from_vendor_only: bool = False

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "device_type": self.device_type,
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware_version": self.firmware_version,
            "classification_confidence": self.classification_confidence,
        }


# ---------------------------------------------------------------------------
# Phase 4: Vulnerability Detection
# ---------------------------------------------------------------------------

def valid_cvss(score: object) -> Optional[float]:
    """
    Return score as a float if it is a real CVSS base score (0-10), else
    None. Guards the ordering of CVE findings against NaN, infinities,
    booleans and out-of-range values from a corrupted cache row or a
    malformed NVD record.
    """
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    if not math.isfinite(score) or not 0 <= score <= 10:
        return None
    return float(score)


@dataclass
class VulnerabilityDetail:
    """A single vulnerability finding."""
    vuln_type: str
    severity: Severity = Severity.INFO
    details: str = ""
    remediation: str = ""
    port: Optional[int] = None
    # CVSS base score for CVE findings (used to order them), else None.
    cvss_score: Optional[float] = None
    # The only platform a CVE applies to ("Linux"), or "" if not limited.
    platform: str = ""

    def to_dict(self) -> dict:
        data = {
            "type": self.vuln_type,
            "severity": self.severity.value,
            "details": self.details,
            "remediation": self.remediation,
            "port": self.port,
            "cvss_score": self.cvss_score,
        }
        if self.platform:
            data["platform"] = self.platform
        return data


@dataclass
class CredentialCheck:
    """
    What the default-password check did on one service.

    status is one of:
        found        a default password was accepted
        tested       every pair was tried and refused
        partial      some pairs were refused, then the check had to stop
        failed       tried, but there was no usable answer
        inconclusive it does not clearly refuse a wrong password
        unconfirmed  a pair seemed to work, but the scan was stopped then
        not_tested   a limit was reached before any pair was tried
        not_offered  there is no password login here to test
        dry_run      nothing was tried because this is a dry run
    """
    service: str
    port: int
    status: str = "not_tested"
    pairs_tried: int = 0
    pairs_total: int = 0
    reason: str = ""
    # The last login sent was a default pair, and it seemed to work.
    seemed_accepted: bool = False


@dataclass
class VulnerabilityReport:
    """Aggregate vulnerability results for a single device."""
    ip_address: str
    risk_score: int = 0
    # "low" has to be earned: a device nobody checked is not a safe one.
    risk_level: str = NOT_ASSESSED
    vulnerabilities: list[VulnerabilityDetail] = field(default_factory=list)
    credential_checks: list[CredentialCheck] = field(default_factory=list)
    not_assessed_reason: str = ""
    # One line saying what the default-password check did.
    password_check: str = ""

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "not_assessed_reason": self.not_assessed_reason,
            "password_check": self.password_check,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }


# ---------------------------------------------------------------------------
# Composite Result
# ---------------------------------------------------------------------------

@dataclass
class DeviceScanResult:
    """
    Composite result aggregating all phases for one device.

    The pipeline builds this incrementally:
      1. device        ← NetworkDiscovery
      2. port_scan     ← PortScanner       (Phase 2)
      3. fingerprint   ← DeviceFingerprinter (Phase 3)
      4. vulnerability_report ← VulnerabilityChecker (Phase 4)
    """
    device: DiscoveredDevice
    port_scan: Optional[PortScanResult] = None
    fingerprint: Optional[DeviceFingerprint] = None
    vulnerability_report: Optional[VulnerabilityReport] = None
    # Steps that raised an error on this device, in words.
    errors: list[str] = field(default_factory=list)
    # One line saying what the CVE check did; see cve_status.
    cve_check: str = ""
    # The scan was stopped before all checks on this device were done.
    stopped: bool = False

    def attempt(self, step: str, action: Callable[[], T]) -> Optional[T]:
        """
        Run one step for this device. An error is recorded here instead of
        raised, so that one odd device cannot end the scan (#40).
        """
        try:
            return action()
        except Exception as e:
            logger.warning(f"{step} failed for {self.device.ip_address}: {e}")
            self.errors.append(f"{step}: {e or type(e).__name__}")
            return None

    @property
    def risk_level(self) -> str:
        """The device's rating, "not_assessed" if it was never checked."""
        report = self.vulnerability_report
        if report is None or (
                report.risk_level == "low" and (self.errors or self.stopped)):
            return NOT_ASSESSED
        return report.risk_level

    @property
    def not_assessed_reason(self) -> str:
        """Why there is no rating, or "" if there is one."""
        if self.risk_level != NOT_ASSESSED:
            return ""
        if self.errors:
            return f"Check failed: {'; '.join(self.errors)}"
        if self.stopped:
            return "the scan was stopped before this device was fully checked"
        report = self.vulnerability_report
        return (report and report.not_assessed_reason
                or "vulnerability checks were not run")

    @property
    def password_check(self) -> str:
        """One line saying what the default-password check did."""
        report = self.vulnerability_report
        return report and report.password_check or "Password check: not run"

    def to_dict(self) -> dict:
        result = self.device.to_dict()
        result["risk_level"] = self.risk_level
        if self.risk_level == NOT_ASSESSED:
            result["not_assessed_reason"] = self.not_assessed_reason
        if self.errors:
            result["errors"] = self.errors
        if self.stopped:
            result["check_stopped"] = True
        if self.port_scan:
            result["port_scan"] = self.port_scan.to_dict()
        if self.fingerprint:
            result["fingerprint"] = self.fingerprint.to_dict()
        if self.vulnerability_report:
            result["vulnerability_report"] = {
                **self.vulnerability_report.to_dict(),
                "risk_level": self.risk_level,
                "not_assessed_reason": self.not_assessed_reason,
            }
        return result
