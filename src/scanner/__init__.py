"""
IoT Security Scanner - Scanner Module

Discovery and port scanning (NetworkDiscovery, PortScanner) are stdlib-only
and import eagerly. DeviceFingerprinter and VulnerabilityChecker both pull
in requests, so they resolve lazily via module __getattr__ (PEP 562): a
scan-only consumer can import this package, and network_discovery/
port_scanner, without it installed. paramiko (-> cryptography/bcrypt/
PyNaCl) is never imported by this package or by importing
vulnerability_checker; the checker imports it only when an SSH credential
test actually runs. Existing callers doing
`from scanner import VulnerabilityChecker` are unaffected - the name still
resolves, just on first access instead of at package-import time.
"""

from .network_discovery import NetworkDiscovery
from .port_scanner import PortScanner
from .models import (
    DiscoveredDevice,
    PortInfo,
    PortScanResult,
    DeviceScanResult,
    Severity,
    DeviceType,
    DeviceFingerprint,
    VulnerabilityDetail,
    VulnerabilityReport,
)

__all__ = [
    'NetworkDiscovery',
    'PortScanner',
    'DiscoveredDevice',
    'PortInfo',
    'PortScanResult',
    'DeviceScanResult',
    'Severity',
    'DeviceType',
    'DeviceFingerprint',
    'VulnerabilityDetail',
    'VulnerabilityReport',
    'DeviceFingerprinter',
    'VulnerabilityChecker',
]

# name -> (submodule, attribute) for PEP 562 lazy resolution.
_LAZY = {
    'DeviceFingerprinter': ('.device_fingerprinting', 'DeviceFingerprinter'),
    'VulnerabilityChecker': ('.vulnerability_checker', 'VulnerabilityChecker'),
}


def __getattr__(name: str):
    try:
        module_name, attr_name = _LAZY[name]
    except KeyError:
        raise AttributeError(
            f"module {__name__!r} has no attribute {name!r}"
        ) from None
    import importlib
    module = importlib.import_module(module_name, __name__)
    value = getattr(module, attr_name)
    globals()[name] = value  # cache: subsequent access skips __getattr__
    return value
