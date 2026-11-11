"""
Tests for the scanner package's lazy import surface (Candidate C).

Seam: the scanner package root. Discovery and port scanning must be
importable in an environment where paramiko and requests do not exist
(the standalone scan-only build), while the heavy names
(VulnerabilityChecker, DeviceFingerprinter) still resolve lazily from
the package root for existing callers.

Each test runs in a subprocess so the import state of this pytest
process (including the package stub other test modules install) cannot
mask what a fresh interpreter actually imports.
"""

import os
import subprocess
import sys

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.abspath(os.path.join(REPO_ROOT, 'src'))

# Meta-path hook that makes paramiko/requests unimportable, simulating
# an environment where they are not installed.
_BLOCKER = """
import sys

BLOCKED = ('paramiko', 'requests')


class _Blocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in BLOCKED:
            raise ModuleNotFoundError(f'{fullname} is blocked for this test')
        return None


sys.meta_path.insert(0, _Blocker())
"""


def _run_in_fresh_interpreter(script: str) -> subprocess.CompletedProcess:
    """Run a Python snippet in a subprocess with src/ on the path."""
    env = os.environ.copy()
    env['PYTHONPATH'] = SRC
    return subprocess.run(
        [sys.executable, '-c', script],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_scan_only_imports_work_without_paramiko_or_requests() -> None:
    """Discovery + port scanning import cleanly with paramiko/requests absent."""
    script = _BLOCKER + """
import scanner
import scanner.network_discovery
import scanner.port_scanner

# The light public names still come straight off the package root.
assert scanner.NetworkDiscovery is scanner.network_discovery.NetworkDiscovery
assert scanner.PortScanner is scanner.port_scanner.PortScanner

# Nothing dragged the blocked dependencies in behind our back.
assert 'paramiko' not in sys.modules
assert 'requests' not in sys.modules
print('OK')
"""
    result = _run_in_fresh_interpreter(script)
    assert result.returncode == 0, (
        f'scan-only import failed:\n{result.stderr}'
    )
    assert 'OK' in result.stdout


def test_vulnerability_checker_resolves_without_paramiko() -> None:
    """
    VulnerabilityChecker is usable for everything except a live SSH
    credential test when paramiko is absent (#19).

    paramiko is only needed once an SSH login is actually attempted, so
    resolving the class, constructing it, and a dry-run SSH check must
    all work - and must not import paramiko - without it installed.
    """
    script = _BLOCKER.replace(
        "BLOCKED = ('paramiko', 'requests')", "BLOCKED = ('paramiko',)"
    ) + """
import scanner
import scanner.vulnerability_checker

checker = scanner.VulnerabilityChecker(dry_run=True)
findings = checker._test_ssh_credentials('192.0.2.1', 22)
assert [f.vuln_type for f in findings] == ['default_credentials_check']

assert 'paramiko' not in sys.modules
print('OK')
"""
    result = _run_in_fresh_interpreter(script)
    assert result.returncode == 0, (
        f'VulnerabilityChecker needed paramiko at import:\n{result.stderr}'
    )
    assert 'OK' in result.stdout


def test_heavy_names_still_resolve_lazily_from_package_root() -> None:
    """VulnerabilityChecker / DeviceFingerprinter resolve for existing callers."""
    script = """
import scanner

assert scanner.VulnerabilityChecker.__name__ == 'VulnerabilityChecker'
assert scanner.DeviceFingerprinter.__name__ == 'DeviceFingerprinter'

from scanner import VulnerabilityChecker, DeviceFingerprinter  # noqa: F401

try:
    scanner.NoSuchThing
except AttributeError:
    pass
else:
    raise AssertionError('unknown attribute should raise AttributeError')
print('OK')
"""
    result = _run_in_fresh_interpreter(script)
    assert result.returncode == 0, (
        f'lazy resolution failed:\n{result.stderr}'
    )
    assert 'OK' in result.stdout
