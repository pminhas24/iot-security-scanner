"""
Static checks on the #5 smoke-test scripts.

These are PowerShell/batch scripts driving an exe and (for the Sandbox
leg) a whole separate VM-like environment -- not Python, and not
something to actually execute on every `pytest tests/` run (the fast
proxy takes ~15s and needs a built exe; the Sandbox leg needs a GUI
session and the feature enabled, per docs/smoke-test.md). What IS worth
pinning here is that the scripts still contain the checks the ticket's
acceptance criteria actually require, so a future edit can't quietly
drop the PATH-scrub verification or the vulnerability_report check
without a test noticing.
"""

import os
import sys

import pytest

import cli
from scanner import arp_table

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SCRIPTS = os.path.abspath(os.path.join(REPO_ROOT, 'scripts'))


def _read(name: str) -> str:
    with open(os.path.join(SCRIPTS, name), 'r', encoding='utf-8') as f:
        return f.read()


def test_local_proxy_script_exists() -> None:
    assert os.path.isfile(os.path.join(SCRIPTS, 'smoke_test_no_python.ps1'))


def test_local_proxy_scrubs_python_from_path() -> None:
    text = _read('smoke_test_no_python.ps1')
    assert 'PYTHONHOME' in text
    assert 'PYTHONPATH' in text
    assert 'python.exe' in text
    # Must verify the scrub actually took, not just attempt it.
    assert 'Get-Command $name' in text


def test_local_proxy_checks_exit_code_and_json_and_vuln_report() -> None:
    text = _read('smoke_test_no_python.ps1')
    assert 'LASTEXITCODE' in text
    assert 'vulnerability_report' in text


def test_sandbox_prep_script_exists() -> None:
    assert os.path.isfile(
        os.path.join(SCRIPTS, 'prepare_sandbox_smoke_test.ps1')
    )


def test_sandbox_logon_script_checks_no_python_and_vuln_report() -> None:
    text = _read('prepare_sandbox_smoke_test.ps1')
    # The logon .bat is generated as a string inside this script; assert
    # on its content rather than requiring dist/ (gitignored, build
    # artifact) to exist at test time.
    assert 'where python' in text
    assert 'vulnerability_report' in text
    assert 'PASS' in text


@pytest.mark.parametrize('script', [
    'smoke_test_no_python.ps1', 'prepare_sandbox_smoke_test.ps1'])
def test_both_scripts_prove_that_the_ssh_library_loads(script) -> None:
    """
    A dry run never imports paramiko (#22), so --self-test has to. The words
    are checked as well as the exit code, and before the final PASS.
    """
    text = _read(script)
    assert '--self-test' in text
    assert 'Self-test passed' in text
    assert text.index('Self-test passed') < text.rindex('PASS')


def test_the_checklist_uses_the_self_test() -> None:
    with open(os.path.join(REPO_ROOT, 'docs', 'SMOKE_TEST.md'),
              'r', encoding='utf-8') as f:
        assert '--self-test' in f.read()


def _self_test(monkeypatch, capsys) -> tuple[int, str]:
    monkeypatch.setattr(sys, 'argv', ['iot-scanner', '--self-test'])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    return stopped.value.code, capsys.readouterr().out


def test_self_test_passes_and_opens_no_connection(monkeypatch, capsys) -> None:
    # conftest.py fails any test that tries to reach the network.
    code, out = _self_test(monkeypatch, capsys)
    assert code == 0
    assert 'Self-test passed' in out
    for name in ('paramiko', 'cryptography', 'bcrypt', 'nacl'):
        assert name in out


@pytest.mark.parametrize('missing', ['paramiko', 'cryptography', 'bcrypt', 'nacl'])
def test_self_test_fails_when_a_library_is_missing(
        monkeypatch, capsys, missing) -> None:
    for module in [m for m in sys.modules if m.split('.')[0] == missing]:
        monkeypatch.setitem(sys.modules, module, None)
    monkeypatch.setitem(sys.modules, missing, None)
    code, out = _self_test(monkeypatch, capsys)
    assert code == 1
    assert f'FAILED  {missing}' in out
    assert 'Self-test passed' not in out


def test_self_test_fails_when_the_vendor_names_are_missing(
        monkeypatch, capsys) -> None:
    monkeypatch.setattr(arp_table, 'vendor_for', lambda _mac: '')
    code, out = _self_test(monkeypatch, capsys)
    assert code == 1 and 'FAILED  vendor names' in out


def test_cve_banner_helper_is_loopback_only_and_ascii() -> None:
    text = _read('cve_smoke_banner.ps1')
    # Must never listen on the network: it imitates a vulnerable service.
    assert '[System.Net.IPAddress]::Loopback' in text
    assert 'IPAddress]::Any' not in text
    # The banner the checklist's expected output depends on.
    assert 'Server: Apache/2.4.49' in text
    # Stops by itself rather than listening forever.
    assert '$deadline' in text
    # Windows PowerShell 5.1 reads a BOM-less file as ANSI.
    with open(os.path.join(SCRIPTS, 'cve_smoke_banner.ps1'), 'rb') as f:
        f.read().decode('ascii')


def test_checklist_covers_cve_finding_and_unavailable_lookup() -> None:
    path = os.path.join(REPO_ROOT, 'docs', 'SMOKE_TEST.md')
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read()
    assert 'cve_smoke_banner.ps1' in text
    assert 'CVE-2021-41773' in text
    assert 'lookup unavailable' in text
    assert 'no known CVEs found' in text
    assert 'addresses checked' in text
