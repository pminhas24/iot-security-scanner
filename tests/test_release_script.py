"""
Static checks on scripts/release.ps1 and the v0.1.0 release metadata (#12).

The release script drives PyInstaller for minutes and is run by hand, so
it is not executed here. What is worth pinning: it builds from the spec,
it reports a SHA-256 and writes the .sha256 file the release attaches,
and it never publishes anything itself - pushing, tagging and creating
the GitHub Release stay manual, human-run steps.
"""

import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def _read(*parts: str) -> str:
    with open(os.path.join(REPO_ROOT, *parts), 'r', encoding='utf-8') as f:
        return f.read()


def _code_lines(text: str) -> str:
    """The script with its comment-based help block and # comments removed."""
    without_help = re.sub(r'<#.*?#>', '', text, flags=re.DOTALL)
    return '\n'.join(
        line for line in without_help.splitlines()
        if not line.lstrip().startswith('#')
    )


def test_release_script_builds_from_the_spec() -> None:
    text = _read('scripts', 'release.ps1')
    assert 'iot-scanner.spec' in text
    assert '--clean' in text
    # A failed build must stop the script, not fall through to hashing a
    # stale exe left over from an earlier build.
    assert 'LASTEXITCODE' in text


def test_release_script_reports_and_writes_sha256() -> None:
    text = _read('scripts', 'release.ps1')
    assert 'Get-FileHash' in text
    assert 'SHA256' in text
    assert 'iot-scanner.exe.sha256' in text


def test_release_script_writes_sha256sum_format() -> None:
    # "<hash>  iot-scanner.exe" - two spaces, the sha256sum -c format.
    assert '"$hash  iot-scanner.exe"' in _read('scripts', 'release.ps1')


def test_release_script_deletes_old_exe_before_building() -> None:
    # Otherwise a build that fails part-way could leave the previous exe
    # in dist/ to be hashed and shipped as if it were the new one.
    code = _code_lines(_read('scripts', 'release.ps1'))
    assert 'Remove-Item $stale' in code
    assert code.index('Remove-Item $stale') < code.index('& $PyInstaller')


def test_release_script_is_pure_ascii() -> None:
    # Windows PowerShell 5.1 reads a BOM-less file as ANSI, so any
    # non-ASCII character would be mangled.
    path = os.path.join(REPO_ROOT, 'scripts', 'release.ps1')
    with open(path, 'rb') as f:
        f.read().decode('ascii')


def test_release_script_never_publishes() -> None:
    code = _code_lines(_read('scripts', 'release.ps1'))
    for forbidden in ('git push', 'git tag', 'gh release'):
        assert forbidden not in code, (
            f'release.ps1 must not run `{forbidden}` - publishing is manual'
        )


def test_version_is_0_1_0() -> None:
    assert re.search(
        r'^version\s*=\s*"0\.1\.0"\s*$', _read('pyproject.toml'), re.MULTILINE
    )


def test_release_notes_cover_required_topics() -> None:
    text = _read('docs', 'RELEASE_NOTES_v0.1.0.md')
    for required in (
        'SHA-256',
        'Get-FileHash',
        'SmartScreen',
        'More info',
        'Run anyway',
        'unsigned',
        'MAC',
        'dashboard',
    ):
        assert required in text, f'release notes missing: {required}'
