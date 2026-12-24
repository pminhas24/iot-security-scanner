"""
Tests for the PyInstaller build spec (#4).

The spec file is a Python script executed by PyInstaller itself (not
imported as a module), so it can't be asserted against via `import`.
These tests read it as text and check the properties the acceptance
criteria actually care about: one-file mode, the right entry point,
the heavy scan-only deps present as explicit hidden imports, and the
web/Postgres path explicitly excluded (belt-and-braces, since
PyInstaller's static analysis follows function-level imports too, per
cli.py's `from api.app import ...` / `import psycopg2` inside branches
that are only reachable with flags this build doesn't support).

These are static checks on the spec text, not a build execution --
actually invoking PyInstaller takes minutes and produces a
multi-hundred-MB artifact, which is exercised manually / in the
packaging doc's build command, not on every `pytest tests/` run.
"""

import os

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SPEC_PATH = os.path.abspath(os.path.join(REPO_ROOT, 'iot-scanner.spec'))


def _spec_text() -> str:
    with open(SPEC_PATH, 'r', encoding='utf-8') as f:
        return f.read()


def test_spec_file_exists() -> None:
    assert os.path.isfile(SPEC_PATH), (
        f'expected a PyInstaller spec at {SPEC_PATH}'
    )


def test_spec_targets_one_file_mode() -> None:
    text = _spec_text()
    # One-file mode: a single EXE() built directly from a.zipfiles/binaries
    # (no separate COLLECT() step, which is one-folder/"onedir" mode).
    assert 'EXE(' in text
    assert 'COLLECT(' not in text


def test_spec_entry_point_is_cli() -> None:
    text = _spec_text()
    assert 'cli.py' in text


def test_spec_includes_scan_only_and_vuln_check_hidden_imports() -> None:
    text = _spec_text()
    required = ['paramiko', 'cryptography', 'bcrypt', 'nacl']
    for dep in required:
        assert dep in text, (
            f'expected {dep!r} among hiddenimports so --vuln-check works '
            f'standalone'
        )


def test_spec_excludes_web_and_postgres() -> None:
    text = _spec_text()
    excluded = ['flask', 'api', 'psycopg2']
    for mod in excluded:
        assert mod in text, (
            f'expected {mod!r} to be explicitly excluded (PyInstaller '
            f'follows function-level imports, e.g. cli.py\'s `--web` and '
            f'`--db-type postgresql` branches, so this must be explicit '
            f'rather than relying on it never being found)'
        )


def test_spec_bundles_the_vendor_names() -> None:
    # Without the data file the exe shows no vendor for any device (#38).
    assert 'mac_vendors.txt.gz' in _spec_text()


def test_vendor_names_are_installed_with_the_package() -> None:
    import tomllib
    with open(os.path.join(REPO_ROOT, 'pyproject.toml'), 'rb') as f:
        data = tomllib.load(f)['tool']['setuptools']['package-data']
    assert '*.gz' in data['scanner']
