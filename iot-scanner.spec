# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller one-file spec for the scan-only standalone build (#4).

Scope: discovery, port scanning, fingerprinting, vulnerability checking
(--vuln-check, including the paramiko-based checks), SQLite save, and
JSON output -- everything cli.py can do except `--web` and
`--db-type postgresql`, which this build does not support (see excludes
below). Build with:

    venv/Scripts/pyinstaller.exe iot-scanner.spec

Output: dist/iot-scanner.exe (one file, no external Python/nmap/Npcap
needed on the target machine).
"""

import os

SPECPATH = os.path.dirname(os.path.abspath(SPEC))
SRC = os.path.join(SPECPATH, 'src')

# scanner/__init__.py resolves VulnerabilityChecker/DeviceFingerprinter
# lazily (#3), and cli.py imports both of them, plus api.app and
# psycopg2, only inside function bodies gated by flags (--fingerprint,
# --vuln-check, --web, --db-type postgresql). PyInstaller's static
# bytecode analysis follows imports inside function bodies exactly the
# same as top-level ones, so it will happily try to pull in Flask/
# psycopg2 unless told not to -- hence the explicit excludes below
# rather than relying on "it's conditional so it won't be found".
HEAVY_SCAN_ONLY_IMPORTS = [
    # vulnerability_checker.py's dependency chain -- needed so
    # --vuln-check works standalone.
    'paramiko',
    'cryptography',
    'bcrypt',
    'nacl',
]

WEB_AND_POSTGRES_EXCLUDES = [
    # Web dashboard (Flask + the api package) -- out of scope for this
    # build; cli.py's --web already degrades to a "not available"
    # message on ImportError, which a genuine ModuleNotFoundError from
    # an excluded package satisfies.
    'flask',
    'api',
    # PostgreSQL backend -- CLAUDE.md marks it broken; SQLite (the
    # default db_type) is the only supported backend for this build.
    'psycopg2',
]

a = Analysis(
    [os.path.join(SRC, 'cli.py')],
    pathex=[SRC],
    binaries=[],
    # Vendor names for MAC addresses (scanner/arp_table.py).
    datas=[(os.path.join(SRC, 'scanner', 'mac_vendors.txt.gz'), 'scanner')],
    hiddenimports=HEAVY_SCAN_ONLY_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=WEB_AND_POSTGRES_EXCLUDES,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='iot-scanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
