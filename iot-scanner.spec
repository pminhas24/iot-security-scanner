# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller one-file spec for the standalone build (#4).

Scope: the dashboard, which opens when the exe is started without
arguments, and everything cli.py can do except `--db-type postgresql`
(see excludes below). Build with:

    venv/Scripts/pyinstaller.exe iot-scanner.spec

Output: dist/iot-scanner.exe (one file, no external Python/nmap/Npcap
needed on the target machine).
"""

import os

from PyInstaller.utils.hooks import copy_metadata

SPECPATH = os.path.dirname(os.path.abspath(SPEC))
SRC = os.path.join(SPECPATH, 'src')

# scanner/__init__.py resolves VulnerabilityChecker/DeviceFingerprinter
# lazily (#3), and cli.py imports both of them, plus api.app and
# psycopg2, only inside function bodies gated by flags (--fingerprint,
# --vuln-check, --web, --db-type postgresql). PyInstaller's static
# bytecode analysis follows imports inside function bodies exactly the
# same as top-level ones, so it finds the dashboard by itself, and will
# happily pull in psycopg2 too unless told not to.
HEAVY_SCAN_ONLY_IMPORTS = [
    # vulnerability_checker.py's dependency chain -- needed so
    # --vuln-check works standalone.
    'paramiko',
    'cryptography',
    'bcrypt',
    'nacl',
]

FRONTEND = os.path.join(SRC, 'frontend')

EXCLUDES = [
    # PostgreSQL backend -- CLAUDE.md marks it broken; SQLite (the
    # default db_type) is the only supported backend for this build.
    'psycopg2',
]

a = Analysis(
    [os.path.join(SRC, 'cli.py')],
    pathex=[SRC],
    binaries=[],
    # Vendor names for MAC addresses (scanner/arp_table.py).
    datas=[
        (os.path.join(SRC, 'scanner', 'mac_vendors.txt.gz'), 'scanner'),
        # Where api/app.py looks for them, next to the api package.
        (os.path.join(FRONTEND, 'templates'), 'frontend/templates'),
        (os.path.join(FRONTEND, 'static'), 'frontend/static'),
        # The web server asks for its own version when it starts.
        *copy_metadata('werkzeug'), *copy_metadata('flask'),
    ],
    hiddenimports=HEAVY_SCAN_ONLY_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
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
