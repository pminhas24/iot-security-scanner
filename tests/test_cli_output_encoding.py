"""
Regression test for #4's smoke-test finding: _print_results crashed the
frozen exe with UnicodeEncodeError before it could write JSON output.

Root cause: _print_results uses U+2500 (BOX DRAWINGS LIGHT HORIZONTAL,
'-') as a section divider. That's fine on a UTF-8 stream, but the
target audience for the standalone exe is "double-click on Windows,
no Python installed" -- Windows' console defaults to a legacy codepage
(cp1252 observed on this dev machine, via both venv Python and the
built exe) that cannot encode it, and _print_results runs BEFORE
_save_json, so the crash meant no JSON was ever written either.

This isn't a PyInstaller artifact -- it reproduces with plain
`python -c` piped through a cp1252-encoded stream -- so the fix
belongs in cli.py's output formatting, not the spec file.
"""

import io
import os
import sys

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.abspath(os.path.join(REPO_ROOT, 'src'))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from scanner.models import DeviceScanResult, DiscoveredDevice  # noqa: E402
from cli import _print_results  # noqa: E402


def _make_result() -> DeviceScanResult:
    device = DiscoveredDevice(ip_address='127.0.0.1', state='up')
    return DeviceScanResult(device=device)


def test_print_results_does_not_use_non_cp1252_characters(capsys) -> None:
    """No output character should be outside cp1252's range.

    A direct stand-in for "encodes cleanly on the legacy Windows
    console codepage" without needing to fake a whole text stream.
    """
    _print_results([_make_result()])
    captured = capsys.readouterr()
    captured.out.encode('cp1252')  # raises UnicodeEncodeError if regressed


def test_print_results_writes_to_a_cp1252_stream() -> None:
    """End-to-end: printing through a real cp1252-encoded stream must
    not raise, matching what a default Windows console gives the exe.
    """
    buffer = io.TextIOWrapper(
        io.BytesIO(), encoding='cp1252', errors='strict'
    )
    old_stdout = sys.stdout
    sys.stdout = buffer
    try:
        _print_results([_make_result()])
        buffer.flush()
    finally:
        sys.stdout = old_stdout
