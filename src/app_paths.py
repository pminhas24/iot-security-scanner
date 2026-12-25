"""
Where results and settings are kept.

The standalone program uses %LOCALAPPDATA%\\IoTScanner, so nothing is written
next to the exe, which is often in the Downloads folder. Runs from source and
in Docker use the current folder or the paths they are given.
"""

import os
import sys
import tempfile
from pathlib import Path

from file_lock import FileLock


def _own_folder() -> Path | None:
    if not getattr(sys, "frozen", False):
        return None
    base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    return Path(base) / "IoTScanner"


def settings_file() -> Path:
    """The settings, unless CONFIG_PATH names another file."""
    if os.environ.get("CONFIG_PATH"):
        return Path(os.environ["CONFIG_PATH"])
    return (_own_folder() or Path("data")) / "config.json"


def database_file() -> Path:
    """The default database."""
    return (_own_folder() or Path()) / "iot_scanner.db"


def _lock_folder() -> Path:
    return Path(tempfile.gettempdir())


def password_lock() -> FileLock:
    """
    Held by every scan of this user that tests passwords, whichever program
    and database it uses. Two at once would each make the allowed number of
    attempts on the same device.
    """
    user = f"-{os.getuid()}" if hasattr(os, "getuid") else ""
    return FileLock(_lock_folder() / f"iot-scanner{user}.password-lock")
