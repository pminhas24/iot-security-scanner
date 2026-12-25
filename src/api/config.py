import copy
import json
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, TypeVar

import app_paths
from api.network_range import allowed_range
from file_lock import FileLock

T = TypeVar("T")

RETRY_SECONDS = 2.0

_DEFAULTS = {
    "subnet": "",
    "scan_depth": "full",
    "custom_ports": "",
    # Off by default: no login is attempted until the user turns this on.
    # Replaces "dry_run", which is ignored: v0.1.0 saved it as false without
    # being asked, so it does not say that passwords may be tried.
    "try_passwords": False,
    # On by default: a vulnerability scan that silently skips known CVEs
    # is not what a non-technical user expects. Can be switched off in
    # Settings (it sends service names/versions to nvd.nist.gov).
    "enable_cve_lookup": True,
    # Ranges the user said they own or may scan. Not part of the form.
    "confirmed_ranges": [],
}


def _path() -> Path:
    return app_paths.settings_file()


class Unreadable(Exception):
    """The settings cannot be read just now; they may be fine."""


class Damaged(Exception):
    """The settings file does not contain settings."""


def _retry(action: Callable[[], T]) -> T:
    """Windows refuses to open or replace a file while the other happens."""
    deadline = time.monotonic() + RETRY_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _read_text() -> str:
    return _path().read_text()


def read() -> dict:
    """
    The saved settings, or the defaults if none were saved yet.

    Raises:
        Unreadable, Damaged: Saving now would lose the user's settings.
    """
    try:
        data = json.loads(_retry(_read_text))
    except FileNotFoundError:
        return copy.deepcopy(_DEFAULTS)
    except ValueError as e:  # bad JSON or undecodable bytes
        raise Damaged(f"{_path()} is damaged: {e}")
    except OSError as e:
        raise Unreadable(f"{_path()} could not be read: {e}")
    if not isinstance(data, dict):
        raise Damaged(f"{_path()} is damaged")
    settings = {**_DEFAULTS, **{k: v for k, v in data.items() if k in _DEFAULTS}}
    # Only an explicit true counts; 1 or "true" do not.
    for name in ("try_passwords", "enable_cve_lookup"):
        settings[name] = settings[name] is True
    # Under dry_run the question before a scan did not say that anything is
    # sent to NVD, so it is asked again.
    ranges = [] if "dry_run" in data else settings["confirmed_ranges"]
    settings["confirmed_ranges"] = (
        [r for r in ranges if isinstance(r, str)] if isinstance(ranges, list) else [])
    try:
        settings["subnet"] = settings["subnet"] and allowed_range(settings["subnet"])
    except ValueError:
        pass  # refused, with the reason, when a scan is started
    return settings


def load() -> dict:
    """The saved settings, or the (safe) defaults if they cannot be read."""
    try:
        return read()
    except (Unreadable, Damaged):
        return copy.deepcopy(_DEFAULTS)


@contextmanager
def _exclusive() -> Iterator[None]:
    """Nobody else changes the settings between reading and saving them."""
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = FileLock(path.with_name(path.name + ".lock"))
    if not lock.acquire(wait=5):
        raise Unreadable("the settings are in use")
    try:
        yield
    finally:
        lock.release()


def confirm_range(network_range: str) -> None:
    """Remember that the user owns this range or may scan it."""
    with _exclusive():
        settings = read()
        if network_range not in settings["confirmed_ranges"]:
            settings["confirmed_ranges"].append(network_range)
            save(settings)


def save_form(form: dict) -> None:
    """Save what the user entered. It cannot confirm a range."""
    with _exclusive():
        try:
            confirmed = read()["confirmed_ranges"]
        except Damaged:
            confirmed = []
            path = _path()
            copy_to, number = path.with_name(path.name + ".damaged"), 1
            while copy_to.exists():
                number += 1
                copy_to = path.with_name(f"{path.name}.damaged-{number}")
            shutil.copyfile(path, copy_to)
        save({**form, "confirmed_ranges": confirmed})


def save(settings: dict) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: v for k, v in settings.items() if k in _DEFAULTS}
    # Written next to the old file and swapped in, so that a save that fails
    # half-way (a full disk) leaves the old settings as they were.
    handle, temporary = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
    try:
        with os.fdopen(handle, "w") as f:
            json.dump(clean, f, indent=2)
        _retry(lambda: os.replace(temporary, p))
    except BaseException:
        os.unlink(temporary)
        raise
