import json
import os
import tempfile
from pathlib import Path

_DEFAULTS = {
    "subnet": "",
    "scan_depth": "full",
    "custom_ports": "",
    # On by default: no login is attempted until the user turns this off.
    "dry_run": True,
    # On by default: a vulnerability scan that silently skips known CVEs
    # is not what a non-technical user expects. Can be switched off in
    # Settings (it sends service names/versions to nvd.nist.gov).
    "enable_cve_lookup": True,
}


def _path() -> Path:
    return Path(os.environ.get("CONFIG_PATH", "data/config.json"))


def load() -> dict:
    p = _path()
    if not p.exists():
        return dict(_DEFAULTS)
    try:
        with open(p) as f:
            data = json.load(f)
    except (ValueError, OSError):  # ValueError: bad JSON or undecodable bytes
        return dict(_DEFAULTS)
    if not isinstance(data, dict):
        return dict(_DEFAULTS)
    settings = {**_DEFAULTS, **{k: v for k, v in data.items() if k in _DEFAULTS}}
    # Only an explicit false turns dry run off; null, 0 or "false" do not.
    settings["dry_run"] = settings["dry_run"] is not False
    return settings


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
        os.replace(temporary, p)
    except BaseException:
        os.unlink(temporary)
        raise
