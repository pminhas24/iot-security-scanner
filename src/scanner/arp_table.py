"""
The operating system's neighbour (ARP) table, and who made each device.

A TCP probe misses a device whose probed ports are all closed: Windows only
reports the refusal after the probe has timed out. But trying to connect
makes the system resolve the address to a MAC address first, and only a
device that is there answers that (the system may remember one that has just
left for a short while). Reading the table after a sweep
finds those devices without administrator rights or extra traffic (#38, D1).

Reading is best effort: a table that cannot be read is an empty one, and
never stops a scan. Only devices on the same local network appear in it.
"""

import gzip
import ipaddress
import logging
import ntpath
import os
import re
import subprocess
import sys
from functools import lru_cache
from typing import Optional

logger = logging.getLogger(__name__)

_PROC_NET_ARP = "/proc/net/arp"
_ARP_TIMEOUT = 10  # seconds
_ATF_COM = 0x2     # Linux: the address has been resolved
_ATF_PERM = 0x4    # Linux: typed in by someone, so no proof of anything

# IEEE's public list of MAC prefixes, one "PREFIX<tab>Organisation" per line.
VENDOR_FILE = os.path.join(os.path.dirname(__file__), "mac_vendors.txt.gz")
_PREFIX_LENGTHS = (9, 7, 6)  # hex digits, most specific first

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([-:][0-9a-fA-F]{2}){5}$")


def read_neighbours() -> dict[str, str]:
    """
    Read this computer's neighbour table.

    Returns:
        IPv4 address -> MAC address ("00:09:5B:AA:BB:CC") for every resolved
        neighbour; {} when the table is empty or cannot be read.
    """
    try:
        if sys.platform == "win32":
            # Full path, so that a stray arp.exe is never run instead.
            arp = ntpath.join(
                os.environ.get("SystemRoot", r"C:\Windows"), "System32", "arp.exe")
            done = subprocess.run(
                [arp, "-a"], capture_output=True, timeout=_ARP_TIMEOUT,
                stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return parse_arp_a(done.stdout.decode("ascii", errors="replace"))
        with open(_PROC_NET_ARP, encoding="ascii", errors="replace") as f:
            return parse_proc_net_arp(f.read())
    except (OSError, subprocess.SubprocessError) as e:
        logger.debug(f"Could not read the ARP table: {e}")
        return {}


def parse_arp_a(text: str) -> dict[str, str]:
    """Parse Windows `arp -a`, by shape only: its words are translated."""
    rows = (line.split() for line in text.splitlines())
    return _neighbours((r[0], r[1]) for r in rows if len(r) >= 2)


def parse_proc_net_arp(text: str) -> dict[str, str]:
    """Parse Linux's /proc/net/arp, skipping unresolved entries."""
    pairs = []
    for row in (line.split() for line in text.splitlines()):
        try:
            flags = int(row[2], 16) if len(row) >= 4 else 0
            if flags & _ATF_COM and not flags & _ATF_PERM:
                pairs.append((row[0], row[3]))
        except ValueError:
            continue  # the header line
    return _neighbours(pairs)


def _neighbours(pairs) -> dict[str, str]:
    """Keep the pairs that are a real device's IPv4 and MAC address."""
    found: dict[str, str] = {}
    for ip, mac in pairs:
        normal = _normalise(mac)
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        # An odd first byte marks a broadcast or multicast address.
        if (normal is None or normal == "00:00:00:00:00:00"
                or int(normal[:2], 16) & 1 or address.is_multicast):
            continue
        found[str(address)] = normal
    return found


def _normalise(mac: str) -> Optional[str]:
    return mac.replace("-", ":").upper() if _MAC_RE.match(mac or "") else None


def vendor_for(mac: str) -> str:
    """
    Name the maker of a device from its MAC address, or "".

    "" also covers addresses made up by software: phones and laptops use a
    random one per network, and some virtual machines invent theirs.
    """
    normal = _normalise(mac)
    if normal is None or int(normal[:2], 16) & 2:
        return ""
    digits = normal.replace(":", "")
    vendors = _vendors()
    return next((vendors[digits[:n]] for n in _PREFIX_LENGTHS
                 if digits[:n] in vendors), "")


@lru_cache(maxsize=1)
def _vendors() -> dict[str, str]:
    try:
        with gzip.open(VENDOR_FILE, "rt", encoding="utf-8") as f:
            rows = (line.rstrip("\n").split("\t") for line in f
                    if not line.startswith("#"))
            return {row[0]: row[1] for row in rows if len(row) == 2}
    except (OSError, EOFError, UnicodeDecodeError) as e:
        logger.warning(f"Vendor names are unavailable: {e}")
        return {}
