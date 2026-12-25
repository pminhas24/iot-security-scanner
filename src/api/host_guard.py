"""
Which Host headers the dashboard answers to (#48).

A website can point its own hostname at 127.0.0.1 (DNS rebinding), and the
browser then lets that site's pages read the dashboard. The Host header
still says the site's name, so names nobody configured are refused.
"""

import ipaddress
import os
from urllib.parse import urlsplit

LOOPBACK = ("localhost", "127.0.0.1", "::1")
EVERY_ADDRESS = ("0.0.0.0", "::")


def _split(host: str) -> tuple[str, int | None]:
    """(name, port) of a Host header value; ("", None) if it is malformed."""
    if any(c in host for c in "/?#@\\") or any(c.isspace() for c in host):
        return "", None
    try:
        parts = urlsplit(f"//{host}")
        return parts.hostname or "", parts.port
    except ValueError:
        return "", None


def _is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def is_allowed(host: str, web_host: str, own_port: int, https: bool) -> bool:
    """
    True if a request with this Host header may be answered.

    Args:
        host: The Host header.
        web_host: Address the dashboard was told to listen on.
        own_port: Port the request arrived on.
        https: Whether it arrived over HTTPS (sets the default port).

    SCANNER_ALLOWED_HOSTS adds entries, separated by commas: "name" for any
    port or "name:port", for use behind a proxy or a forwarded port.
    """
    name, port = _split(host)
    if not name:
        return False
    port = port or (443 if https else 80)
    for entry in os.environ.get("SCANNER_ALLOWED_HOSTS", "").split(","):
        extra_name, extra_port = _split(entry.strip())
        if extra_name == name and extra_port in (None, port):
            return True
    if port != own_port:
        return False
    if name in LOOPBACK or name == web_host.strip("[]").lower():
        return True
    # Opened to the network: allow this computer's addresses, whatever they
    # are. Rebinding needs a name, so an address is safe to accept.
    return web_host in EVERY_ADDRESS and _is_address(name)
