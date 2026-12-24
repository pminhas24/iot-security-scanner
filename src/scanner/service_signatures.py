"""
Service version identification from raw banner bytes.

Sibling to signatures.py, but a different axis: this maps a banner to a
(product, version) string pair for service-version lookup (e.g. CVE
matching), while signatures.py classifies device type. Pure function — no
network I/O, no dependency on how the bytes were obtained (see
tcp_probe.read_banner for that).
"""

import re

# Microsoft's port announces "OpenSSH_for_Windows_10.4". It is kept apart from
# upstream OpenSSH because its version numbers are Microsoft's own (#34).
_WINDOWS_SSH_RE = re.compile(
    r"^SSH-[\d.]+-OpenSSH_for_Windows(?:_(?P<version>[\w.\-]+))?",
    re.MULTILINE,
)
WINDOWS_OPENSSH = "OpenSSH for Windows"

_SSH_RE = re.compile(
    r"^SSH-[\d.]+-(?P<product>[A-Za-z][\w.]*?)_(?P<version>[\w.\-]+)",
    re.MULTILINE,
)
# The optional "(" is for vsftpd, whose greeting is "220 (vsFTPd 2.3.4)".
_FTP_RE = re.compile(
    r"^220[\s\-]+\(?(?P<product>[A-Za-z][\w\-]*)(?:\s+(?:server|version))*"
    r"\s+(?P<version>\d[\w.\-]*)",
    re.MULTILINE | re.IGNORECASE,
)
_HTTP_SERVER_RE = re.compile(
    r"^Server:[ \t]*(?P<product>[A-Za-z][\w\-]*)/(?P<version>[\w.\-]+)",
    re.IGNORECASE | re.MULTILINE,
)

_PATTERNS = (_SSH_RE, _FTP_RE, _HTTP_SERVER_RE)

# Software that names itself but gives no version ("SSH-2.0-dropbear",
# "Server: nginx"). Without a version it cannot be checked against CVEs, but
# knowing it is there lets the scan say so instead of staying silent.
_NAME_ONLY_PATTERNS = (
    re.compile(r"^SSH-[\d.]+-(?P<product>[A-Za-z][A-Za-z.]*)", re.MULTILINE),
    # An FTP greeting is free text, so only known names count: the first
    # word of "220 Welcome to my device" is not a product.
    re.compile(
        r"^220.*?\b(?P<product>Microsoft FTP Service|FileZilla|ProFTPD|"
        r"Pure-FTPd|vsFTPd|wu-ftpd|Serv-U|bftpd|uftpd)\b",
        re.IGNORECASE | re.MULTILINE),
    re.compile(r"^Server:[ \t]*(?P<product>[A-Za-z][\w\-]*)",
               re.IGNORECASE | re.MULTILINE),
)


def identify_service(port: int, banner: bytes) -> tuple[str, str] | None:
    """
    Parse a raw banner into a (product, version) pair.

    Args:
        port: Port the banner was read from (unused by the current pattern
            table; kept for callers/future port-specific disambiguation).
        banner: Raw bytes as read by tcp_probe.read_banner.

    Returns:
        (product, version) on a recognized pattern, else None. version is
        "" when the software gives its name only. Never raises — decoding
        is defensive against malformed bytes.
    """
    text = _banner_head(banner)
    match = _WINDOWS_SSH_RE.search(text)
    if match:
        return WINDOWS_OPENSSH, match.group("version") or ""
    for pattern in _PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group("product"), match.group("version")
    for pattern in _NAME_ONLY_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group("product"), ""
    return None


def _banner_head(banner: bytes) -> str:
    """The banner as text, without the page that follows HTTP headers: a
    page can contain any text, including another server's banner."""
    text = banner.decode("utf-8", errors="replace")
    if text.startswith("HTTP/"):
        return re.split(r"\r?\n\r?\n", text, maxsplit=1)[0]
    return text


_WINDOWS_BUILD_RE = re.compile(
    r"^(?:SSH-[\d.]+-OpenSSH_for_Windows|Server:.*(?:\(Win(?:32|64)\)|Microsoft-)"
    r"|220.*Microsoft FTP Service)",
    re.IGNORECASE | re.MULTILINE,
)


def is_windows_build(banner: bytes) -> bool:
    """True if the banner says the software runs on Windows."""
    return bool(_WINDOWS_BUILD_RE.search(_banner_head(banner)))


# Distributions that ship their own patched builds of server software.
# Canonical name -> pattern that recognises it in a banner line.
_DISTROS: tuple[tuple[str, re.Pattern], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("Ubuntu", r"\bubuntu"),
        ("Raspbian", r"\braspbian"),
        ("Debian", r"\bdebian|\bdeb\d+u\d+"),
        ("Red Hat", r"\bred hat\b|\brhel"),
        ("CentOS", r"\bcentos"),
        ("Rocky Linux", r"\brocky"),
        ("AlmaLinux", r"\balmalinux"),
        ("Fedora", r"\bfedora"),
        ("SUSE", r"\bsuse"),
        ("Amazon Linux", r"\bamazon linux|\bamzn"),
        ("Oracle Linux", r"\boracle linux"),
        ("Alpine", r"\balpine"),
        ("FreeBSD", r"\bfreebsd"),
    )
)

# Only the line that announces the software is trusted to say how it was
# packaged: the SSH identification string, the FTP greeting, or the HTTP
# Server header. A distro name elsewhere (a default web page's HTML, say)
# says nothing about the build.
_BANNER_LINE_RE = re.compile(r"^(?:SSH-|220[\s\-]|Server:)", re.IGNORECASE)


def detect_distro(banner: bytes) -> str:
    """
    Name the Linux/BSD distribution a banner says the software was
    packaged by, or "" if it does not say.

    Distributions backport security fixes without changing the upstream
    version number, so a version-based CVE match against a distro build
    ("OpenSSH_8.9p1 Ubuntu-3ubuntu0.6") is weaker evidence than the same
    match against an upstream build.

    Args:
        banner: Raw bytes as read by tcp_probe.read_banner.

    Returns:
        A distribution name such as "Ubuntu" or "Debian", else "". Never
        raises.
    """
    text = banner.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if not _BANNER_LINE_RE.match(line.strip()):
            continue
        for name, pattern in _DISTROS:
            if pattern.search(line):
                return name
    return ""
