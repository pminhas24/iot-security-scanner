"""
Service version identification from raw banner bytes.

Sibling to signatures.py, but a different axis: this maps a banner to a
(product, version) string pair for service-version lookup (e.g. CVE
matching), while signatures.py classifies device type. Pure function — no
network I/O, no dependency on how the bytes were obtained (see
tcp_probe.read_banner for that).
"""

import re

_SSH_RE = re.compile(
    r"SSH-[\d.]+-(?P<product>[A-Za-z][\w.]*?)_(?P<version>[\w.\-]+)"
)
# The optional "(" is for vsftpd, whose greeting is "220 (vsFTPd 2.3.4)".
_FTP_RE = re.compile(
    r"^220[\s\-]+\(?(?P<product>[A-Za-z][\w\-]*)\s+(?P<version>\d[\w.\-]*)",
    re.MULTILINE,
)
_HTTP_SERVER_RE = re.compile(
    r"Server:\s*(?P<product>[A-Za-z][\w\-]*)/(?P<version>[\w.\-]+)",
    re.IGNORECASE,
)

_PATTERNS = (_SSH_RE, _FTP_RE, _HTTP_SERVER_RE)


def identify_service(port: int, banner: bytes) -> tuple[str, str] | None:
    """
    Parse a raw banner into a (product, version) pair.

    Args:
        port: Port the banner was read from (unused by the current pattern
            table; kept for callers/future port-specific disambiguation).
        banner: Raw bytes as read by tcp_probe.read_banner.

    Returns:
        (product, version) on a recognized pattern, else None. Never raises
        — decoding is defensive against malformed bytes.
    """
    text = banner.decode("utf-8", errors="replace")
    for pattern in _PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group("product"), match.group("version")
    return None
