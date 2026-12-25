"""
Map a fingerprinted (product, version) to an NVD CPE name.

Why this exists: NVD records most CVEs against a *range* of versions of
a product ("OpenSSH before 9.6"). Asking NVD about a specific CPE name
lets NVD apply those ranges for us. To ask, the product name read from a
banner ("Apache", "OpenSSH") has to be translated to NVD's vendor:product
pair ("apache:http_server", "openbsd:openssh"), and the version split the
way NVD records it: "8.9p1" is version "8.9" with update "p1".

Only products listed here get a CPE. Everything else falls back to a
keyword search, which is reported as lower confidence.

Every vendor:product below was checked against NVD's CPE dictionary
(https://services.nvd.nist.gov/rest/json/cpes/2.0). Pure functions, no
network I/O.
"""

import re
from typing import Optional

# Banner product name (lower-cased) -> (CPE vendor, CPE product).
PRODUCT_CPES: dict[str, tuple[str, str]] = {
    # SSH servers
    "openssh": ("openbsd", "openssh"),
    # NVD has no separate entry for Microsoft's port. It follows upstream's
    # numbering loosely, so its matches are reported as lower confidence
    # (see VulnerabilityChecker._mark_windows_build).
    "openssh for windows": ("openbsd", "openssh"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "libssh": ("libssh", "libssh"),
    # Web servers
    "apache": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "openresty": ("openresty", "openresty"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "mini_httpd": ("acme", "mini_httpd"),
    "thttpd": ("acme", "thttpd"),
    "boa": ("boa", "boa"),
    "goahead": ("embedthis", "goahead"),
    "goahead-webs": ("embedthis", "goahead"),
    "goahead-http": ("embedthis", "goahead"),
    "rompager": ("allegrosoft", "rompager"),
    "mongoose": ("cesanta", "mongoose"),
    "gunicorn": ("gunicorn", "gunicorn"),
    # FTP servers
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
}

# A dotted numeric version, optionally followed by an update tag:
# "8.9p1", "1.3.5e", "2.25b", "0.94.14rc21". Anything else is rejected,
# which also keeps CPE-special characters (":", "*", "?", spaces) out of
# the name we build from untrusted banner text.
_VERSION_RE = re.compile(
    r"^(?P<version>\d+(?:\.\d+)*)"
    r"(?P<update>(?:p|rc|beta|alpha|pre)\d*|[a-z])?$",
    re.IGNORECASE,
)

_CPE_PREFIX = "cpe:2.3:a:"


def split_version(version: str) -> Optional[tuple[str, str]]:
    """
    Split a banner version into NVD's (version, update) fields.

    Args:
        version: Version as read from a banner, e.g. "8.9p1".

    Returns:
        (version, update) with update "*" when there is none, e.g.
        ("8.9", "p1") or ("7.4", "*"); None if the string is not a
        version this module understands.
    """
    match = _VERSION_RE.match(version or "")
    if not match:
        return None
    update = (match.group("update") or "*").lower()
    return match.group("version"), update


def build_cpe(product: str, version: str) -> Optional[str]:
    """
    Build the CPE 2.3 name for a fingerprinted service.

    Args:
        product: Product name from the banner, e.g. "OpenSSH".
        version: Version from the banner, e.g. "8.9p1".

    Returns:
        A CPE name such as "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*",
        or None when the product is not mapped or the version cannot be
        parsed (the caller then falls back to a keyword search).
    """
    mapped = PRODUCT_CPES.get((product or "").strip().lower())
    if mapped is None:
        return None
    parts = split_version((version or "").strip())
    # A major version alone ("Apache/2") would only ever match CVEs recorded
    # against exactly "2", and come back looking clean.
    if parts is None or "." not in parts[0]:
        return None
    vendor, cpe_product = mapped
    cpe_version, update = parts
    return (
        f"{_CPE_PREFIX}{vendor}:{cpe_product}:{cpe_version}:{update}"
        f":*:*:*:*:*:*"
    )


def cpe_vendor_product(cpe: str) -> Optional[tuple[str, str]]:
    """
    Return the (vendor, product) of a CPE 2.3 name, or None if malformed.
    """
    fields = (cpe or "").split(":")
    if len(fields) < 5 or fields[0] != "cpe" or fields[1] != "2.3":
        return None
    return fields[3], fields[4]
