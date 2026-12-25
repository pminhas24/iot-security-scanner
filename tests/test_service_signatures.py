"""
Tests for service_signatures.identify_service — parsing raw banner bytes
into a (product, version) pair.

Pure function: static byte fixtures only, no network, no mocking. Distinct
from signatures.py, which classifies device type rather than service
version.
"""

import os
import sys
import types

REPO_ROOT = os.path.join(os.path.dirname(__file__), '..')
SRC = os.path.join(REPO_ROOT, 'src')

# Register a lightweight 'scanner' package stub before importing
# service_signatures so we skip scanner/__init__.py, which eagerly imports
# vulnerability_checker (paramiko/requests) that this pure module does not
# need.
if 'scanner' not in sys.modules:
    _pkg = types.ModuleType('scanner')
    _pkg.__path__ = [os.path.join(SRC, 'scanner')]
    sys.modules['scanner'] = _pkg

from scanner.service_signatures import identify_service  # noqa: E402


def test_identifies_ssh_banner() -> None:
    assert identify_service(22, b"SSH-2.0-OpenSSH_8.9p1\r\n") == ("OpenSSH", "8.9p1")


def test_identifies_ftp_banner() -> None:
    assert identify_service(21, b"220 ProFTPD 1.3.5 Server\r\n") == ("ProFTPD", "1.3.5")


def test_identifies_hyphenated_ftp_product_name() -> None:
    assert identify_service(21, b"220 Pure-FTPd 1.0.36 Server\r\n") == ("Pure-FTPd", "1.0.36")


def test_identifies_generic_http_server_header() -> None:
    banner = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n"
    assert identify_service(80, banner) == ("nginx", "1.18.0")


def test_unmatched_banner_returns_none() -> None:
    assert identify_service(80, b"garbage data with no known pattern") is None


def test_empty_banner_returns_none() -> None:
    assert identify_service(80, b"") is None


def test_malformed_bytes_do_not_raise() -> None:
    assert identify_service(22, b"\xff\xfe\x00\x9f garbage") is None


def test_identifies_the_real_vsftpd_greeting() -> None:
    # vsftpd wraps its name in parentheses: "220 (vsFTPd 2.3.4)" (#29).
    assert identify_service(21, b"220 (vsFTPd 2.3.4)\r\n") == ("vsFTPd", "2.3.4")
    assert identify_service(21, b"220 (vsFTPd 3.0.3)\r\n") == ("vsFTPd", "3.0.3")


def test_ftp_greeting_without_a_version_is_still_not_identified() -> None:
    assert identify_service(21, b"220 (Welcome to my FTP server)\r\n") is None
    # A known name without a version is reported, with no version (#34).
    assert identify_service(21, b"220 Microsoft FTP Service\r\n") == (
        "Microsoft FTP Service", "")


# ---------------------------------------------------------------------------
# Distro-packaged builds (#28)
#
# Linux distributions fix security bugs without changing the upstream
# version number, so "OpenSSH 8.9p1" on Ubuntu may already be patched for
# CVEs that NVD lists against 8.9p1. The banner usually says so.
# ---------------------------------------------------------------------------

from scanner.service_signatures import detect_distro  # noqa: E402

import pytest  # noqa: E402


@pytest.mark.parametrize("banner, expected", [
    (b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", "Ubuntu"),
    (b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n", "Debian"),
    (b"SSH-2.0-OpenSSH_7.4p1 Raspbian-10+deb9u7\r\n", "Raspbian"),
    (b"SSH-2.0-OpenSSH_9.1 FreeBSD-20221019\r\n", "FreeBSD"),
    (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n", "Ubuntu"),
    (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.6 (CentOS) OpenSSL/1.0.2k\r\n\r\n",
     "CentOS"),
    (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.37 (Red Hat Enterprise Linux)\r\n\r\n",
     "Red Hat"),
    (b"HTTP/1.1 200 OK\r\nserver: nginx/1.18.0 (Ubuntu)\r\n\r\n", "Ubuntu"),
    (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Debian)\r\n\r\n", "Debian"),
])
def test_detects_distro_packaged_builds(banner, expected):
    assert detect_distro(banner) == expected


@pytest.mark.parametrize("banner", [
    b"SSH-2.0-OpenSSH_7.4\r\n",
    b"SSH-2.0-dropbear_2019.78\r\n",
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.35\r\n\r\n",
    b"220 (vsFTPd 2.3.4)\r\n",
    b"",
    b"\xff\xfe\x00garbage",
])
def test_plain_upstream_banners_have_no_distro(banner):
    assert detect_distro(banner) == ""


def test_distro_named_only_in_a_page_body_is_ignored():
    # Ubuntu's default page mentions Ubuntu; that says nothing about how
    # the server software was packaged. Only the banner line counts.
    banner = (
        b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n"
        b"<html><title>Apache2 Ubuntu Default Page: It works</title>"
    )
    assert detect_distro(banner) == ""
