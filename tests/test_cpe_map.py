"""
Mapping fingerprinted products to NVD CPE names (#28).

The CVE lookup used to search NVD by keyword and keep only CVEs naming
the exact version string, which misses every CVE recorded as a version
range - most of them. Asking NVD by CPE name lets NVD apply its own
version ranges, but needs the banner's product name turned into NVD's
vendor:product, and its version split the way NVD records it
("8.9p1" is version 8.9, update p1).

Every vendor:product below was checked against NVD's CPE dictionary.
"""

import pytest

from scanner.cpe_map import build_cpe, cpe_vendor_product, split_version


@pytest.mark.parametrize("product, version, expected", [
    # The services the task names, as the fingerprinter reports them.
    ("OpenSSH", "7.4", "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*"),
    ("OpenSSH", "8.9p1", "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"),
    ("Apache", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
    ("nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"),
    ("lighttpd", "1.4.35", "cpe:2.3:a:lighttpd:lighttpd:1.4.35:*:*:*:*:*:*:*"),
    ("vsFTPd", "2.3.4", "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"),
    ("dropbear", "2019.78",
     "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78:*:*:*:*:*:*:*"),
    # Others the banner patterns can produce.
    ("ProFTPD", "1.3.5e", "cpe:2.3:a:proftpd:proftpd:1.3.5:e:*:*:*:*:*:*"),
    ("Pure-FTPd", "1.0.36", "cpe:2.3:a:pureftpd:pure-ftpd:1.0.36:*:*:*:*:*:*:*"),
    ("Microsoft-IIS", "10.0",
     "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"),
    ("mini_httpd", "1.19", "cpe:2.3:a:acme:mini_httpd:1.19:*:*:*:*:*:*:*"),
    ("thttpd", "2.25b", "cpe:2.3:a:acme:thttpd:2.25:b:*:*:*:*:*:*"),
    ("Boa", "0.94.14rc21", "cpe:2.3:a:boa:boa:0.94.14:rc21:*:*:*:*:*:*"),
    ("GoAhead-Webs", "2.5.0", "cpe:2.3:a:embedthis:goahead:2.5.0:*:*:*:*:*:*:*"),
    ("RomPager", "4.07", "cpe:2.3:a:allegrosoft:rompager:4.07:*:*:*:*:*:*:*"),
    ("libssh", "0.9.6", "cpe:2.3:a:libssh:libssh:0.9.6:*:*:*:*:*:*:*"),
    ("Mongoose", "6.18", "cpe:2.3:a:cesanta:mongoose:6.18:*:*:*:*:*:*:*"),
    ("openresty", "1.19.9.1",
     "cpe:2.3:a:openresty:openresty:1.19.9.1:*:*:*:*:*:*:*"),
    ("gunicorn", "20.0.4", "cpe:2.3:a:gunicorn:gunicorn:20.0.4:*:*:*:*:*:*:*"),
])
def test_known_products_map_to_a_cpe(product, version, expected):
    assert build_cpe(product, version) == expected


def test_product_names_are_matched_case_insensitively():
    assert build_cpe("openssh", "7.4") == build_cpe("OpenSSH", "7.4")
    assert build_cpe("NGINX", "1.18.0") == build_cpe("nginx", "1.18.0")


@pytest.mark.parametrize("product, version", [
    ("SomeUnknownServer", "1.0"),      # not in the mapping
    ("Apache-Coyote", "1.1"),          # Tomcat's connector, not Apache httpd
    ("OpenSSH", "for_Windows_8.1"),    # a version we cannot parse
    ("OpenSSH", ""),
    ("", "7.4"),
])
def test_unmapped_or_unparseable_services_have_no_cpe(product, version):
    assert build_cpe(product, version) is None


@pytest.mark.parametrize("version, expected", [
    ("7.4", ("7.4", "*")),
    ("8.9p1", ("8.9", "p1")),
    ("1.3.5e", ("1.3.5", "e")),
    ("2.25b", ("2.25", "b")),
    ("0.94.14rc21", ("0.94.14", "rc21")),
    ("2019.78", ("2019.78", "*")),
    ("1.19.9.1", ("1.19.9.1", "*")),
    ("9.6P1", ("9.6", "p1")),
])
def test_split_version(version, expected):
    assert split_version(version) == expected


@pytest.mark.parametrize("version", ["", "for_Windows_8.1", "v1", "1.0-beta-x", "abc"])
def test_split_version_rejects_what_it_cannot_parse(version):
    assert split_version(version) is None


def test_built_cpe_never_contains_characters_that_break_a_cpe_name():
    # A hostile banner must not be able to inject CPE fields or wildcards.
    for bad in ("1.0:*:evil", "1.0 2.0", "1.0*", "1.0?"):
        assert build_cpe("nginx", bad) is None


def test_cpe_vendor_product():
    assert cpe_vendor_product(
        "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
    ) == ("openbsd", "openssh")
    assert cpe_vendor_product("not-a-cpe") is None
