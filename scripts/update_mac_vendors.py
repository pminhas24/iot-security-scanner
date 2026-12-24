"""
Rebuild src/scanner/mac_vendors.txt.gz from IEEE's public listing.

Usage: python -I scripts/update_mac_vendors.py ieee-data_YYYYMMDD.tar.xz

The input is the source tarball of Debian's ieee-data package, which
redistributes the listing (IEEE asserts no copyright in it):
https://deb.debian.org/debian/pool/main/i/ieee-data/
"""

import csv
import gzip
import io
import os
import sys
import tarfile
import unicodedata

OUTPUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "src", "scanner", "mac_vendors.txt.gz")
NOT_A_MAKER = ("", "IEEE Registration Authority", "Private")


def plain(name: str) -> str:
    """ASCII only, so that a name can be printed on any console."""
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    return "".join(c for c in " ".join(text.split()) if c.isprintable())


def main(tarball: str) -> None:
    """Write the vendor file from the package's three CSV listings."""
    vendors: dict[str, str] = {}
    with tarfile.open(tarball) as archive:
        for wanted in ("oui.csv", "mam.csv", "oui36.csv"):
            member = next(m for m in archive.getmembers()
                          if m.name.endswith(f"/{wanted}"))
            text = archive.extractfile(member).read().decode("utf-8")
            for row in list(csv.reader(io.StringIO(text)))[1:]:
                if plain(row[2]) not in NOT_A_MAKER:
                    vendors[row[1].upper()] = plain(row[2])
    lines = [f"# MAC prefix, organisation. From {os.path.basename(tarball)}.\n"]
    lines += [f"{prefix}\t{name}\n" for prefix, name in sorted(vendors.items())]
    with open(OUTPUT, "wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0) as out:
        out.write("".join(lines).encode("ascii"))
    print(f"{len(vendors)} prefixes written to {OUTPUT}")


if __name__ == "__main__":
    main(sys.argv[1])
