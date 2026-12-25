"""
--self-test: does this installation have everything a scan may need?

Some libraries are only loaded when a password check meets a real SSH
server, so a broken build could pass every dry run (#22). This loads and
uses each of them. It opens no connection and attempts no login.
"""

import os
import tempfile
from typing import Callable


def _paramiko() -> None:
    import paramiko
    key = paramiko.RSAKey.generate(2048)
    paramiko.SSHClient().close()
    if not key.sign_ssh_data(b"test"):
        raise RuntimeError("could not sign")


def _cryptography() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    key.public_key().verify(key.sign(b"test"), b"test")


def _bcrypt() -> None:
    import bcrypt
    if not bcrypt.checkpw(b"test", bcrypt.hashpw(b"test", bcrypt.gensalt(4))):
        raise RuntimeError("hash did not match")


def _nacl() -> None:
    from nacl.signing import SigningKey
    key = SigningKey.generate()
    key.verify_key.verify(key.sign(b"test"))


def _certificates() -> None:
    import requests
    if not os.path.isfile(requests.certs.where()):
        raise RuntimeError("certificate file not found")


def _vendor_names() -> None:
    from scanner import arp_table
    if not arp_table.vendor_for("00:09:5B:00:00:01"):
        raise RuntimeError("a known MAC prefix has no name")


def _dashboard() -> None:
    from api.app import create_app
    from database.db_manager import DatabaseManager
    from scanner.models import DeviceScanResult
    from scanner.network_discovery import DiscoveredDevice

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = os.path.join(folder, "test.db")
        with DatabaseManager(db_path=path) as db:
            db.initialize_schema()
            db.save_scan("test", "discovery",
                         [DeviceScanResult(DiscoveredDevice("192.0.2.1"))])
        # Asks the program itself; nothing listens on a port.
        client = create_app({"db_path": path}).test_client()
        for page in ("/", "/device/192.0.2.1", "/static/app.css", "/static/app.js"):
            with client.get(page) as reply:
                if reply.status_code != 200 or not reply.get_data():
                    raise RuntimeError(f"{page} answered {reply.status_code}")


CHECKS: tuple[tuple[str, Callable[[], None]], ...] = (
    ("paramiko", _paramiko),
    ("cryptography", _cryptography),
    ("bcrypt", _bcrypt),
    ("nacl", _nacl),
    ("web certificates", _certificates),
    ("vendor names", _vendor_names),
    ("dashboard", _dashboard),
)


def run() -> bool:
    """Run every check, print one line for each, and return True if all pass."""
    print("Self-test: loading the libraries a scan needs. No connection is opened.")
    failed = 0
    for name, check in CHECKS:
        try:
            check()
            print(f"  ok      {name}")
        except KeyboardInterrupt:
            raise
        except BaseException as e:  # a crash in a Rust library is not an Exception
            failed += 1
            print(f"  FAILED  {name}: {type(e).__name__}: {e}")
    print(f"Self-test FAILED: {failed} of {len(CHECKS)} checks" if failed
          else "Self-test passed")
    return not failed
