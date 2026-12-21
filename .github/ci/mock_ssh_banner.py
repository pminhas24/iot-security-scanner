"""
Tiny TCP server for checking the built exe in CI: every connection gets an
OpenSSH 8.9p1 banner, then is closed. It stands in for a device on the
network, so the exe's fingerprinting has something to read without
scanning anything real. Not part of the scanner; CI only.
"""

import socket
import sys

BANNER = b"SSH-2.0-OpenSSH_8.9p1\r\n"


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8022
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", port))
    server.listen(16)
    print(f"mock SSH banner listening on 127.0.0.1:{port}", flush=True)
    while True:
        conn, _ = server.accept()
        try:
            conn.sendall(BANNER)
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()
