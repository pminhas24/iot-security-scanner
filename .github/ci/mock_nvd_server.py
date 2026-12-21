"""
Offline stand-in for the NVD API, for checking the built exe in CI.

The standalone exe can only be shown to report CVEs end to end if its
real HTTPS request to services.nvd.nist.gov gets an answer. CI must never
call the live NVD API, so the workflow points that host name at
127.0.0.1 (hosts file) and runs this server there instead:

  - It makes a throwaway CA and a certificate for services.nvd.nist.gov,
    and writes the CA to --ca-out. The workflow sets REQUESTS_CA_BUNDLE to
    that file for the exe run only, so the exe's TLS check passes.
  - It answers every request with the canned NVD 2.0 response in
    --response (a hand-written fixture, not live data).
  - It appends each request line to --log, so the workflow can prove the
    exe really asked.

Because the host name resolves to 127.0.0.1, a request that somehow
skipped this server would fail rather than reach the real NVD.

Not part of the scanner; CI only.
"""

import argparse
import datetime
import http.server
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOST = "services.nvd.nist.gov"


def _make_certs(ca_out: Path, workdir: Path) -> tuple[Path, Path]:
    """Write a throwaway CA to ca_out; return (server cert, server key)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CI mock NVD CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_out.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path = workdir / "server.pem"
    key_path = workdir / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--response", type=Path, required=True)
    parser.add_argument("--ca-out", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()

    body = args.response.read_bytes()
    log_path = args.log

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            with log_path.open("a", encoding="utf-8") as log:
                log.write(f"{self.command} {self.path}\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    workdir = Path(tempfile.mkdtemp(prefix="mock-nvd-"))
    cert_path, key_path = _make_certs(args.ca_out, workdir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    server = http.server.HTTPServer(("127.0.0.1", args.port), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"mock NVD listening on https://{HOST}:{args.port} (127.0.0.1)", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
