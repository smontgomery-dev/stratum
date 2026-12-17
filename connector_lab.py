"""Generate disposable, short-lived mutual TLS credentials for an isolated lab."""

import argparse
import os
import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate(folder: Path, host: str, count: int = 1):
    if (
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host)
        or not 1 <= count <= 128
    ):
        raise ValueError("Supply a DNS name and 1 to 128 connectors.")
    folder.mkdir(mode=0o700, exist_ok=False)
    start = datetime.now(UTC) - timedelta(minutes=1)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Stratum temporary lab CA")]
    )

    def builder(name, key, ca=False):
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=7))
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=0 if ca else None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, ca, ca, False, False),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )

    pem = serialization.Encoding.PEM
    ca = builder(issuer, ca_key, True).sign(ca_key, hashes.SHA256())
    for i in range(count + 1):
        label = "hub" if i == 0 else "site" if i == 1 else f"site-{i}"
        path = folder / label
        path.mkdir(mode=0o700)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        purpose = (
            ExtendedKeyUsageOID.CLIENT_AUTH if i else ExtendedKeyUsageOID.SERVER_AUTH
        )
        leaf = builder(name, key).add_extension(
            x509.ExtendedKeyUsage([purpose]), critical=False
        )
        if not i:
            try:
                san: x509.GeneralName = x509.IPAddress(ip_address(host))
            except ValueError:
                san = x509.DNSName(host)
            leaf = leaf.add_extension(
                x509.SubjectAlternativeName([san]), critical=False
            )
        cert = leaf.sign(ca_key, hashes.SHA256())
        (path / "cert.pem").write_bytes(cert.public_bytes(pem))
        (path / "ca.pem").write_bytes(ca.public_bytes(pem))
        with os.fdopen(
            os.open(path / "key.pem", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as out:
            out.write(
                key.private_bytes(
                    pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    # One client certificate per connector. Two at one site give a redundant pair.
    parser.add_argument("--sites", "--connectors", dest="count", type=int, default=1)
    args = parser.parse_args()
    generate(Path("connector-secrets"), args.hostname, args.count)
