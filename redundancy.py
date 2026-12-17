"""Plan a fresh three-host deployment. Only the offline CLI generates credentials."""

import argparse
import base64
import ipaddress
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

from ha_setup import private_ip


def plan(nodes, vip, host, networks, vrid=51):
    try:
        ips = [private_ip(x.strip()) for x in nodes.split(",")]
        address = ipaddress.IPv4Interface(vip) if vip else None
        if address:
            private_ip(str(address.ip))
        ranges = [ipaddress.IPv4Network(x.strip()) for x in networks.split(",")]
    except (ValueError, argparse.ArgumentTypeError) as exc:
        raise ValueError(
            "Enter private host addresses, a floating IP with prefix and valid management CIDRs."
        ) from exc
    if len(ips) != 3 or len(set(ips)) != 3:
        raise ValueError("Use three distinct private host addresses.")
    if address and str(address.ip) in ips:
        raise ValueError("Use three distinct hosts and an unused floating IP.")
    if address and (
        not 8 <= address.network.prefixlen <= 29
        or any(
            ipaddress.IPv4Address(ip) not in address.network
            or ipaddress.IPv4Address(ip)
            in (address.network.network_address, address.network.broadcast_address)
            for ip in ips + [str(address.ip)]
        )
    ):
        raise ValueError("All four addresses must be usable on the same subnet.")
    if not 1 <= vrid <= 255:
        raise ValueError("Use a VRRP group between 1 and 255.")
    if len(ranges) > 64 or any(not r.prefixlen for r in ranges):
        raise ValueError("Specify 1–64 explicit management networks.")
    host = host.lower().strip()
    if (
        len(host) > 253
        or "." not in host
        or not re.search(r"\.[a-z][a-z0-9-]*$", host)
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
            for p in host.split(".")
        )
    ):
        raise ValueError(
            "Enter a DNS name such as hub.example.net, without a port or scheme."
        )
    return {
        "nodes": ",".join(ips),
        "vip": str(address) if address else "",
        "host": host,
        "networks": ",".join(map(str, ranges)),
        "vrid": vrid,
    }


def generate(folder, config):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec

    def name(text):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, text)])

    def encode(raw):
        return base64.b64encode(raw).decode("ascii")

    def certificate(key, cn, ip=None):
        builder = (
            x509.CertificateBuilder()
            .issuer_name(name("Stratum HA"))
            .subject_name(name(cn))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=10))
            .not_valid_after(now + timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=not ip, path_length=None), True)
        )
        if ip:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.IPv4Address(ip))]
                ),
                False,
            )
        return builder.sign(ca, hashes.SHA256()).public_bytes(ser.Encoding.PEM)

    folder.mkdir(mode=0o700, exist_ok=False)
    now = datetime.now(UTC)
    ca = ec.generate_private_key(ec.SECP256R1())
    pem = certificate(ca, "Stratum HA")
    ips = config["nodes"].split(",")
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    password = secrets.token_hex(32)
    routed = not config["vip"]
    hosts = "&".join(f"host={ip}:5432" for ip in (ips[:2] if routed else ips))
    url = (
        f"postgresql+psycopg://stratum:{password}@/stratum?{hosts}"
        "&target_session_attrs=read-write&connect_timeout=2&sslmode=verify-full&sslrootcert=/cluster-ca.pem"
    )
    shared = {
        "COMPOSE_PROJECT_NAME": "stratum-pair",
        "COMPOSE_FILE": "compose.redundant.yaml",
        "HA_MEMBERS": config["nodes"],
        "HA_NODE_A": ips[0],
        "HA_NODE_B": ips[1],
        "HA_VIP": config["vip"],
        "HA_VRID": config["vrid"],
        "HA_REPLICAS": 1 if routed else 2,
        "HA_CLUSTER": secrets.token_hex(12),
        "HA_SUPER": secrets.token_hex(32),
        "HA_REPL": secrets.token_hex(32),
        "HA_REST": secrets.token_hex(32),
        "HA_DATABASE": password,
        "MANAGEMENT_CIDRS": config["networks"],
        "CONNECTOR_HOST": config["host"],
    }
    for i, ip in enumerate(ips):
        label = "abc"[i]
        bundle = folder / label
        bundle.mkdir(mode=0o700)
        private = ec.generate_private_key(ec.SECP256R1())
        data = dict(
            shared,
            HA_BIND=ip,
            STRATUM_HA_NODE=f"node-{label}",
            HA_CERT=encode(certificate(private, f"node-{label}", ip)),
            HA_KEY=encode(
                private.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                )
            ),
            COMPOSE_PROFILES=("pair" if routed else "pair,vip") if i < 2 else "",
            STRATUM_KEY=key if i < 2 else "disabled",
            DATABASE_URL=url if i < 2 else "disabled",
        )
        if i == 2 and routed:
            # A vote only. No application key, PG passwords or database URL.
            data = {
                k: data[k]
                for k in (
                    "HA_BIND",
                    "HA_MEMBERS",
                    "HA_CLUSTER",
                    "HA_CERT",
                    "HA_KEY",
                    "STRATUM_HA_NODE",
                )
            }
            data.update(
                COMPOSE_FILE="compose.witness.yaml",
                COMPOSE_PROJECT_NAME="stratum-witness",
            )
        (bundle / "cluster-ca.pem").write_bytes(pem)
        (bundle / "cluster-ca.pem").chmod(0o644)
        with os.fdopen(
            os.open(bundle / ".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
            "w",
            encoding="ascii",
            newline="\n",
        ) as stream:
            for k, value in data.items():
                stream.write(f"{k}={value}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("nodes", "host", "networks"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--vip", default="")
    parser.add_argument("--vrid", type=int, default=51)
    try:
        generate(Path("ha-secrets"), plan(**vars(parser.parse_args())))
    except FileExistsError:
        parser.error("ha-secrets already exists. Preserve the original bundles.")
    except ValueError as exc:
        parser.error(str(exc))
    print(
        "Created ha-secrets/{a,b,c}. Protect these folders. Copy each matching .env and "
        "cluster-ca.pem into a fresh checkout, then run ./stratumctl ha-start on all three hosts."
    )
