"""Create private Compose settings for two application nodes and a shared edge."""

import argparse
import base64
import ipaddress
import os
import re
import secrets
from pathlib import Path


def private_ip(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not an IPv4 address")
    if not any(
        ip in ipaddress.ip_network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise argparse.ArgumentTypeError("Use private network or VPN addresses")
    return str(ip)


def generate(folder, edge, a, b, host, networks):
    if len({edge, a, b}) != 3:
        raise ValueError("Use three distinct private addresses")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host) or "." not in host:
        raise ValueError("Use a full Stratum Sensor DNS name without scheme or port")
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Use a Stratum Sensor DNS name, not an address")
    ranges = []
    for text in networks.split(","):
        try:
            ranges.append(ipaddress.IPv4Network(text.strip()))
        except ValueError:
            raise ValueError(
                f"{text.strip()!r} is not a valid IPv4 network such as 10.40.0.0/16"
            )
    if any(not net.prefixlen for net in ranges):
        raise ValueError("Set explicit management networks")
    folder.mkdir(mode=0o700, exist_ok=False)
    password = secrets.token_hex(32)
    key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    common = {
        "COMPOSE_FILE": "compose.ha.yaml",
        "COMPOSE_PROJECT_NAME": "stratum-ha",
        "CONNECTOR_HOST": host.lower(),
        "MANAGEMENT_CIDRS": ",".join(map(str, ranges)),
        "STRATUM_KEY": key,
        "DATABASE_URL": f"postgresql+psycopg://stratum:{password}@{edge}:5432/stratum",
    }
    configs = {
        "edge": {
            "COMPOSE_FILE": "compose.ha-edge.yaml",
            "COMPOSE_PROJECT_NAME": "stratum-edge",
            "HA_BIND": edge,
            "HA_NODE_A": a,
            "HA_NODE_B": b,
            "POSTGRES_PASSWORD": password,
        },
        "node-a": dict(common, HA_BIND=a, STRATUM_HA_NODE="node-a"),
        "node-b": dict(common, HA_BIND=b, STRATUM_HA_NODE="node-b"),
    }
    for name, data in configs.items():
        fd = os.open(
            folder / f"{name}.env", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as stream:
            for k, v in data.items():
                stream.write(f"{k}={v}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=private_ip, required=True)
    parser.add_argument("--node-a", type=private_ip, required=True)
    parser.add_argument("--node-b", type=private_ip, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--networks", required=True)
    args = parser.parse_args()
    try:
        generate(
            Path("ha-secrets"),
            args.edge,
            args.node_a,
            args.node_b,
            args.host,
            args.networks,
        )
    except FileExistsError:
        parser.error("ha-secrets already exists. Keep your existing keys.")
    except ValueError as exc:
        parser.error(str(exc))
    print("Created ha-secrets. Securely copy each host's file to its checkout as .env.")
