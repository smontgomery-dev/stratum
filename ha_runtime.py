"""Container entry points for the redundant Compose preset."""

import base64
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

env = os.environ
ip = env["HA_BIND"]
nodes = env["HA_MEMBERS"].split(",")
index = nodes.index(ip)
node = "node-" + "abc"[index]
ca = "/cluster-ca.pem"
cert = "/run/ha/tls.crt"
key = "/run/ha/tls.key"


def run_as_postgres(command, *args):
    # Keep generated credentials out of command arguments and child environments.
    safe = {k: v for k, v in env.items() if k in ("PATH", "LANG", "LC_ALL", "HOME")}
    os.execvpe("gosu", ["gosu", "postgres", command, *args], safe)


def material():
    user = pwd.getpwnam("postgres")
    os.umask(0o077)
    os.chmod("/run/ha", 0o700)
    for path, value in ((key, "HA_KEY"), (cert, "HA_CERT")):
        Path(path).write_bytes(base64.b64decode(env[value]))
        os.chown(path, user.pw_uid, user.pw_gid)
    for directory in ["/run/ha", "/var/lib/postgresql/data", "/var/run/postgresql"]:
        os.chown(directory, user.pw_uid, user.pw_gid)


def etcd():
    material()
    peers = ",".join(f"node-{c}=https://{addr}:2380" for c, addr in zip("abc", nodes))
    run_as_postgres(
        "etcd",
        "--name",
        node,
        "--data-dir",
        "/var/lib/postgresql/data/etcd",
        "--initial-cluster-token",
        env["HA_CLUSTER"],
        "--initial-cluster",
        peers,
        "--listen-client-urls",
        f"https://{ip}:2379",
        "--advertise-client-urls",
        f"https://{ip}:2379",
        "--listen-peer-urls",
        f"https://{ip}:2380",
        "--initial-advertise-peer-urls",
        f"https://{ip}:2380",
        "--cert-file",
        cert,
        "--key-file",
        key,
        "--trusted-ca-file",
        ca,
        "--client-cert-auth",
        "--peer-cert-file",
        cert,
        "--peer-key-file",
        key,
        "--peer-trusted-ca-file",
        ca,
        "--peer-client-cert-auth",
        "--auto-compaction-retention",
        "1h",
    )


def patroni():
    material()
    import yaml

    cfg = {
        "scope": "stratum",
        "name": node,
        "restapi": {
            "listen": f"{ip}:8008",
            "connect_address": f"{ip}:8008",
            "authentication": {"username": "operator", "password": env["HA_REST"]},
        },
        "etcd3": {
            "hosts": [f"{n}:2379" for n in nodes],
            "protocol": "https",
            "cacert": ca,
            "cert": cert,
            "key": key,
        },
        "bootstrap": {
            "dcs": {
                "ttl": 30,
                "loop_wait": 5,
                "retry_timeout": 8,
                "check_timeline": True,
                "synchronous_mode": True,
                # With just two data members the surviving writer must be
                # allowed to commit while its synchronous peer is offline.
                "synchronous_mode_strict": env.get("HA_REPLICAS", "2") == "2",
                "synchronous_node_count": 1,
                "postgresql": {
                    "use_pg_rewind": True,
                    "use_slots": True,
                    "parameters": {
                        "wal_log_hints": "on",
                        "max_slot_wal_keep_size": "4GB",
                    },
                },
            },
            "initdb": ["data-checksums", {"encoding": "UTF8"}],
            "post_bootstrap": "/opt/ha/bin/python /opt/ha_boot.py",
        },
        "postgresql": {
            "listen": f"{ip}:5432",
            "connect_address": f"{ip}:5432",
            "data_dir": "/var/lib/postgresql/data/pgdata",
            "bin_dir": "/usr/lib/postgresql/17/bin",
            "use_unix_socket": True,
            "parameters": {
                "ssl": "on",
                "ssl_cert_file": cert,
                "ssl_key_file": key,
                "unix_socket_directories": "/var/run/postgresql",
                "password_encryption": "scram-sha-256",
            },
            "pg_hba": [
                "local all all trust",
                "local replication all trust",
                "hostssl stratum stratum 0.0.0.0/0 scram-sha-256",
            ]
            + [
                f"hostssl {db} {user} {n}/32 scram-sha-256"
                for n in nodes[: int(env.get("HA_REPLICAS", "2")) + 1]
                for db, user in (("replication", "replicator"), ("all", "postgres"))
            ],
            "authentication": {
                "superuser": {
                    "username": "postgres",
                    "password": env["HA_SUPER"],
                    "sslmode": "require",
                },
                "replication": {
                    "username": "replicator",
                    "password": env["HA_REPL"],
                    "sslmode": "require",
                },
            },
        },
    }
    Path("/run/ha/patroni.yml").write_text(yaml.safe_dump(cfg))
    Path("/run/ha/db-secret").write_text(env["HA_DATABASE"])
    for path in ("patroni.yml", "db-secret"):
        os.chown("/run/ha/" + path, pwd.getpwnam("postgres").pw_uid, -1)
    run_as_postgres("patroni", "/run/ha/patroni.yml")


def floating_ip():
    addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr"]))
    interface = next(
        a["ifname"] for a in addresses if any(x["local"] == ip for x in a["addr_info"])
    )
    peer = nodes[1 - index]
    Path("/run/ha/keepalived.conf").write_text(f"""
global_defs {{
  enable_script_security
  script_user nobody
}}
vrrp_script proxy {{
  script "/usr/bin/curl -fsS --max-time 1 http://127.0.0.1:8405/ready"
  interval 2
  timeout 2
  fall 2
  rise 2
  init_fail
}}
vrrp_instance STRATUM {{
  state BACKUP
  interface {interface}
  virtual_router_id {env["HA_VRID"]}
  priority {150 - index * 50}
  advert_int 1
  nopreempt
  unicast_src_ip {ip}
  unicast_peer {{
    {peer}
  }}
  virtual_ipaddress {{
    {env["HA_VIP"].split("/")[0]}/32 dev {interface}
  }}
  track_script {{
    proxy
  }}
}}
""")
    os.execvp(
        "keepalived", ["keepalived", "-n", "-l", "-P", "-f", "/run/ha/keepalived.conf"]
    )


{"etcd": etcd, "patroni": patroni, "vip": floating_ip}[sys.argv[1]]()
