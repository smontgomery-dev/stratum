"""Destructive failover exercise confined to the disposable GitHub Compose project."""

import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from http.cookies import SimpleCookie

NODES = {"node-a", "node-b"}
BASE = "http://127.0.0.1:18080"
COMPOSE = ["docker", "compose", "-p", "stratum-ha-test", "-f", "compose.ha-test.yaml"]


def compose(*args, data=None):
    return subprocess.run(
        [*COMPOSE, *args],
        check=True,
        input=data,
        text=True,
        capture_output=True,
        timeout=30,
    ).stdout.strip()


def leader():
    return compose(
        "exec",
        "-T",
        "db",
        "psql",
        "-U",
        "stratum",
        "-Atc",
        "SELECT node FROM ha_lease WHERE expires>EXTRACT(epoch FROM clock_timestamp())",
    )


def certificate():
    with socket.create_connection(("127.0.0.1", 18443), timeout=3) as sock:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = (
            ssl.CERT_NONE
        )  # Compare the actual fixture leaf across hosts.
        with context.wrap_socket(
            sock, server_hostname="hub.example.invalid"
        ) as channel:
            return channel.getpeercert(binary_form=True)


def request(path, data=None, cookie=""):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(data).encode() if data else None,
        headers={
            "X-Stratum": "1",
            "Content-Type": "application/json",
            "Cookie": cookie,
        },
    )
    with urllib.request.urlopen(req, timeout=4) as response:
        return json.load(response), response.headers


def ready(expected, cookie="", original=None):
    start = time.monotonic()
    while time.monotonic() - start < 90:
        try:
            active = leader()
            if active in expected and request("/health")[0]["ready"]:
                leaf = certificate()
                assert leaf and (not original or leaf == original)
                if cookie:
                    inventory = request("/inventory", cookie=cookie)[0]
                    assert any(s["name"] == "lab-site" for s in inventory["sites"])
                print(
                    f"{active} ready through the proxy after {time.monotonic() - start:.1f}s",
                    flush=True,
                )
                return active, leaf
        except (OSError, subprocess.CalledProcessError):
            pass
        time.sleep(1)
    raise TimeoutError("No healthy active host through the shared address")


def site_session(previous=None):
    start = time.monotonic()
    while time.monotonic() - start < 90:
        session = compose(
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "stratum",
            "-Atc",
            """SELECT md5(session_id) FROM site_connectors
              WHERE site='lab-site' AND revoked IS NULL AND session_id IS NOT NULL
              AND last_seen>EXTRACT(EPOCH FROM clock_timestamp())-5""",
        )
        if session and session != previous:
            print(
                f"Outbound site authenticated after {time.monotonic() - start:.1f}s",
                flush=True,
            )
            return session
        time.sleep(1)
    raise TimeoutError("No fresh connector session through the shared address")


def pair_site(cookie):
    request(
        "/organizations/current", {"name": "Main", "networks": "192.0.2.0/24"}, cookie
    )
    request("/sites", {"name": "lab-site", "networks": "192.0.2.0/25"}, cookie)
    pairing = request("/connectors", {"name": "lab-agent", "site": "lab-site"}, cookie)[
        0
    ]
    compose(
        "exec",
        "-T",
        "site",
        "python",
        "-c",
        "import connector_enroll,sys; connector_enroll.enroll('hub.example.invalid',sys.stdin.read(),'/tmp/site',8443)",
        data=pairing["code"] + "." + pairing["install"]["pin"],
    )
    compose(
        "exec",
        "-T",
        "-d",
        "site",
        "python",
        "-c",
        "import asyncio,connector,pathlib; asyncio.run(connector.run('hub.example.invalid',pathlib.Path('/tmp/site'),port=8443))",
    )
    return site_session()


def probe(node):
    """The node's own /live and /ready view, read inside its container."""
    try:
        return json.loads(
            compose(
                "exec",
                "-T",
                node,
                "python",
                "-c",
                "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8090/live', timeout=2).read().decode())",
            )
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError):
        return None


def standby(node):
    # The old process must finish draining before it can report healthy standby.
    for _ in range(40):
        state = probe(node)
        if state and state["live"] and not state["ready"]:
            return
        time.sleep(1)
    raise TimeoutError(f"{node} did not return as a healthy standby")


def partition(active, other, cookie, leaf, session):
    """Cut the active host off every network, then reconnect it."""
    network = "stratum-ha-test_default"
    container = compose("ps", "-q", active)
    subprocess.run(
        ["docker", "network", "disconnect", network, container], check=True, timeout=30
    )
    cut = time.monotonic()
    try:
        # The isolated host must stop claiming readiness on its own, before the
        # 15-second lease can expire for the other host.
        while (state := probe(active)) and state["ready"]:
            assert time.monotonic() - cut < 12, "isolated leader kept serving"
            time.sleep(0.5)
        print(f"Isolated {active} stood down after {time.monotonic() - cut:.1f}s")
        ready({other}, cookie, leaf)
        assert (probe(active) or {}).get("ready") is not True, "split brain"
        session = site_session(session)
    finally:
        subprocess.run(
            ["docker", "network", "connect", "--alias", active, network, container],
            check=True,
            timeout=30,
        )
    standby(active)
    assert leader() == other and not probe(active)["ready"]
    status = request("/system/cluster", cookie=cookie)[0]
    assert status["ha"]["enabled"] and status["ha"]["active"] == other
    roles = {n["node"]: n["role"] for n in status["nodes"]}
    assert roles.get(other) == "active" and roles.get(active) == "standby", roles
    assert any(
        e["kind"] == "failover" and e["node"] == other and e["detail"] == active
        for e in status["events"]
    ), status["events"]
    print("Partition healed: one active host, the other back as standby.")
    return session


def main():
    if os.getenv("COMPOSE_FILE") != "compose.ha-test.yaml" or not (
        os.getenv("GITHUB_ACTIONS") == "true" or os.getenv("STRATUM_HA_LAB") == "1"
    ):
        sys.exit("This test requires the isolated CI stack")
    first, leaf = ready(NODES)
    (other,) = NODES - {first}
    password = secrets.token_urlsafe(30)
    compose(
        "exec",
        "-T",
        first,
        "python",
        "-c",
        "import db, sys\nwith db.engine.begin() as c:\n"
        " db.run(c, \"INSERT INTO users(name,role,digest) VALUES('fixture','admin',:p)\", p=db.digest(sys.stdin.read()))",
        data=password,
    )
    _, headers = request("/login", {"username": "fixture", "password": password})
    cookie = (
        next(
            m
            for n, m in SimpleCookie(headers["Set-Cookie"]).items()
            if n.endswith("session")
        )
        .OutputString()
        .split(";", 1)[0]
    )
    session = pair_site(cookie)
    compose("pause", first)
    try:
        ready({other}, cookie, leaf)
        session = site_session(session)
    finally:
        compose("unpause", first)
    standby(first)
    assert leader() == other
    compose("kill", "-s", "SIGKILL", other)
    ready({first}, cookie, leaf)
    session = site_session(session)
    # Bring the killed host back, then partition the active one.
    compose("start", other)
    standby(other)
    session = partition(first, other, cookie, leaf, session)
    print("Session, inventory and connector certificate survived every takeover.")


if __name__ == "__main__":
    main()
