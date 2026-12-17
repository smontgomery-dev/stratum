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


def main():
    if (
        os.getenv("GITHUB_ACTIONS") != "true"
        or os.getenv("COMPOSE_FILE") != "compose.ha-test.yaml"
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
        SimpleCookie(headers["Set-Cookie"])["session"].OutputString().split(";", 1)[0]
    )
    request("/sites", {"name": "lab-site"}, cookie)
    compose("pause", first)
    try:
        ready({other}, cookie, leaf)
    finally:
        compose("unpause", first)
    time.sleep(6)
    assert leader() == other
    assert not json.loads(
        compose(
            "exec",
            "-T",
            first,
            "python",
            "-c",
            "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8090/live').read().decode())",
        )
    )["ready"]
    compose("kill", "-s", "SIGKILL", other)
    ready({first}, cookie, leaf)
    print("Session, inventory and connector certificate survived both takeovers.")


if __name__ == "__main__":
    main()
