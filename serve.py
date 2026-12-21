"""Runs the API on two ports from one process.

- 8000, the dashboard: the console, its API and the terminal.
- 8001, site connectors: only the connector channel and the site install files.

Behind Cloudflare Tunnel each hostname can then have its own service on this
host: the dashboard's hostname goes to 8000 and the connectors' to 8001. The
ports are only origins for the tunnel. Browsers and sites use https on 443.

CONNECTOR_DEDICATED=1 (./stratumctl set-tunnel APP --connector HOST) also takes
the connector routes off the dashboard port. Sites paired under an earlier
hostname (CONNECTOR_ALIASES) keep working there until they are moved. The
default 0 keeps installations with one hostname unchanged.

One process serves both, so a terminal opened on one port reaches a connector
that is connected to the other.
"""

import os
import socket
import sys

CONSOLE_PORT = 8000
CONNECTOR_PORT = 8001
CONNECTOR_ROUTES = ("/stratum/connector/", "/stratum/site/")


def host_of(scope) -> str:
    """The request's host name, without a port."""
    for name, value in scope.get("headers") or ():
        if name == b"host":
            return value.decode("latin-1").strip().lower().partition(":")[0]
    return ""


class PortGuard:
    """Each port answers only its own routes. The port comes from the socket the
    client connected to, never from a header."""

    def __init__(self, app, connector_port=CONNECTOR_PORT):
        self.app = app
        self.connector_port = connector_port

    def allowed(self, scope) -> bool:
        path = scope.get("path", "")
        connector = path.startswith(CONNECTOR_ROUTES)
        if (scope.get("server") or (None, None))[1] == self.connector_port:
            return connector or path == "/health"
        if not connector or os.getenv("CONNECTOR_DEDICATED") != "1":
            return True
        import connector_pki

        return host_of(scope) in connector_pki.aliases()

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or self.allowed(scope):
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
        else:
            await send(
                {
                    "type": "http.response.start",
                    "status": 404,
                    "headers": [
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b"Not found"})


def listen(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform != "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    return sock


def server(connector_port=CONNECTOR_PORT):
    import uvicorn

    import api

    return uvicorn.Server(
        uvicorn.Config(
            PortGuard(api.app, connector_port),
            ws="wsproto",
            ws_max_size=16842752,
            # Behind a proxy, security.py reads the client address from trusted
            # proxies only.
            server_header=False,
        )
    )


def main():
    sockets = [listen("0.0.0.0", port) for port in (CONSOLE_PORT, CONNECTOR_PORT)]
    running = server()
    running.run(sockets=sockets)
    if not running.started:
        sys.exit(3)


if __name__ == "__main__":
    main()
