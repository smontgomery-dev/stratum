"""A TCP relay that can simulate a network partition between a node and PostgreSQL.

Used by test_cluster.py. ``cut()`` drops every open connection and black-holes
new ones (accepted, never answered), which is what an application host sees
when the path to the database fails. ``heal()`` restores forwarding.
"""

from __future__ import annotations

import socket
import threading


class Partition:
    def __init__(self, host: str, port: int):
        # pgserver binds only a Unix socket on Linux. Keep the client side
        # TCP in both cases so cut/heal exercise the same network behavior.
        self.target = (host, port)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.open = True
        self.sockets: list[socket.socket] = []
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _connect(self):
        host, port = self.target
        if not host.startswith("/"):
            return socket.create_connection(self.target, timeout=5)
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.settimeout(5)
            upstream.connect(f"{host}/.s.PGSQL.{port}")
            return upstream
        except OSError:
            upstream.close()
            raise

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.sockets.append(client)
                if not self.open:
                    continue  # black hole: the client waits for its own timeout
            try:
                upstream = self._connect()
            except OSError:
                client.close()
                continue
            with self.lock:
                self.sockets.append(upstream)
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()

    def _pipe(self, source, sink):
        try:
            while data := source.recv(65536):
                if not self.open:
                    break
                sink.sendall(data)
        except OSError:
            pass
        finally:
            for s in (source, sink):
                try:
                    s.close()
                except OSError:
                    pass

    def cut(self):
        with self.lock:
            self.open = False
            for s in self.sockets:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
            self.sockets.clear()

    def heal(self):
        with self.lock:
            self.open = True
            for s in self.sockets:
                s.close()
            self.sockets.clear()

    def close(self):
        self.cut()
        self.listener.close()
