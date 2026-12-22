"""Internet speed test: download, upload and latency over HTTPS from this host.

Runs on a site connector (connector.py) for the site's own internet connection,
and on the Stratum server (speedtests.py) for a site without a connector. It only
opens outbound connections to one speed test server and keeps nothing on disk.

The server needs three paths: GET /__down?bytes=N, POST /__up and, optionally,
GET /cdn-cgi/trace for the public address. Cloudflare's speed test has them, and
so does Cloudflare's worker-speedtest-template for a server of your own.

Several connections run at once from plain threads, so a fast line does not hold
up the connector's exchanges. Only the standard library and packages every connector
already has are used: signed updates cannot add packages.
"""

import http.client
import ipaddress
import itertools
import os
import re
import ssl
import threading
import time
from contextlib import suppress
from urllib.parse import urlsplit

from connector_link import web_context

DEFAULT = "https://speed.cloudflare.com"
STREAMS = 6
SECONDS = 8  # longest time per direction
GRACE = 6  # for uploads still on their way when the time is up
SHARE = 0.25  # of a direction left out while the connections speed up
WARMUP = 2  # and at most this many seconds of it
SOLID = 1.0  # seconds of measuring from which a cut short direction still counts
# Cloudflare refuses some larger requests (403) and limits heavy use (429), so
# requests stay at 8 MiB and a test stops at a total per direction.
REQUEST = 8 * 1024 * 1024
FIRST = 64 * 1024
TOTAL = {"down": 500_000_000, "up": 250_000_000}
LIGHT = {"down": 60_000_000, "up": 30_000_000}
IDLE_PINGS = 14
BLOCK = os.urandom(64 * 1024)
AGENT = {"User-Agent": "Stratum", "Accept-Encoding": "identity"}


def median(values):
    # Not the statistics module: the packaged Windows app may not contain it.
    ordered = sorted(values)
    half = len(ordered) // 2
    return (ordered[half] + ordered[-half - 1]) / 2


def served(timing):
    """Milliseconds the server itself spent, from its Server-Timing header."""
    entry = r"(?:^|,\s*){};\s*dur=(\d{{1,6}}(?:\.\d{{1,6}})?)"
    whole = re.search(entry.format(r"cfReq(?:uest)?Dur(?:ation)?"), timing)
    if whole:
        return float(whole.group(1))
    return sum(map(float, re.findall(entry.format(r"cfSpeed\w*"), timing)))


class Problem(Exception):
    """A test that could not run. The code is one of ERRORS in speedtests.py."""

    def __init__(self, code, issuer=None):
        super().__init__(code)
        self.code = code
        self.issuer = issuer


class Refused(Exception):
    """The server turned a request away (too many tests, or not allowed)."""


def endpoint(url):
    """The speed test server to use: https with a host name, nothing else."""
    parts = urlsplit(str(url or DEFAULT))
    if (
        parts.scheme != "https"
        or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", parts.hostname or "")
        or parts.username
        or parts.query
        or parts.fragment
        or not re.fullmatch(r"[A-Za-z0-9/_.-]{0,200}", parts.path)
    ):
        raise ValueError("Use an https:// address for the speed test server.")
    port = f":{parts.port}" if parts.port else ""
    return f"https://{parts.hostname}{port}{parts.path.rstrip('/')}"


class Meter:
    """Bytes moved, each with the time span it took, to read a rate for any window."""

    def __init__(self):
        self.lock = threading.Lock()
        self.spans = []
        self.total = 0

    def add(self, start, end, count):
        with self.lock:
            self.spans.append((start, max(end, start + 1e-6), count))
            self.total += count

    def mbps(self, start, end):
        if end <= start:
            return 0.0
        with self.lock:
            spans = list(self.spans)
        moved = sum(
            n * max(0.0, min(e, end) - max(s, start)) / (e - s) for s, e, n in spans
        )
        return moved * 8 / (end - start) / 1e6


class Test:
    def __init__(self, base=DEFAULT, light=False, proxy=None, progress=None):
        parts = urlsplit(base)
        self.secure = parts.scheme == "https"
        self.host = parts.hostname
        self.port = parts.port or (443 if self.secure else 80)
        self.path = parts.path.rstrip("/")
        self.limits = LIGHT if light else TOTAL
        self.proxy = urlsplit(proxy) if proxy else None
        if self.proxy and self.proxy.scheme != "http":
            raise Problem("proxy")
        self.context = web_context() if self.secure else None
        self.progress = progress or (lambda phase, mbps: None)
        self.failures = []

    def issuer(self):
        """Who issued the certificate that was refused: a firewall that inspects TLS
        shows its own name here. Reads the certificate and sends nothing."""
        look = ssl.create_default_context()
        look.check_hostname = False
        look.verify_mode = ssl.CERT_NONE
        with suppress(Exception):
            from cryptography import x509

            conn = self.connect(look)
            try:
                shown = x509.load_der_x509_certificate(conn.sock.getpeercert(True))
            finally:
                conn.close()
            names = [
                str(part.value)
                for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME)
                for part in shown.issuer.get_attributes_for_oid(oid)[:1]
            ]
            text = " ".join(dict.fromkeys(names))
            return "".join(ch for ch in text if ch.isprintable())[:120] or None
        return None

    def connect(self, context=None):
        host, port = self.host, self.port
        if self.proxy:
            host, port = self.proxy.hostname, self.proxy.port or 3128
        if self.secure:
            conn = http.client.HTTPSConnection(
                host, port, timeout=8, context=context or self.context
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=8)
        if self.proxy:
            conn.set_tunnel(self.host, self.port)
        conn.connect()
        return conn

    def get(self, conn, path):
        conn.request("GET", self.path + path, headers=AGENT)
        answer = conn.getresponse()
        if answer.status in (403, 429):
            raise Refused()
        if answer.status != 200:
            raise Problem("server")
        return answer

    # ------------------------------------------------------------- latency

    def ping(self, conn):
        """One small request on an open connection, without the server's own time."""
        began = time.perf_counter()
        answer = self.get(conn, "/__down?bytes=0")
        took = (time.perf_counter() - began) * 1000
        answer.read()
        took -= served(answer.getheader("Server-Timing") or "")
        return max(took, 0.1)

    def pings(self, stop, found, gap):
        """Latency while a direction runs, on a connection of its own."""
        with suppress(Exception):
            conn = self.connect()
            try:
                self.ping(conn)
                while not stop.wait(gap):
                    found.append(self.ping(conn))
            finally:
                conn.close()

    # ----------------------------------------------------------- directions

    def pull(self, conn, meter, state):
        answer = self.get(conn, f"/__down?bytes={REQUEST}")
        mark, held = time.perf_counter(), 0
        while not state["stop"].is_set():
            block = answer.read1(256 * 1024)
            moment = time.perf_counter()
            held += len(block)
            # One entry per 50 ms: a fast line reads thousands of blocks a second.
            if moment - mark > 0.05 or not block:
                if held:
                    meter.add(mark, moment, held)
                mark, held = moment, 0
                if meter.total >= state["limit"]:
                    state["stop"].set()
            if not block:
                return True
        return False  # the rest of the answer is dropped with the connection

    def push(self, conn, meter, state):
        """One upload, counted when the server has all of it: bytes handed to the
        system may still wait in its buffers, which would flatter a slow line."""
        size = state["size"].get(threading.get_ident(), FIRST)
        with state["lock"]:
            size = min(size, state["limit"] - state["promised"])
            state["promised"] += max(size, 0)
        if size <= 0:
            state["stop"].set()
            return False
        began = time.perf_counter()
        conn.putrequest("POST", self.path + "/__up", skip_accept_encoding=True)
        for name, value in AGENT.items():
            conn.putheader(name, value)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(size))
        conn.endheaders()
        left = size
        while left:
            conn.send(BLOCK[: min(left, len(BLOCK))])
            left -= min(left, len(BLOCK))
            if time.perf_counter() > state["until"] + GRACE:
                return False
        answer = conn.getresponse()
        answer.read()
        if answer.status in (403, 429):
            raise Refused()
        if answer.status not in (200, 201, 204):
            raise Problem("server")
        took = time.perf_counter() - began
        meter.add(began, began + took, size)
        # Aim for about half a second per request.
        if took < 0.4:
            state["size"][threading.get_ident()] = min(REQUEST, size * 2)
        return True

    def stream(self, step, meter, state):
        tries = 0
        while not state["stop"].is_set() and tries < 3:
            conn = None
            try:
                conn = self.connect()
                while not state["stop"].is_set():
                    if not step(conn, meter, state):
                        break
            except Refused:
                state["refused"] = True
                state["stop"].set()
            except Exception as error:  # noqa: BLE001 - counted, and named by run()
                self.failures.append(error)
                tries += 1
            finally:
                if conn is not None:
                    conn.close()

    def direction(self, name):
        meter, loaded = Meter(), []
        stop, quiet = threading.Event(), threading.Event()
        began = time.perf_counter()
        state = {
            "stop": stop,
            "until": began + SECONDS,
            "limit": self.limits[name],
            "size": {},
            "lock": threading.Lock(),
            "promised": 0,
            "refused": False,
        }
        step = self.pull if name == "down" else self.push
        workers = [
            threading.Thread(target=self.stream, args=(step, meter, state), daemon=True)
            for _ in range(STREAMS)
        ]
        watcher = threading.Thread(
            target=self.pings, args=(quiet, loaded, 0.4), daemon=True
        )
        for t in (*workers, watcher):
            t.start()
        while not stop.wait(0.5):
            moment = time.perf_counter()
            self.progress(name, meter.mbps(max(began, moment - 2), moment))
            if moment >= state["until"] or not any(t.is_alive() for t in workers):
                break
        ended = min(time.perf_counter(), state["until"])
        stop.set()
        quiet.set()
        last = time.perf_counter() + GRACE + 1
        for t in workers:
            t.join(max(0.0, last - time.perf_counter()))
        spent = ended - began
        window = min(WARMUP, spent * SHARE)
        rate = meter.mbps(began + window, ended)
        if not meter.total or (state["refused"] and spent - window < SOLID):
            rate = None
        return {
            "mbps": None if rate is None else round(rate, 1),
            "latency": round(median(loaded), 1) if loaded else None,
            "refused": state["refused"],
            "bytes": meter.total,
        }

    # ------------------------------------------------------------------ all

    def where(self, conn):
        """(public address, server location) as the speed test server sees them."""
        try:
            conn.request("GET", self.path + "/cdn-cgi/trace", headers=AGENT)
            answer = conn.getresponse()
            text = answer.read(4096).decode("ascii", "replace")
            if answer.status != 200:
                return None, None
        except (OSError, http.client.HTTPException):
            conn.close()
            return None, None
        found = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        address = None
        with suppress(ValueError):
            address = str(ipaddress.ip_address(found.get("ip", "")))
        colo = found.get("colo", "")
        return address, colo if re.fullmatch(r"[A-Z]{3}", colo) else None

    def run(self):
        self.progress("latency", None)
        idle = []
        try:
            conn = self.connect()
            try:
                address, colo = self.where(conn)
                for _ in range(IDLE_PINGS):
                    idle.append(self.ping(conn))
            finally:
                conn.close()
        except Refused:
            raise Problem("limited") from None
        except ssl.SSLCertVerificationError as error:
            if error.verify_code in (9, 10):  # not valid yet, expired
                raise Problem("clock") from None
            raise Problem("untrusted", self.issuer()) from None
        except ssl.SSLError:
            raise Problem("tls") from None
        except (OSError, http.client.HTTPException):
            raise Problem("proxy" if self.proxy else "unreachable") from None
        # The first requests also open the connection's path.
        idle = idle[2:]
        steps = [abs(a - b) for a, b in itertools.pairwise(idle)]
        jitter = sum(steps) / len(steps)
        down = self.direction("down")
        up = self.direction("up")
        if down["mbps"] is None and up["mbps"] is None:
            refused = down["refused"] or up["refused"]
            if not refused and any(isinstance(e, Problem) for e in self.failures):
                raise Problem("server")
            raise Problem("limited" if refused else "interrupted")
        return {
            "down_mbps": down["mbps"],
            "up_mbps": up["mbps"],
            "latency_ms": round(median(idle), 1),
            "jitter_ms": round(jitter, 1),
            "down_latency_ms": down["latency"],
            "up_latency_ms": up["latency"],
            "limited": down["refused"] or up["refused"],
            "bytes": down["bytes"] + up["bytes"],
            "server": self.host[:120],
            "colo": colo,
            "ip": address,
        }


class Runner:
    """One test at a time in a thread, with a report to pick up at any moment."""

    def __init__(self):
        self.lock = threading.Lock()
        self.report = None
        self.busy = False

    def start(self, job, proxy=None):
        """Take a job {id, url, light}. False when a test is still running."""
        if (
            self.busy
            or not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or len(job["id"]) > 64
        ):
            return False
        self.busy = True
        threading.Thread(target=self._work, args=(job, proxy), daemon=True).start()
        return True

    def _tell(self, uid, **fields):
        with self.lock:
            self.report = {"id": uid, **fields}

    def _work(self, job, proxy):
        uid = job["id"]

        def progress(phase, mbps):
            rate = None if mbps is None else round(mbps, 1)
            self._tell(uid, progress={"phase": phase, "mbps": rate})

        try:
            test = Test(
                endpoint(job.get("url")), bool(job.get("light")), proxy, progress
            )
            self._tell(uid, result=test.run())
        except Problem as problem:
            fields = {"issuer": problem.issuer} if problem.issuer else {}
            self._tell(uid, error=problem.code, **fields)
        except Exception:  # noqa: BLE001 - a fixed code, never exception text
            self._tell(uid, error="failed")
        finally:
            self.busy = False

    def message(self):
        """What the site reports in its next exchange with the hub."""
        with self.lock:
            return {"busy": self.busy, "report": self.report}

    def delivered(self, message):
        """The hub has this report: drop it unless a newer one replaced it."""
        with self.lock:
            if self.report is message["report"]:
                self.report = None


if __name__ == "__main__":
    # On a site host: python wan_speed.py [https://server]
    import json
    import sys

    shown = Test(
        endpoint(sys.argv[1] if len(sys.argv) > 1 else None),
        proxy=os.getenv("CONNECTOR_PROXY") or None,
        progress=lambda phase, mbps: print(phase, "" if mbps is None else round(mbps)),
    )
    print(json.dumps(shown.run(), indent=2))
