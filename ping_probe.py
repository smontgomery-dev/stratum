"""A ping test: is one address reachable from here, and how well.

Runs inside the site connector, and on the Stratum server for a site without one
(pings.py). One ping a second, up to a minute, and every answer is reported as it
arrives. When no ping is answered, a TCP connection to the usual management ports
tells a device that ignores pings from one that is not there.

Boundaries, as in synthetic_probe.py: a private address must be inside the management
networks; loopback and link-local addresses are refused. Nothing but timings is read.
"""

import errno
import os
import socket
import threading
import time

import site_probe
from synthetic_probe import usable

COUNTS = (5, 10, 30, 60)
SIZES = (56, 512, 1472)  # bytes of data; 1472 fills a 1500 byte packet
EVERY = 1.0
TIMEOUT = 0.95
PORTS = (443, 22)


class Problem(Exception):
    """A test that could not run. The code is one of ERRORS in pings.py."""


def pinger(address, size):
    kind = site_probe.WindowsIcmp if os.name == "nt" else site_probe.Icmp
    return kind(address, size)


def answers(address, ports=PORTS, timeout=1.5):
    """The first TCP port that answers, a refusal included, or None."""
    for port in ports:
        try:
            with socket.create_connection((address, port), timeout):
                return port
        except ConnectionRefusedError:
            return port
        except OSError:
            continue
    return None


def settings(job):
    """(address, count, size) of a job. Problem when it is not valid."""
    address, count, size = job.get("address"), job.get("count"), job.get("size")
    if not isinstance(address, str) or count not in COUNTS or size not in SIZES:
        raise Problem("failed")
    return address, count, size


def test(job, permitted, progress, pinger=pinger, answers=answers, every=EVERY):
    """Run a job {id, address, count, size}. Returns the last part of its report."""
    address, count, size = settings(job)
    if not usable(address, permitted):
        raise Problem("blocked")
    try:
        line = pinger(address, size)
    except OSError:
        raise Problem("icmp") from None
    took: list[int | None] = []
    routeless = 0
    start = time.monotonic()
    try:
        for i in range(count):
            time.sleep(max(0, start + i * every - time.monotonic()))
            answer = None
            try:
                answer = line.echo(TIMEOUT)
            except OSError as problem:
                if problem.errno in (errno.EPERM, errno.EACCES):
                    raise Problem("icmp") from None
                routeless += 1
            took.append(None if answer is None else round(answer * 1e4))
            progress(list(took))
    finally:
        line.close()
    if routeless == count:
        raise Problem("route")
    port = answers(address) if all(t is None for t in took) else None
    return {"replies": took, "port": port, "done": True}


class Runner:
    """One test at a time in a thread, with a report to pick up at any moment."""

    def __init__(self, permitted, test=test):
        self.permitted, self.test = permitted, test
        self.lock = threading.Lock()
        self.report = None
        self.busy = False

    def start(self, job):
        """Take a job. False when a test is still running or the job is not one."""
        if (
            self.busy
            or not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or len(job["id"]) > 64
        ):
            return False
        self.busy = True
        threading.Thread(target=self._work, args=(job,), daemon=True).start()
        return True

    def _tell(self, uid, **fields):
        with self.lock:
            self.report = {"id": uid, **fields}

    def _work(self, job):
        uid = job["id"]
        try:
            last = self.test(
                job, self.permitted, lambda took: self._tell(uid, replies=took)
            )
            self._tell(uid, **last)
        except Problem as problem:
            self._tell(uid, error=str(problem))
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
