"""How the computer a site connector runs on is doing: disk, processor and memory.

Read from Linux's own tables, which need no extra right, also from inside a container:
/proc shows the host there, and the state folder lies on the host's disk. Other systems
report the disk only. Nothing here names the computer, a program or a user.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

EVERY = 15  # seconds between two reports
SPAN = 900  # the processor is judged over this long, so that a short peak is no news
PROC = Path("/proc")


def _processor(proc):
    """(busy, all) time of every processor since the start, or None."""
    try:
        first = (proc / "stat").read_text("ascii").split("\n", 1)[0].split()
        # user nice system idle iowait irq softirq steal. The rest is in user already.
        times = [int(v) for v in first[1:9]]
        if first[0] != "cpu" or len(times) < 5:
            return None
    except (OSError, ValueError, IndexError):
        return None
    return sum(times) - times[3] - times[4], sum(times)


def _memory(proc):
    """(all, available) memory in bytes, or None."""
    found = {}
    try:
        for line in (proc / "meminfo").read_text("ascii").splitlines():
            name, _, value = line.partition(":")
            if name in ("MemTotal", "MemAvailable"):
                found[name] = int(value.split()[0]) * 1024
        return found["MemTotal"], found["MemAvailable"]
    except (OSError, ValueError, IndexError, KeyError):
        return None


def _uptime(proc):
    try:
        return int(float((proc / "uptime").read_text("ascii").split()[0]))
    except (OSError, ValueError, IndexError):
        return None


class Box:
    """Measures every few seconds and hands the figures to the exchange."""

    def __init__(self, folder, proc=PROC, usage=shutil.disk_usage):
        self.folder, self.proc, self.usage = folder, proc, usage
        self.samples: list[tuple[float, int, int]] = []
        self.told: float | None = None

    def processor(self, moment):
        """Percent busy over the last SPAN seconds, how many seconds that covers, and
        percent busy since the last report."""
        now = _processor(self.proc)
        if now is None:
            return None, 0, None
        self.samples = [s for s in self.samples if s[0] >= moment - SPAN - EVERY]
        self.samples.append((moment, *now))

        def since(sample):
            _, busy, total = sample
            if now[1] <= total or now[0] < busy:
                return None
            return round(100 * (now[0] - busy) / (now[1] - total), 1)

        if len(self.samples) < 2 or since(self.samples[0]) is None:
            self.samples = self.samples[-1:]
            return None, 0, None
        over = int(moment - self.samples[0][0])
        return since(self.samples[0]), over, since(self.samples[-2])

    def measure(self, moment):
        percent, over, latest = self.processor(moment)
        memory = _memory(self.proc)
        try:
            disk = self.usage(self.folder)
            space = {"total": disk.total, "free": disk.free}
        except OSError:
            space = None
        return {
            "disk": space,
            "cpu": {
                "busy": percent,
                "over": over,
                "now": latest,
                "cores": os.cpu_count(),
            },
            "memory": {"total": memory[0], "free": memory[1]} if memory else None,
            "uptime": _uptime(self.proc),
            "clock": int(time.time()),
        }

    def message(self, moment=None):
        """The report for the next exchange, or None while none is due."""
        moment = time.monotonic() if moment is None else moment
        if self.told is not None and moment - self.told < EVERY:
            return None
        return self.measure(moment)

    def delivered(self, moment=None):
        self.told = time.monotonic() if moment is None else moment
