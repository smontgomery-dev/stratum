"""Opt-in site executor. Only structured wizard intent crosses the authenticated channel."""

import asyncio
import base64
import hashlib
import json
import re
import time
from types import SimpleNamespace

import asyncssh  # noqa: F401 - connections go through drivers.ssh_connect; tests patch asyncssh.connect here

import guard_device
import wizard_commands as commands
from drivers import ssh_connect
from guard_device import check


def now():
    return int(time.time())


def compile_devices(job):
    kind = job["run"]["kind"]
    fields = job["fields"]
    devices = job["devices"]
    check(
        0 < len(devices) <= 16
        and kind
        in (
            "vlan",
            "neighbors",
            "routing",
            "profile",
            "lacp",
            "description",
            "port_vlan",
            "port_vxlan",
            "port_security",
        )
    )
    targets = {d["id"]: SimpleNamespace(name=d["name"]) for d in devices}
    check(len(targets) == len(devices))
    if kind in ("vlan", "profile"):
        check(0 < int(fields["vlan"]) <= 4094)
    if kind in ("description", "port_vlan", "port_vxlan", "port_security"):
        check(len(devices) == 1)
    if kind == "lacp":
        check(len(devices) == 2 and 0 < int(fields["channel"]) <= 4096)
    output = []
    for index, d in enumerate(devices):
        check(
            set(d)
            == {
                "id",
                "name",
                "serial",
                "model",
                "release",
                "platform",
                "address",
                "ports",
            }
        )
        check(commands.supported(d["platform"], d["release"], d["model"]))
        peer = commands.bgp(fields, targets, index) if kind == "routing" else {}
        lines = commands.compile_lines(
            kind,
            d["platform"],
            fields,
            d["ports"],
            peer or (fields.get("gateway") == d["id"] and fields.get("svi")),
        )
        check(lines)
        output.append(dict(d, bgp=peer, lines=lines))
    check(
        hashlib.sha256(json.dumps([d["lines"] for d in output]).encode()).hexdigest()
        == job["compiled"]
    )
    return output


class Session:
    """A fresh object per TLS connection. Losing it removes permission to continue."""

    def __init__(self, folder):
        self.folder = folder
        self.progress = {}
        self.permit_until = 0.0
        self.ticket = None

    def grants(self):
        path = self.folder / "guard-grants.json"
        if not path.is_file():
            return {}
        try:
            key = (self.folder / "release.pub").read_text(encoding="ascii").strip()
            check(len(base64.b64decode(key, validate=True)) == 32)
            trust = self.folder / "known_hosts"
            check(trust.is_file())
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            check(isinstance(raw, dict) and len(raw) <= 512)
            return {
                k: dict(v, known_hosts=str(trust))
                for k, v in raw.items()
                if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", k)
                and isinstance(v, dict)
                and v.get("username")
                and v.get("password")
            }
        except (ValueError, OSError, TypeError):
            return {}

    def available(self):
        """Keep expired grants available only for read-only recovery checks."""
        grants = self.grants()
        t = now()
        ready = [
            uid
            for uid, a in grants.items()
            if type(a.get("from")) is int
            and type(a.get("until")) is int
            and a["from"] <= t
            and a["until"] > t + 90
        ]
        return ready, list(grants)

    def pulse(self, ticket):
        if ticket and ticket == self.ticket:
            self.permit_until = time.monotonic() + 4
        else:
            self.permit_until = 0.0

    def start(self, job):
        self.ticket = job["id"]
        self.pulse(self.ticket)
        return self.execute(job)

    async def execute(self, job):
        report = {"id": job["id"], "ok": False}
        try:
            row = job["run"]
            state = row["state"]
            uid = row["id"]
            check(state in ("preflight", "applying", "committing", "verifying"))
            check(abs(now() - job["issued"]) <= 4)
            devices = compile_devices(job)
            grants = self.grants()
            scope = {d["id"]: grants[d["id"]] for d in devices}
            digest = hashlib.sha256(
                json.dumps(
                    [
                        row["tenant"],
                        row["site"],
                        row["actor"],
                        row["digest"],
                        row["kind"],
                        devices,
                        scope,
                    ],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            self.progress = {k: v for k, v in self.progress.items() if v[0] > now()}
            if state in ("applying", "committing"):
                due, expected, previous, hashes = self.progress[uid]
                check(
                    due >= row["deadline"]
                    and previous == digest
                    and state == expected
                    and hashes == job["evidence"]
                )
                del self.progress[uid]
            elif state == "preflight":
                check(uid not in self.progress)
            end = min(
                row["deadline"] - 4, job["issued"] + (20 if state == "applying" else 26)
            )
            check(end > now())

            def authorize(_):
                check(
                    time.monotonic() < self.permit_until
                    and self.ticket == job["id"]
                    and now() < end
                )
                fresh = self.grants()
                check(all(fresh.get(k) == v for k, v in scope.items()))

            async with asyncio.timeout(end - now()):
                result = await guard_device.phase(
                    row,
                    devices,
                    scope,
                    job["evidence"],
                    ssh_connect,
                    authorize,
                    now,
                )
            if state in ("preflight", "applying"):
                key = "before" if state == "preflight" else "after"
                report["hashes"] = {i: h[key] for i, h in result.items()}
                self.progress[uid] = (
                    now() + 90 if state == "preflight" else row["deadline"],
                    "applying" if state == "preflight" else "committing",
                    digest,
                    result,
                )
            report["ok"] = True
        except Exception:  # noqa: BLE001 - never expose device or grant details
            return report
        return report
