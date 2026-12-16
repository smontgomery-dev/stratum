"""Fixed ChangeGuard device operations for the central worker and site connector.
No database, command transport or API dependencies.
"""

import asyncio
import hashlib
import re
from contextlib import AsyncExitStack
from pathlib import Path

from drivers import permitted

RUN = "show running-config"
XE_TIMER = "show archive config rollback timer"
XE_START = "configure terminal revert timer 1"
XE_COMMIT = "configure confirm"
NX_FILE = "show file bootflash:stratum-guard.cfg"
NX_TIMER = "show config-replace status"
NX_START = "configure replace bootflash:stratum-guard.cfg verbose commit-timeout 60"
NX_COMMIT = "configure replace commit"
BGP = {"nxos": "show bgp summary", "iosxe": "show ip bgp summary"}
READS = {RUN, XE_TIMER, NX_FILE, NX_TIMER, *BGP.values()}


def check(ok):
    if not ok:
        raise ValueError("Guard condition failed")


def clean(reply):
    check(
        isinstance(reply, str)
        and reply.strip()
        and len(reply) < 4194304
        and "--More--" not in reply
        and not re.search(
            r"(?im)^\s*(?:%|error:|invalid command|configure replace failed|rollback failed)",
            reply,
        )
    )
    return reply.replace("\r", "")


def fingerprint(config):
    lines = config.replace("\r", "").splitlines()
    while lines and not lines[0].startswith("version "):
        check(
            not lines[0].strip()
            or lines[0].startswith(
                ("!", "Building configuration", "Current configuration")
            )
        )
        lines.pop(0)
    check(lines)
    text = "\n".join(
        line.rstrip()
        for line in lines
        if not line.startswith("! Last configuration change")
    )
    return hashlib.sha256(text.rstrip().encode()).hexdigest()


def validate_running(device, config):
    p = device["bgp"]
    if p:
        check(
            not re.search(
                r"(?m)^\s*neighbor\s+" + re.escape(p["neighbor"]) + r"(?:\s|$)", config
            )
        )
        for direction in ("in", "out"):
            check(
                re.search(
                    r"(?m)^route-map "
                    + re.escape(p[direction])
                    + r" (?:permit|deny)\b",
                    config,
                )
            )
        check(
            all(
                n == str(p["asn"]) for n in re.findall(r"(?m)^router bgp (\S+)", config)
            )
        )
        check(
            re.search(
                r"(?m)^\s+ip address "
                + re.escape(p["source"])
                + (
                    r"/" + str(p["prefix"])
                    if device["platform"] == "nxos"
                    else " " + re.escape(p["mask"])
                )
                + r"\s*$",
                config,
            )
        )
        if device["platform"] == "iosxe":
            check(
                "no bgp default ipv4-unicast" not in config
                and "address-family " not in config
                and "neighbor ST" + p["neighbor"].replace(".", "_") + " " not in config
            )
    for line in device["lines"]:
        if line.startswith(" channel-group "):
            number = line.split()[1]
            check(
                not re.search(
                    r"(?im)^(?:interface port-channel\s*|\s+channel-group )"
                    + number
                    + r"\b",
                    config,
                )
            )


def idle(status):
    return bool(
        re.fullmatch(
            r"(?i)\s*(?:no rollback confirmed change pending|no rollback timer (?:is )?(?:active|running)|rollback timer is not active|no timed rollback (?:is )?(?:active|pending))\.?\s*",
            status,
        )
    )


def timer(platform, status):
    if platform == "iosxe":
        return bool(
            re.search(r"(?im)^\s*Timer type\s*:\s*absolute timer\s*$", status)
            and re.search(r"(?im)^\s*Timer value\s*:\s*1 min(?:ute)?s?\s*$", status)
        )
    return bool(
        "stratum-guard.cfg" in status
        and re.search(r"(?im)^\s*Status\s*:\s*Success\s*$", status)
        and re.search(
            r"(?im)^\s*Commit timer(?: status)?\s*:\s*(?:running|active|started)\s*$",
            status,
        )
    )


async def execute(session, cmd):
    check(cmd in READS or cmd in (NX_START, NX_COMMIT, XE_COMMIT))
    result = await session.run(
        cmd, check=True, timeout=12 if cmd == NX_START else 4, encoding="utf-8"
    )
    check(not result.stderr)
    if cmd == XE_TIMER and idle(result.stdout.lstrip("% ")):
        return result.stdout.lstrip("% ")
    if cmd in (NX_COMMIT, XE_COMMIT) and not result.stdout.strip():
        return ""
    return clean(result.stdout)


async def prompt(proc, line=None):
    if line is not None:
        proc.stdin.write(line + "\n")
        await proc.stdin.drain()
    text = ""
    async with asyncio.timeout(4):
        while not re.search(r"(?:^|\n)[\w.:/-]+(?:\(config[-\w]*\))?#\s*$", text):
            block = await proc.stdout.read(4096)
            check(block and len(text) < 32768)
            text += block
    return clean(text).strip().splitlines()[-1]


async def ios_stage(session, lines, allowed):
    # Stay in a single terminal context. Verify the native absolute timer before the first edit.
    async with session.create_process(
        term_type="vt100", term_size=(256, 48), encoding="utf-8"
    ) as proc:
        check((await prompt(proc)).endswith("#") and allowed())
        check((await prompt(proc, XE_START)).endswith("(config)#"))
        check(timer("iosxe", await execute(session, XE_TIMER)))
        section = False
        for line in lines:
            check(allowed())
            if not line.startswith(" "):
                if section:
                    check((await prompt(proc, "exit")).endswith("(config)#"))
                section = line.startswith(("interface ", "vlan ", "router bgp "))
            response = await prompt(proc, line.strip())
            check("(config" in response)
        check("(config" not in await prompt(proc, "end"))


def grant_for(grants, row, d, now, verify=False):
    a = grants[d["id"]]
    check(
        all(
            a[k] == v
            for k, v in (
                ("tenant", row["tenant"]),
                ("site", row["site"]),
                ("address", d["address"]),
                ("platform", d["platform"]),
            )
        )
    )
    check(
        a["username"]
        and a["password"]
        and Path(a["known_hosts"]).is_file()
        and permitted(d["address"])
    )
    if not verify:
        check(
            isinstance(a["workflows"], list)
            and a["actor"] == row["actor"]
            and row["kind"] in a["workflows"]
            and a["from"] <= now() < a["until"]
        )
        check(
            d.get("serial")
            and a["serial"] == d["serial"]
            and a["release"] == d["release"]
        )
    return a


def matches_delta(candidate, peer):
    # Section-aware verification in addition to the independent approval hash.
    groups: dict[str, set[str]] = {}
    for line in candidate.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
            groups[section] = set()
        elif line.strip():
            groups[section].add(line.strip())
    for line in peer["lines"]:
        if not line.startswith(" "):
            section = line
            check(line in groups)
        else:
            check(line.strip() in groups[section])


async def phase(row, devices, grants, evidence, connect, authorize, now, advance=None):
    """Remote calls run one phase only. Local execution can advance in-session."""
    verifying = row["state"] == "verifying"
    auth = [grant_for(grants, row, d, now, verifying) for d in devices]

    def allowed():
        authorize(row)
        return all(a["until"] > now() for a in auth) and now() + 4 < row["deadline"]

    if not verifying:
        check(allowed())
    async with AsyncExitStack() as stack:
        sessions = []
        for d, a in zip(devices, auth, strict=True):
            sessions.append(
                await stack.enter_async_context(
                    connect(
                        d["address"],
                        username=a["username"],
                        password=a["password"],
                        known_hosts=a["known_hosts"],
                        config=None,
                        agent_path=None,
                        client_keys=None,
                        preferred_auth="password",
                        login_timeout=5,
                        connect_timeout=5,
                    )
                )
            )
        peers = list(zip(devices, auth, sessions, strict=True))

        async def preflight(d, a, session):
            config = await execute(session, RUN)
            checksum = fingerprint(config)
            if verifying:
                check(checksum == evidence[d["id"]]["before"])
                if d["platform"] == "iosxe":
                    check(idle(await execute(session, XE_TIMER)))
                else:
                    check(
                        not re.search(
                            r"(?i)commit timer(?: status)?\s*:\s*(?:running|active|started)",
                            await execute(session, NX_TIMER),
                        )
                    )
                return
            if row["state"] in ("preflight", "applying"):
                check(a["until"] > now() + 90)
                validate_running(d, config)
                if d["platform"] == "nxos":
                    check(
                        not re.search(
                            r"(?i)commit timer(?: status)?\s*:\s*(?:running|active|started)",
                            await execute(session, NX_TIMER),
                        )
                    )
                    candidate = await execute(session, NX_FILE)
                    check(
                        fingerprint(candidate) == a["candidate"] != checksum
                        and a["baseline"] == checksum
                    )
                    matches_delta(candidate, d)
                else:
                    check(
                        re.search(r"(?m)^archive\s*$", config)
                        and re.search(r"(?m)^ path \S+", config)
                    )
                    check(idle(await execute(session, XE_TIMER)))
                if row["state"] == "applying":
                    check(evidence[d["id"]]["before"] == checksum)
                evidence[d["id"]] = {"before": checksum}
                return
            check(checksum == evidence[d["id"]]["after"])
            check(
                timer(
                    d["platform"],
                    await execute(
                        session, NX_TIMER if d["platform"] == "nxos" else XE_TIMER
                    ),
                )
            )
            if p := d["bgp"]:
                summary = await execute(session, BGP[d["platform"]])
                check(
                    any(
                        len(cols) >= 9
                        and cols[0] == p["neighbor"]
                        and cols[2] == str(p["remote_as"])
                        and cols[-1].isdecimal()
                        for cols in map(str.split, summary.splitlines())
                    )
                )

        async def together(fn):
            async with asyncio.TaskGroup() as group:
                for args in peers:
                    group.create_task(fn(*args))

        await together(preflight)
        if verifying:
            return evidence
        check(allowed())
        if row["state"] == "preflight":
            if advance is None:
                return evidence
            row = advance(row, evidence)
        if row["state"] == "applying":

            async def apply(d, a, session):
                nx = d["platform"] == "nxos"
                check(
                    fingerprint(await execute(session, RUN))
                    == evidence[d["id"]]["before"]
                )
                if nx:
                    check(
                        fingerprint(await execute(session, NX_FILE)) == a["candidate"]
                        and allowed()
                    )
                    await execute(session, NX_START)
                else:
                    await ios_stage(session, d["lines"], allowed)
                check(
                    timer(
                        d["platform"],
                        await execute(session, NX_TIMER if nx else XE_TIMER),
                    )
                )
                after = fingerprint(await execute(session, RUN))
                check(
                    after != evidence[d["id"]]["before"]
                    and (not nx or after == a["candidate"])
                )
                evidence[d["id"]]["after"] = after

            async with asyncio.timeout(24):
                await together(apply)
            check(allowed())
            return evidence
        check(row["state"] == "committing")

        async def confirm(d, a, session):
            nx = d["platform"] == "nxos"
            check(allowed())
            await execute(session, NX_COMMIT if nx else XE_COMMIT)
            status = await execute(session, NX_TIMER if nx else XE_TIMER)
            check(not timer(d["platform"], status))
            if nx:
                check(
                    re.search(
                        r"(?im)^\s*Commit status\s*:\s*(?:committed|success|completed)\s*$",
                        status,
                    )
                )
            else:
                check(idle(status))
            check(
                fingerprint(await execute(session, RUN)) == evidence[d["id"]]["after"]
            )

        await together(confirm)
        return evidence
