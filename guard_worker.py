"""Opt-in ChangeGuard executor. Device timers, never browser timers, protect running config."""

import asyncio
import hashlib
import json
import logging
import os
import re
from contextlib import AsyncExitStack
from pathlib import Path

import asyncssh

import changeguard as guard
import db
import tenancy
from db import now, run, vault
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


def grant_for(grants, row, d, verify=False):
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
            a["actor"] == row["actor"]
            and row["kind"] in a["workflows"]
            and a["from"] <= now() < a["until"]
        )
        check(
            d.get("serial")
            and a["serial"] == d["serial"]
            and a["release"] == d["release"]
        )
    return a


def current(c, row, plan):
    check(
        guard.enabled()
        and run(
            c,
            "SELECT 1 FROM change_plans p JOIN guard_runs r ON p.id=r.plan_id WHERE p.id=:i AND p.state=:s AND r.deadline>:t",
            i=row["id"],
            s=row["state"],
            t=now(),
        ).first()
    )
    account = (
        run(c, "SELECT name,role FROM users WHERE name=:a", a=row["actor"])
        .mappings()
        .first()
    )
    check(account)
    user = tenancy.context(c, dict(account), row["tenant"])
    check(
        user["role"] == "admin" and (not user["scope"] or user["scope"] == row["site"])
    )
    check(not guard.eligibility(c, user, plan))
    for d in plan["devices"]:
        r = run(
            c,
            """SELECT address,collector,platform,latest FROM devices JOIN guard_locks ON device=id
            WHERE plan_id=:i AND id=:d AND tenant=:t AND site=:s""",
            i=row["id"],
            d=d["id"],
            t=row["tenant"],
            s=row["site"],
        ).first()
        check(
            r
            and r.address == d["address"]
            and r.platform == d["platform"]
            and r.collector == d["collector"] == os.getenv("COLLECTOR", "local")
        )
        sample = json.loads(r.latest)
        check(
            sample["status"] == "online"
            and all(sample.get(k) == d[k] for k in ("serial", "release", "model"))
        )
        if row["state"] == "preflight":
            check(
                sample["stamp"] == d["stamp"]
                and now() - d["stamp"]
                <= max(300, int(os.getenv("INTERVAL", "120")) * 2)
            )


def reserve():
    with db.engine.begin() as c:
        guard.expire(c)
        job = (
            run(
                c,
                guard.JOIN
                + """ WHERE state IN ('queued','confirming') OR (state='reverting' AND verify_after<=:n)
          ORDER BY CASE state WHEN 'confirming' THEN 0 WHEN 'reverting' THEN 1 ELSE 2 END,stamp LIMIT 1""",
                n=now(),
            )
            .mappings()
            .first()
        )
        if not job:
            return None
        state = {
            "queued": "preflight",
            "confirming": "committing",
            "reverting": "verifying",
        }[job["state"]]
        deadline = job["deadline"] if state == "committing" else now() + 30
        if guard.transition(c, job, state, deadline=deadline):
            return guard.fetch(c, job["id"])
    return None


def save(row, state, **kw):
    with db.engine.begin() as c:
        check(guard.transition(c, row, state, **kw))
        return guard.fetch(c, row["id"])


async def operate(job, grants, connect=asyncssh.connect):
    row = job
    verifying = row["state"] == "verifying"
    try:
        plan = guard.decode(row)
        devices = plan["devices"]
        auth = [grant_for(grants, row, d, verifying) for d in devices]

        def allowed():
            with db.engine.connect() as c:
                current(c, row, plan)
            return all(a["until"] > now() for a in auth) and now() + 4 < row["deadline"]

        if not verifying:
            check(allowed())
        evidence = (
            json.loads(vault().decrypt(row["evidence"].encode()))
            if row["evidence"]
            else {}
        )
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
                if row["state"] == "preflight":
                    check(a["until"] > now() + 90)
                    validate_running(d, config)
                    if d["platform"] == "nxos":
                        import vpc_worker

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
                        vpc_worker.matches_delta(candidate, d)
                    else:
                        check(
                            re.search(r"(?m)^archive\s*$", config)
                            and re.search(r"(?m)^ path \S+", config)
                        )
                        check(idle(await execute(session, XE_TIMER)))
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
                save(row, "rolled_back")
                return
            check(allowed())
            if row["state"] == "preflight":
                row = save(
                    row,
                    "applying",
                    deadline=now() + guard.WINDOW,
                    verify_after=now() + 90,  # stage budget + native timer + slack
                    evidence=evidence,
                )

                async def apply(d, a, session):
                    nx = d["platform"] == "nxos"
                    check(
                        fingerprint(await execute(session, RUN))
                        == evidence[d["id"]]["before"]
                    )
                    if nx:
                        check(
                            fingerprint(await execute(session, NX_FILE))
                            == a["candidate"]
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
                save(row, "pending", evidence=evidence)
                return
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
                    fingerprint(await execute(session, RUN))
                    == evidence[d["id"]]["after"]
                )

            await together(confirm)
            save(row, "confirmed")
    except Exception:  # noqa: BLE001 - no command replies or credentials in errors
        with db.engine.begin() as c:
            if verifying:
                guard.transition(
                    c,
                    row,
                    "uncertain",
                    reason="Original configuration not verified on every switch. Keep devices reserved and check recovery access.",
                )
            elif row["state"] == "preflight":
                guard.transition(
                    c,
                    row,
                    "rejected",
                    reason="Preflight failed. Verify grants, SSH trust, release, poll freshness, policy names and rollback support.",
                )
            else:
                guard.transition(
                    c,
                    row,
                    "reverting",
                    reason="Verification or transport failed. Awaiting device rollback checks.",
                )


async def main():
    db.init()
    path = Path(os.environ["STRATUM_GUARD_GRANTS"])
    while True:
        try:
            grants = json.loads(path.read_text(encoding="utf-8"))
            job = reserve()
            if job:
                await operate(job, grants)
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).error(
                "Guard worker unavailable. Check grants and database."
            )
        await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())
