"""Optional isolated lab executor. No entry point from the poller or API process."""

import asyncio
import hashlib
import json
import os
import re
from contextlib import AsyncExitStack
from pathlib import Path

import asyncssh

import db
import vpc
from drivers import permitted

RUNNING = "show running-config"
CANDIDATE = "show file bootflash:stratum-vpc.cfg"
STATUS = "show config-replace status"
HEALTH = "show vpc brief"
STAGE = "configure replace bootflash:stratum-vpc.cfg verbose commit-timeout 60"
COMMIT = "configure replace commit"


def require(condition):
    if not condition:
        raise ValueError("Lab verification failed")


def checksum(text):
    # Exclude only NX-OS's volatile leading command/time header.
    lines = text.replace("\r", "").splitlines()
    while lines and (not lines[0].strip() or lines[0].startswith("!")):
        lines.pop(0)
    require(lines and lines[0].startswith("version "))
    return hashlib.sha256("\n".join(lines).rstrip().encode()).hexdigest()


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
            require(line in groups)
        else:
            require(line.strip() in groups[section])


async def command(session, cmd):
    require(cmd in (RUNNING, CANDIDATE, STATUS, HEALTH, STAGE, COMMIT))
    result = await session.run(
        cmd, check=True, timeout=15 if cmd == STAGE else 4, encoding="utf-8"
    )
    output = result.stdout
    require(
        output.strip()
        and not result.stderr
        and not re.search(
            r"(?im)^\s*(?:%|ERROR:|Invalid command|configure replace failed|rollback failed)",
            output,
        )
    )
    return output


def armed(status):
    return bool(
        re.search(r"(?im)^\s*Status\s*:\s*Success\s*$", status)
        and re.search(
            r"(?im)^\s*Commit timer(?: status)?\s*:\s*(?:running|active|started)\s*$",
            status,
        )
        and "stratum-vpc.cfg" in status
    )


async def ready(session, setup, approval):
    require(armed(await command(session, STATUS)))
    require(checksum(await command(session, RUNNING)) == approval["candidate"])
    output = await command(session, HEALTH)
    for pattern in (
        rf"vPC domain id\s*:\s*{setup['domain']}",
        r"Peer status\s*:\s*peer adjacency formed ok",
        r"vPC keep-alive status\s*:\s*peer is alive",
        r"Configuration consistency status\s*:\s*success",
        r"Per-vlan consistency status\s*:\s*success",
        r"Type-2 consistency status\s*:\s*success",
    ):
        require(re.search(r"(?im)^[ \t]*" + pattern + r"[ \t]*$", output))
    require(re.search(rf"(?im)^\s*1\s+Po{setup['channel']}\s+up\b", output))


def reserve(digest):
    with db.engine.begin() as c:
        vpc.expire(c)
        row = (
            db.run(
                c,
                """SELECT * FROM vpc_changes WHERE mode='lab' AND digest=:digest
            AND (status IN ('queued','confirming') OR (status='reverting' AND deadline<=:t))
            ORDER BY created LIMIT 1""",
                digest=digest,
                t=db.now(),
            )
            .mappings()
            .first()
        )
        if not row:
            return None
        if row["status"] == "reverting":
            return dict(row)
        new = "applying" if row["status"] == "queued" else "committing"
        deadline = db.now() + 90 if new == "applying" else row["deadline"]
        if vpc.transition(c, row, new, deadline=deadline):
            return dict(row, status=new, deadline=deadline)
    return None


def save(row, state, states, deadline=None):
    with db.engine.begin() as c:
        return vpc.transition(
            c, row, state, deadline=deadline, left=states[0], right=states[1]
        )


def current(row):
    with db.engine.connect() as c:
        return bool(
            db.run(
                c,
                """SELECT id FROM vpc_changes WHERE id=:id AND status=:status
            AND deadline>:t""",
                id=row["id"],
                status=row["status"],
                t=db.now(),
            ).first()
        )


async def operate(row, manifest):
    """Both devices own their revert timers. A lost SSH reply is never proof of success."""
    plan = json.loads(row["plan"])
    setup = plan["setup"]
    phase = row["status"]
    states = [row["left_state"], row["right_state"]]
    touched = phase != "applying"
    try:
        require(
            row["digest"]
            == manifest["digest"]
            == vpc.fingerprint(
                {k: v for k, v in plan.items() if k not in ("digest", "lab")}
            )
        )
        require(plan["lab"] and row["mode"] == "lab" and len(manifest["peers"]) == 2)
        if phase != "reverting":
            require(manifest["expires"] > db.now() + vpc.WINDOW)
        async with AsyncExitStack() as stack:
            sessions = []
            for peer, auth in zip(plan["peers"], manifest["peers"], strict=True):
                require(peer["id"] == auth["id"] and peer["address"] == auth["address"])
                require(
                    permitted(peer["address"])
                    and peer["collector"] == os.getenv("COLLECTOR", "local")
                )
                require(
                    Path(auth["known_hosts"]).is_file()
                    and bool(auth["username"])
                    and bool(auth["password"])
                )
                sessions.append(
                    await stack.enter_async_context(
                        asyncssh.connect(
                            peer["address"],
                            username=auth["username"],
                            password=auth["password"],
                            known_hosts=auth["known_hosts"],
                            config=None,
                            agent_path=None,
                            client_keys=None,
                            preferred_auth="password",
                            login_timeout=5,
                            connect_timeout=5,
                        )
                    )
                )
            if phase == "reverting":
                for i, session in enumerate(sessions):
                    baseline = manifest["peers"][i]["baseline"]
                    states[i] = (
                        "Restored"
                        if checksum(await command(session, RUNNING)) == baseline
                        else "Check peer"
                    )
                save(
                    row,
                    "rolled_back"
                    if states == ["Restored", "Restored"]
                    else "uncertain",
                    states,
                )
                return
            if phase == "applying":
                for i, session in enumerate(sessions):
                    auth = manifest["peers"][i]
                    running = await command(session, RUNNING)
                    require(
                        checksum(running) == auth["baseline"]
                        and not re.search(r"(?im)^vpc domain ", running)
                    )
                    require(
                        not re.search(
                            rf"(?im)^interface port-channel{setup['channel']}\s*$",
                            running,
                        )
                    )
                    candidate = await command(session, CANDIDATE)
                    require(
                        checksum(candidate) == auth["candidate"]
                        and auth["candidate"] != auth["baseline"]
                    )
                    matches_delta(candidate, plan["peers"][i])
                    del running, candidate
                deadline = db.now() + vpc.WINDOW
                for i, session in enumerate(sessions):
                    require(current(row) and db.now() + 20 < deadline)
                    auth = manifest["peers"][i]
                    require(
                        checksum(await command(session, RUNNING)) == auth["baseline"]
                    )
                    require(
                        checksum(await command(session, CANDIDATE)) == auth["candidate"]
                    )
                    states[i] = "Verifying timer"
                    require(save(row, phase, states))
                    touched = True
                    await command(session, STAGE)
                    require(armed(await command(session, STATUS)))
                    states[i] = "Timer armed"
                    require(save(row, phase, states))
                require(db.now() + 5 < deadline)
                save(row, "pending", states, deadline)
                return
            require(phase == "committing")
            await asyncio.gather(
                *(
                    ready(session, setup, manifest["peers"][i])
                    for i, session in enumerate(sessions)
                )
            )
            for i, session in enumerate(sessions):
                require(armed(await command(session, STATUS)))
                require(current(row) and db.now() + 5 < row["deadline"])
                await command(session, COMMIT)
                status = await command(session, STATUS)
                require(
                    re.search(
                        r"(?im)^\s*Commit status\s*:\s*(?:committed|success|completed)\s*$",
                        status,
                    )
                    and not armed(status)
                )
                require(
                    checksum(await command(session, RUNNING))
                    == manifest["peers"][i]["candidate"]
                )
                states[i] = "Confirmed"
                require(save(row, phase, states))
            save(row, "confirmed", states)
    except Exception:  # noqa: BLE001 - lost transport is never proof of a rollback
        # Never persist command text, config contents, secrets or vendor errors.
        if phase == "reverting":
            save(row, "uncertain", states)
        elif touched:
            save(row, "reverting", states, db.now() + 65)
        else:
            save(row, "rejected", ["Unchanged", "Unchanged"])


async def main():
    path = Path(os.environ["STRATUM_VPC_LAB_MANIFEST"])
    db.init()
    while True:
        approval = json.loads(path.read_text(encoding="utf-8"))
        job = reserve(approval["digest"])
        if job:
            await operate(job, approval)
        await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())
