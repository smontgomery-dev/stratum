"""Local worker. Remote deployments are claimed exclusively by the hub."""

import asyncio
import json
import logging
import os
from pathlib import Path

import asyncssh  # noqa: F401 - connections go through drivers.ssh_connect; tests patch asyncssh.connect here

import changeguard as guard
import db
import tenancy
from db import now, run, vault
from drivers import ssh_connect
from guard_device import check, phase


def current(c, row, plan, remote=None):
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
        run(
            c,
            "SELECT name,role FROM users WHERE name=:a AND disabled IS NULL",
            a=row["actor"],
        )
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
            and r.collector
            == d["collector"]
            == (remote["collector"] if remote else os.getenv("COLLECTOR", "local"))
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
                + """ WHERE r.connector IS NULL AND (state IN ('queued','confirming') OR (state='reverting' AND verify_after<=:n))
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


async def operate(job, grants, connect=ssh_connect):
    row = job
    verifying = row["state"] == "verifying"
    try:
        plan = guard.decode(row)

        check(row["connector"] is None)

        def authorize(current_row):
            with db.engine.connect() as c:
                current(c, current_row, plan)

        def advance(previous, evidence):
            nonlocal row
            row = save(
                previous,
                "applying",
                deadline=now() + guard.WINDOW,
                verify_after=now() + 90,
                evidence=evidence,
            )
            return row

        evidence = (
            json.loads(vault().decrypt(row["evidence"].encode()))
            if row["evidence"]
            else {}
        )

        result = await phase(
            row, plan["devices"], grants, evidence, connect, authorize, now, advance
        )
        if verifying:
            save(row, "rolled_back")
        elif row["state"] == "applying":
            save(row, "pending", evidence=result)
        else:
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
