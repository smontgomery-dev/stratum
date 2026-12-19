"""Turn on the remote console for one switch without editing grant files by hand.

``./stratumctl console-grant SWITCH`` runs this in a one-off API container with the
install's ``console-secrets`` folder mounted at /grant-out. It finds the switch, reads
its SSH host key (sending no login), asks the administrator to confirm the key's
fingerprint, asks for the console login, and writes the gateway's ``grants.json``
and ``known_hosts`` (see docs/routing.md, "Enable an interactive session").

Prompts and messages go to stderr. Nothing secret is printed or logged.
"""

import argparse
import asyncio
import getpass
import json
import os
import sys
from pathlib import Path

import asyncssh

import db
from drivers import permitted, ssh_algorithms

OUT = Path(os.getenv("GRANT_OUT", "/grant-out"))
# The paths the API container sees (compose.yaml mounts ./console-secrets there).
MOUNTED = "/console-secrets"
API_UID = 10001
DAY = 86400


def say(text=""):
    print(text, file=sys.stderr)


def find(c, name):
    """The switch by name or management IP, with what decides whether the gateway can reach it."""
    rows = (
        db.run(
            c,
            """SELECT id,name,address,site,tenant,platform,collector,parent,
            EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=devices.tenant
                   AND r.site=devices.site) AS remote
            FROM devices WHERE name=:n OR address=:n""",
            n=name,
        )
        .mappings()
        .all()
    )
    return rows[0] if len(rows) == 1 else None


def admins(c, wanted):
    names = [
        r.name
        for r in db.run(c, "SELECT name FROM users WHERE role='admin' ORDER BY name")
    ]
    if wanted:
        return [n for n in names if n == wanted]
    return names


def problem(row):
    """Why the API's console gateway cannot open this device, or None."""
    if row["parent"] or row["platform"] in ("aos8", "c9800", "unifi"):
        return "This device has no SSH console in Stratum."
    if row["remote"] or row["collector"] != os.getenv("COLLECTOR", "local"):
        return (
            "This switch's site is polled by a site connector. The remote console only "
            "reaches switches the Stratum server polls itself."
        )
    if not permitted(row["address"]):
        return "The switch address is outside this server's management networks."
    return None


async def host_key(address, port=22):
    """The key the console gateway will be offered, under the same algorithm policy."""
    policy = ssh_algorithms()
    options = {
        k: policy[k] for k in ("kex_algs", "server_host_key_algs") if k in policy
    }
    key = await asyncio.wait_for(
        asyncssh.get_server_host_key(address, port, config=None, **options), 15
    )
    if key is None:
        raise asyncssh.Error(0, "no host key")
    return key


def known_hosts_line(address, key):
    kind, blob = key.export_public_key("openssh").decode().split()[:2]
    return f"{address} {kind} {blob}"


def merge_grants(existing, device_id, entries):
    kept = [g for g in existing if g.get("device") != device_id]
    return kept + entries


def merge_known_hosts(text, address, line):
    kept = [
        entry
        for entry in text.splitlines()
        if entry.strip() and entry.split()[0] != address
    ]
    return "\n".join([*kept, line]) + "\n"


def write(path, text):
    """Readable by the API user only: the file holds console passwords."""
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    try:
        os.chown(temporary, API_UID, API_UID)
    except PermissionError:
        pass
    temporary.chmod(0o600)
    temporary.replace(path)


def ask(prompt, secret=False):
    if secret:
        return getpass.getpass(prompt, stream=sys.stderr)
    sys.stderr.write(prompt)
    sys.stderr.flush()
    return sys.stdin.readline().strip()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="stratumctl console-grant")
    parser.add_argument("switch", help="Switch name or management IP")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--for", dest="actor", default="", help="Stratum user")
    parser.add_argument("--observe", action="store_true", help="Read-only label")
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= 365:
        parser.error("--days must be 1 to 365")

    with db.engine.connect() as c:
        row = find(c, args.switch)
        if not row:
            say(f"No single switch named or addressed {args.switch!r}.")
            return 2
        actors = admins(c, args.actor)
    grants_path, hosts_path = OUT / "grants.json", OUT / "known_hosts"
    try:
        existing = json.loads(grants_path.read_text(encoding="utf-8"))
        if not isinstance(existing, list):
            existing = []
    except (OSError, ValueError):
        existing = []

    if args.remove:
        write(grants_path, json.dumps(merge_grants(existing, row["id"], []), indent=2))
        say(f"Console access to {row['name']} removed.")
        return 0
    reason = problem(row)
    if reason:
        say(reason)
        return 3
    if not actors:
        say("No Stratum administrator matches. Use --for with an administrator's name.")
        return 2

    say(f"Switch {row['name']} at {row['address']} (site {row['site']}).")
    try:
        key = asyncio.run(host_key(row["address"]))
    except (OSError, TimeoutError, asyncssh.Error) as exc:
        say(
            f"Could not read the SSH host key from {row['address']}: {type(exc).__name__}."
        )
        say("Check that SSH is enabled on the switch and reachable from this server.")
        return 4
    say("SSH host key fingerprint: " + key.get_fingerprint("sha256"))
    say(
        "Compare it with what PuTTY showed the first time you connected "
        "(PuTTY: right-click the title bar, Event Log, 'Host key fingerprint')."
    )
    if ask("Is it the same? Type yes to trust it: ").lower() != "yes":
        say("Nothing changed.")
        return 1
    username = ask("SSH username for the console: ")
    password = ask("SSH password (not shown): ", secret=True)
    if not username or not password:
        say("A username and password are required. Nothing changed.")
        return 1

    expires = db.now() + args.days * DAY
    entries = [
        {
            "tenant": row["tenant"],
            "actor": actor,
            "device": row["id"],
            "address": row["address"],
            "site": row["site"],
            "expires": expires,
            "access": "observe" if args.observe else "configure",
            "username": username,
            "password": password,
            "known_hosts": f"{MOUNTED}/known_hosts",
        }
        for actor in actors
    ]
    try:
        hosts = hosts_path.read_text(encoding="utf-8")
    except OSError:
        hosts = ""
    write(
        hosts_path,
        merge_known_hosts(hosts, row["address"], known_hosts_line(row["address"], key)),
    )
    write(grants_path, json.dumps(merge_grants(existing, row["id"], entries), indent=2))
    say(
        f"Console access to {row['name']} granted to {', '.join(actors)} "
        f"for {args.days} days."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
