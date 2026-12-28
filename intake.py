"""Stratum Intake: what Stratum reads from a copy of a site's traffic, as a plugin.

A switch or firewall sends a copy of the traffic (a port mirror, SPAN) to a network card
of the site's connector. Everything that needs that copy belongs to this plugin:

- setting up the mirror on a switch (port_mirror.py),
- the copy of the traffic in Intrusion detection (intrusion.py), whose other half, the
  firewall's logs, works without it,
- Decrypted traffic (decrypted.py) and Call quality (call_quality.py).

Whether it is on is decided for an organization or for single sites (plugins.py). Where it
is off, no connector is told to read a copy and nothing that one still sends is kept. The settings of each site
and what was stored stay, so turning it on again goes on where it stopped. A mirror on a
switch is the switch's own setting: it stays there until somebody removes it, which works
with the plugin off as well.
"""

from db import now, run

KEY = "intake"
NAME = "Stratum Intake"
OFF = "Not used. Stratum Intake reads a copy of the traffic, and it is not turned on for this site."  # fmt: skip


def on(c, tenant, site):
    """Whether this site has the plugin."""
    import plugins

    return plugins.on(c, tenant, KEY, site)


def sites(c, tenant):
    """The names of the sites that have it."""
    import plugins

    return plugins.sites(c, tenant, KEY)


def require(c, user, site=""):
    """404 where the plugin is off, so that its pages answer as if they did not exist."""
    import plugins

    plugins.require(c, user, KEY, site)


def plugin_changed(c, user, tenant, key, before, after):
    """Start or stop the readers, in the transaction that turns the plugin on or off."""
    import intrusion

    for site in sorted(before ^ after):
        where = {"t": tenant, "s": site}
        # Neither the time without it nor what a reader said last is a fault of the engine.
        run(
            c,
            "UPDATE intrusion_sites SET worked=NULL,why=NULL WHERE tenant=:t AND site=:s",
            **where,
        )
        run(
            c,
            """UPDATE decrypted_sites SET status=NULL,updated=NULL,changed=:n
            WHERE tenant=:t AND site=:s AND enabled=1""",
            n=now(),
            **where,
        )
        if site in after:
            intrusion.attach(c, where)


# What decrypted._reader says, in the words of the Plugins page.
STATES = {
    "reading": "running",
    "silent": "waiting",
    "waiting": "waiting",
    "starting": "starting",
    "command": "command",
    "offline": "offline",
    "encrypted": "partial",
    "update": "unsupported",
}


def plugin_state(c, tenant, site):
    """How each connector of a site stands, or of every site ("")."""
    names = [site] if site else sorted(sites(c, tenant))
    return [box for name in names for box in _state(c, tenant, name)]


def _state(c, tenant, site):
    """One connector of a site reads the copy."""
    import connectors
    import decrypted

    where = {"t": tenant, "s": site}
    row = (
        run(
            c,
            """SELECT * FROM decrypted_sites WHERE tenant=:t AND site=:s AND enabled=1""",
            **where,
        )
        .mappings()
        .first()
    )
    out = []
    for k in decrypted._connectors(c, where):
        online = k["session_id"] and (k["last_seen"] or 0) > now() - connectors.OFFLINE_SECONDS  # fmt: skip
        if row and row["connector"] == k["id"]:
            state, text = decrypted._reader(row, k)
            state = STATES.get(state, "failed")
        elif not online:
            state, text = "offline", "The Stratum Sensor is offline."
        elif k["sources"]["reason"] == "windows":
            state, text = "unsupported", "A Stratum Sensor on Windows cannot read network cards. Use one on Linux."  # fmt: skip
        elif row:
            state, text = "off", "Another Stratum Sensor of this site reads the copy."
        elif not k["sources"].get("wide"):
            state, text = "command", f"It may not read network traffic yet. Run this on its computer: {decrypted.CAPTURE}"  # fmt: skip
        else:
            state, text = "off", "Nothing here reads a copy yet. Turn on Intrusion detection, Call quality or Decrypted traffic for this site."  # fmt: skip
        out.append(
            {
                "id": k["id"],
                "name": k["name"],
                "site": site,
                "state": state,
                "text": text,
            }
        )
    return out
