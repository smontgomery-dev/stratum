# Stratum Deception

**Stratum Deception** is a [plugin](plugins.md) for your Stratum Sensors. It puts fake services beside a site's Stratum Sensor: a file share, an old sign-in page and Telnet. Nobody has a reason to use them, so a single connection is a strong sign that somebody, or some malware, is looking around inside the network.

![Stratum Deception](decoys.png)

| Decoy | Port | What a visitor sees |
|---|---|---|
| File share | TCP 445 | A Windows file server that refuses every sign-in |
| Sign-in page | TCP 80 | A plain page that asks for a user name and password, and never accepts them |
| Telnet | TCP 23 | A text sign-in, as on forgotten equipment. It never accepts one |

## Turn them on

It needs a Stratum Sensor on Linux, as a service or in Docker. Windows Stratum Sensors cannot run decoys yet.

1. **Administration → Plugins**, **Stratum Deception**: choose every site or some. **Security → Deception** appears in the menu. A site that had decoys before this was a plugin has it already, with its settings and history.
2. All three decoys start with default settings. **Change** at the site picks the decoys and a name that fits your other servers.
3. Decoys answer the site's management networks. If your clients are in other networks, add those too.
4. Run the line that the page shows on the Stratum Sensor's computer, once: `sudo STRATUM_DECOYS=1 sh /opt/stratum-site/install.sh`. Later changes on the page need nothing more. `STRATUM_DECOYS=0` removes the decoys from that computer. A [Stratum box](connector-box.md) set up from the box kit needs no line: decoys are allowed there from the start and stay closed until the site has the plugin.
5. The page says **Listening**, and where. To try it, open `http://<that address>` on another computer of the site. It shows up on the page within a minute.

If a port is already in use on that computer, the page says which. The other decoys work without it.

## When somebody touches one

The page names the device, says which decoys it reached, whether a sign-in was tried and with which Windows account, and what to do. From there, find the device, put it in [quarantine](auto-quarantine.md), or mark it as handled. It comes back if the device does it again.

A sign-in attempt is more serious than a connection and is listed first. If an account of yours was used, change its password: somebody has it, or is guessing it.

**Alerts** use the way the site already sends its other ones: choose it when you turn decoys on, or later on the page. There is one alert per device, not one per connection. Stratum also warns when decoys that were on stop listening for an hour.

**See every visit** opens one visitor:

- **What it looks like**, in plain words: guessing passwords, a program instead of a person, a known scanner, a search for files with passwords, or a check for open ports.
- **Who it is**: address, MAC address, where it is connected, what it calls itself, its Windows version, its program and the accounts it tried. The last ones are what the visitor says about itself, and it can lie.
- **Every visit**: when, which decoy, what it did, how long and at which Stratum Sensor.
- **Also seen elsewhere**: other sites where the same MAC address, computer name or account turned up. Names that exist everywhere, such as `administrator`, do not count. An administrator of one site does not see other sites.

The page also has the visits per day, every Windows account that somebody tried, and each decoy with its address and its last visit.

A decoy describes the first visits of a burst and only counts the rest, so that a flood cannot fill anything. Stratum keeps at most 20,000 visits per site, for as long as **Overview → History** says.

**An older Stratum Sensor installation** keeps its decoys and counts connections, sign-ins and accounts as before. Single visits are described once its installation is updated.

## What does not count

- **Stratum's own scans** of the network, from this site's Stratum Sensors, and anything from the Stratum Sensor's own computer.
- **Approved scanners.** A vulnerability scanner, an inventory tool or a monitoring server reaches every address and would show up each time. Choose **It is our scanner**, or add its address, or a small network of up to 256 addresses. That also settles what it did before. Whoever takes over that computer goes unnoticed too, so approve only what you know.

## Passwords

Somebody may type a real password into a decoy. **It is never stored, logged or sent to Stratum**, not even in scrambled form:

- The sign-in page does not submit the password field. If a program sends one anyway, the content of the request is dropped unread.
- On Telnet, the decoy only watches for the Enter key.
- Of a Windows sign-in, only the names of the account and the computer and the Windows version are read. The proof of the password is not.
- What a visitor asked for is not kept either, only its kind, such as "files that hold passwords".

Stratum keeps the address, the time and length of a visit, the decoy, how often a sign-in was tried, the names of Windows accounts and computers, the Windows version, and words from a fixed list for what the visitor did and which program it says it is.

## Why it is no way into the Stratum Sensor

The Stratum Sensor's computer also handles logs and traffic, so the decoys are kept apart from all of it. Two small programs (`decoy.py`) run beside the Stratum Sensor, and neither can do much:

| | On the network | Can reach |
|---|---|---|
| **The door** | Opens the ports on the computer's private addresses. It never connects to anything | Bytes it passes on unread, and the Stratum Sensor's question which decoys to open |
| **The player** | None at all | One connection's bytes, from the door. No files of the Stratum Sensor, no keys, no secrets, no rights |

The part that a visitor talks to is the player. Taking it over gives an attacker an empty room without a network. Both have a read-only file system and limits on memory and processes, a connection lasts at most 60 seconds, and at most 32 run at a time, 4 per address.

**Never from the internet.** The door listens on private addresses only and gives no answer to an address that is not private. If such connections arrive, the page says that something forwards the port. Addresses outside the site's networks get no answer either, but the page still names them.

Without a word from the Stratum Sensor for 10 minutes, the door closes the ports. What it noticed waits in memory, for up to 200 devices, and is never written to that computer's disk. A restart of the computer in that time loses it.

## Limits

- A decoy only notices who comes to its address. Somebody who goes straight to a real server is not seen.
- When a router or firewall between a client and the decoy hides addresses (NAT), the page names that device and not the client.
- An empty list says something only while the page says **Listening**.

## Turn them off

**Turn off** on the page stops the decoys of a site. Removing the plugin under **Administration → Plugins** stops them too and hides the page. Either way the settings and the history stay.

## What was tested

Single visits, in December 2026: Nmap, smbclient, impacket, curl and Telnet from another network on one Linux computer. A test password was in no output. An old installation with a new Stratum Sensor, and the other way around, kept listening and counting.

Real programs against the running decoys: two Windows file-sharing clients (impacket and smbprotocol), curl and Telnet. Both ways to run it, Docker and a Linux service on Ubuntu 24.04, in containers: a visitor is reported, the password is not in any log or file, and the player cannot reach a network, a key or the Stratum Sensor's files. Not yet run at a real site or with Windows' own file browser.

## For developers

- `decoy.py`: `door`, `play` and `Link` (used by `connector.py`). `decoys.py`: settings, what arrives, alerts, API. `decoys.js`: the page. `decoys.visitor` is `GET /decoys/visitor`. Migrations 156, 169 (plugins) and 171 (visits). `decoy.py` belongs to the signed installation: its changes reach a site with the next signed one, not with the normal update.
- `decoys.incident_events(c, tenant, since, until)` for incidents, `decoys.open_ports(c, tenant, site)` for the subnet scan, so that a decoy is not reported as an open port, and `GET /decoys/summary` for the Security overview.
- Tests: `test_decoys.py`, and `tests/deception_app.py` for the page in Chromium.
