# Security: decoys

**Security → Decoys** puts fake services beside a site's Stratum Sensor: a file share, an old sign-in page and Telnet. Nobody has a reason to use them, so a single connection is a strong sign that somebody, or some malware, is looking around inside the network.

![Decoys](decoys.png)

| Decoy | Port | What a visitor sees |
|---|---|---|
| File share | TCP 445 | A Windows file server that refuses every sign-in |
| Sign-in page | TCP 80 | A plain page that asks for a user name and password, and never accepts them |
| Telnet | TCP 23 | A text sign-in, as on forgotten equipment. It never accepts one |

## Turn them on

It needs a Stratum Sensor on Linux, as a service or in Docker. Windows Stratum Sensors cannot run decoys yet.

1. **Security → Decoys**, **Turn on** at the site. Choose the decoys and a name that fits your other servers. Only administrators see this page.
2. Decoys answer the site's management networks. If your clients are in other networks, add those too.
3. Run the line that the page shows on the Stratum Sensor's computer, once: `sudo STRATUM_DECOYS=1 sh /opt/stratum-site/install.sh`. Later changes on the page need nothing more. `STRATUM_DECOYS=0` removes the decoys from that computer. A [Stratum box](connector-box.md) set up from the box kit needs no line: decoys are allowed there from the start and stay closed until you turn them on.
4. The page says **Listening**, and where. To try it, open `http://<that address>` on another computer of the site. It shows up on the page within a minute.

If a port is already in use on that computer, the page says which. The other decoys work without it.

## When somebody touches one

The page names the device, says which decoys it reached, whether a sign-in was tried and with which Windows account, and what to do. From there, find the device, put it in [quarantine](auto-quarantine.md), or mark it as handled. It comes back if the device does it again.

A sign-in attempt is more serious than a connection and is listed first. If an account of yours was used, change its password: somebody has it, or is guessing it.

**Alerts** use the way the site already sends its other ones: choose it when you turn decoys on, or later on the page. There is one alert per device, not one per connection. Stratum also warns when decoys that were on stop listening for an hour.

## What does not count

- **Stratum's own scans** of the network, from this site's Stratum Sensors, and anything from the Stratum Sensor's own computer.
- **Approved scanners.** A vulnerability scanner, an inventory tool or a monitoring server reaches every address and would show up each time. Choose **It is our scanner**, or add its address, or a small network of up to 256 addresses. That also settles what it did before. Whoever takes over that computer goes unnoticed too, so approve only what you know.

## Passwords

Somebody may type a real password into a decoy. **It is never stored, logged or sent to Stratum**, not even in scrambled form:

- The sign-in page does not submit the password field. If a program sends one anyway, the content of the request is dropped unread.
- On Telnet, the decoy only watches for the Enter key.
- Of a Windows sign-in, only the account's name is read. The proof of the password is not.

Stratum keeps the address, the time, the decoy, how often a sign-in was tried, and the names of Windows accounts.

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

## What was tested

Real programs against the running decoys: two Windows file-sharing clients (impacket and smbprotocol), curl and Telnet. Both ways to run it, Docker and a Linux service on Ubuntu 24.04, in containers: a visitor is reported, the password is not in any log or file, and the player cannot reach a network, a key or the Stratum Sensor's files. Not yet run at a real site or with Windows' own file browser.

## For developers

- `decoy.py`: `door`, `play` and `Link` (used by `connector.py`). `decoys.py`: settings, what arrives, alerts, API. `decoys.js`: the page. Migration 156.
- `decoys.incident_events(c, tenant, since, until)` for incidents, `decoys.open_ports(c, tenant, site)` for the subnet scan, so that a decoy is not reported as an open port, and `GET /decoys/summary` for the Security overview.
- Tests: `test_decoys.py`.
