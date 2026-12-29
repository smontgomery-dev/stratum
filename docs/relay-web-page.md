# The relay's own page at the site

Every Stratum Relay serves a small page to its own site, on **TCP 447** over HTTPS. It is for somebody standing at the site: see whether the relay reaches Stratum, test the connection step by step, set a proxy, read the relay's log, restart it. The page is the same on a relay from Stratum's image, on Ubuntu and on Windows.

Open `https://<address of the relay>:447` from a computer at the site. The address is in Stratum under **Relays ›** the relay **› Its own page at the site**.

The relay made its certificate itself, so a browser warns the first time. Compare the SHA-256 fingerprint the browser shows with the one on the relay's page in Stratum.

## Signing in

There are two ways, and the page offers both.

**With a Stratum account.** For an administrator of the organization or of the relay's site. The page sends the browser to Stratum, where the administrator signs in as always (with multi-factor and single sign-on, if they are set) and says yes. Stratum sends the browser back to the relay with a code for one use. The Stratum password is never typed on the relay and never reaches it. This needs the relay to be connected to Stratum, and Stratum to be served over HTTPS.

**With the relay's own sign-in.** The user is `relay`. The password is shown in Stratum: **Show sign-in** on the relay's page there, for an administrator of the organization. It changes every 12 hours, at 00:00 and 12:00 UTC; the one from before still counts for 30 minutes. **Change now** makes it new at once. Stratum notes in the audit log who looked at it.

The own sign-in also works while the relay cannot reach Stratum, which is when the page is needed most. For that the relay holds fingerprints (SHA-256) of the passwords of the next 30 days, never a password. A relay that was away from Stratum for more than 30 days takes no own sign-in until it is connected again.

## What the page does

| Part | What it is |
|---|---|
| Status | Connected or not and since when, Stratum Core, site, serial number, address, version, what it listens on |
| Connection test | Address, DNS or proxy, the TCP connection and TLS to Stratum, one after the other, and which step fails |
| Settings | A proxy to reach Stratum, and the address devices send their logs to. In force after the next restart of the relay software |
| Network address | On a relay from Stratum's image: automatic (DHCP) or a fixed address with subnet mask, router, DNS servers and the network socket. See below |
| Log | What the relay software says about itself, the same lines as **Logs** in Stratum |
| Restart | The relay software, and on a relay from Stratum's image the whole relay |

Not on the page, on purpose: which Stratum Core the relay belongs to, passwords of devices (the relay has none) and a command line. What a relay does at its site (which devices it reads, the ports it receives on, DNS blocking, lists for firewalls) is set in Stratum and reaches the relay by itself.

### The network address of a relay from Stratum's image

Such a relay has no accounts and no command line, so until now its address could only be set with a keyboard at its own screen ([connector-box.md](connector-box.md)). The page does the same, with the same checks:

1. Choose **Fixed address** or **Automatic (DHCP)** and **Use these settings**.
2. The relay tries the settings for up to a minute. They stay only if it reaches Stratum with them. Otherwise the old ones come back by themselves, also after a power cut in the middle, and the page says why.
3. With a new address the page is at `https://<new address>:447`. Sign in again there; the browser warns once more, because the certificate names the new address.

On Ubuntu and Windows the network belongs to the computer and is not shown. A relay from the image whose install is from before 2026.12.29.21 says that the setting comes with its next update.

How it works: the relay software has no rights on its computer. It leaves a request file in its own folder; the program behind the relay's screen (`box_screen.py`, part of the signed install) reads it as text from a stranger, checks every value the way it checks the keyboard, uses each request once and within ten minutes, and refuses during an update of the install. The change is reported to Stratum like one made at the screen.

Sign-ins, changed settings, restarts and addresses that were locked out show up in Stratum: in **What happened** of the relay and in the audit log.

## How it is protected

- It only listens when Stratum has the page turned on for the relay (**Turn off** on the relay's page in Stratum), and the install opens the port for the site's own networks only.
- The relay answers addresses inside a site only (private ranges). A port that somebody forwards from the Internet gets a refusal.
- It answers under its own address only, not under a name from elsewhere that points at it.
- Five wrong passwords from one address in 10 minutes lock that address out for 10 minutes, 40 from everywhere lock the own sign-in for everybody.
- A session ends after 15 minutes without use and after 4 hours at most, belongs to the address it was made for, and is held in memory only. A restart ends all of them.
- A yes in Stratum counts once, for two minutes, and only in the browser that started the sign-in at the relay. Stratum sends a browser only to the address the relay reported itself.
- TLS 1.2 or newer. Changes need a header that only the page itself can send.

Known limits:

- The certificate is the relay's own, so the first visit depends on somebody comparing the fingerprint.
- Whoever has the relay's own password of the moment and is inside the site's network can restart the relay and set a proxy. A proxy sees where the relay connects, not what it says: the connection to Stratum stays TLS with the relay's own certificate.
- In a container install, the firewall of the computer does not filter the published port. There the relay's own check of the address is the limit.

## Installs

| Install | How 447 opens |
|---|---|
| Relay from Stratum's image, Ubuntu with Docker | The install publishes 447 to the page's port 8447 in the container and says so in `CONNECTOR_WEB_PUBLISHED` |
| Ubuntu as a service, Windows | The relay opens 447 itself; the install allows it in the firewall for the site's networks |

A relay whose install is from before the page says so in Stratum: "The install of this relay does not open TCP 447 yet."

## For developers

- Relay: `feed_serve.Page` (in `feed_serve.py`, because launchers from before 2026-12-26 take at most 32 files in a release), started from `connector.run`, `PageHost` in `connector.py`.
- Stratum: `connector_web.py`, `connector_web.js`, migration 196. Routes under `/connectors/{id}/page`.
- The relay's settings carry `web`: `on`, the Stratum address, and `keys` (window of 12 hours → fingerprint). An exchange carries `web` from the relay (port, certificate fingerprint, events) and back (`have`, `grants`).
- Network address: `feed_serve.network_check`, `PageHost.network` and `network_ask` write `network-request.json`; `box_screen.Remote` answers in `updater/box-network.json`.
- Tests: `test_connector_web.py`, `test_box_screen.py`.
