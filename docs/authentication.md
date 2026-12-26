# Authentication (802.1X, MAC sign-ins and RADIUS)

The **Authentication** section shows who is on the network, as whom, on which device, port and address, why sign-ins fail, and whether the RADIUS servers that decide all this are healthy. It has five pages:

| Page | What it answers |
| --- | --- |
| **Overview** | How many are signed in, how many sign-ins pass and fail, why they fail, who fails most, and what needs attention right now. |
| **RADIUS log** | One readable list, newest first: sign-ins that failed or passed, devices that connected or disconnected, and RADIUS servers that stopped or started answering. Each line is a plain sentence. Open it for the user, device, IP address, switch and port, VLAN, server, the reason, what to look at and the server's own words. Filter by kind and period, search by user, device name, MAC or IP address, switch, port or reason, and download the result as CSV. |
| **Sessions** | Who is signed in now or was lately: user, device (MAC address), IP address, switch and port or wireless network, VLAN, how they signed in, since when and how much data. |
| **Sign-ins and failures** | Every sign-in, passed or failed. Each failure has its reason in plain words with what to look at, next to what the server itself wrote. Also the users and devices that fail most. |
| **Users and devices** | Look up a user name, a MAC address or an IP address. A user shows every device they signed in from, where and when, as a timeline. A device shows who used it. An address shows who has it, and who had it at a time you choose. |
| **RADIUS servers and certificates** | Whether each RADIUS server answers and how fast, timeouts, when switches had to move to another server, and server and device certificates that are about to expire. Setup is here too. |

Stratum only listens. It never answers a sign-in, never changes a RADIUS server or a switch, and never sees a password.

## Where the information comes from

Everything arrives through the [Stratum Sensor](connectors.md):

- **RADIUS accounting** becomes sessions. A RADIUS server forwards it, or switches, controllers and access points send it to the Stratum Sensor as a second accounting server. UDP 1813 unless changed.
- **The sign-in log of the RADIUS server**, sent as syslog, becomes sign-ins and failures with their reasons and the certificates devices used. Cisco ISE, Aruba ClearPass, Microsoft NPS (through an event forwarder) and FreeRADIUS are read. Their lines are kept out of switch syslog.
- **What switches log themselves** about 802.1X and MAC sign-ins (Cisco IOS and IOS XE). It fills in where no RADIUS server sends its log, and it is how Stratum learns that a switch got no answer from a server.
- **Checks through the Stratum Sensor**: once a minute the server asks each RADIUS server you list whether it answers, and twice a day it reads the certificate the server shows.

Where a RADIUS server sends its own log, accounting and switch messages are not counted as sign-ins a second time.

## Set it up

1. The site needs a [Stratum Sensor](connectors.md) at the current version. Stratum Sensors update themselves. A Stratum Sensor in Docker publishes UDP 1813 the next time `install.sh` runs on its host. The Windows Stratum Sensor opens it in Windows Firewall when it is installed or repaired.
2. Open **Authentication › RADIUS servers and certificates** and choose **Turn on authentication** for the site (administrators). Stratum makes a long random shared secret for the site, which is the safest choice, or you type your own of at least 16 characters. **Show shared secret** shows it again. Each showing is written to the audit log.
3. Choose **Add RADIUS server** for each server: its name, the address it sends syslog from, the product, and whether to check its health and watch its certificate.
4. Under **Send sign-ins and accounting here**, choose your product and carry out the steps on the server or switch yourself. Stratum never does.

The Stratum Sensor line on the page says whether it listens, who has sent accounting, and how many packets were refused and why. **Sites › Stratum Sensors** shows the same per minute.

### Health checks

| Check | What it does | Works with |
| --- | --- | --- |
| Test sign-in | Sends a sign-in for the made-up user `stratum-health-check` with a random password. The server rejects it, and the rejection is the answer that is timed. Stratum leaves these rejections out of its own lists. They do show in the server's own log. | Every server |
| Status request | Sends a Status-Server request (RFC 5997), which leaves no trace in the sign-in log. | Servers that answer it, such as FreeRADIUS |

Both need the Stratum Sensor as a RADIUS client on the server with the site's shared secret. A server that answers with another secret shows as **Wrong shared secret**. Three checks in a row without an answer count as down.

To read the server's certificate, the Stratum Sensor begins a PEAP, EAP-TTLS or EAP-TLS sign-in as `stratum-health-check`, reads the certificate the server presents, and calls the sign-in off. It needs TLS 1.2 on the server and a policy that lets an 802.1X sign-in from the Stratum Sensor begin.

## Failure reasons

Stratum reads what the server or switch wrote and files it under one of these, each with a sentence on what it means and what to look at: wrong user name or password, user not known, device not known, password expired, account locked, account disabled or expired, the device's certificate has expired, the device's certificate is not trusted, the device does not trust the RADIUS server, the device stopped answering, sign-in method not allowed, denied by policy, switch or access point not known to the server, shared secret does not match, directory not reachable, RADIUS server did not answer, and secure connection could not be set up. Anything else is listed as rejected for another reason. The server's own wording is always shown under it.

## Alerts

Add the rule **Sign-in failures, password guessing, RADIUS servers and certificates** under **Alerts** for a site. It tells your channels when:

- failed sign-ins in 20 minutes are at least 20 and four times the usual number for that site,
- one device fails with five or more user names in 20 minutes, or one user name fails 15 times from three or more devices,
- one person is signed in at two sites at once on two different devices,
- a RADIUS server stops answering the Stratum Sensor, or answers with another shared secret,
- a switch reports that a RADIUS server, or every server, stopped answering it,
- a RADIUS server's certificate ends within 30 days, or device certificates end within 14 days.

Each alert ends with a message of its own when the cause is gone. The same items are listed under **Needs attention** on the Overview whether or not an alert rule exists.

## Who sees what

Everyone with access to a site sees the Overview and the RADIUS servers page. Monitor-only access gets totals and server health without user names, devices or certificates, and does not get the RADIUS log, Sessions, Sign-ins and failures, or Users and devices. Settings, servers and the shared secret are for administrators. Every CSV download is written to the audit log.

## Limits

- Sessions need accounting. A sign-in log alone gives sign-ins and failures but no IP address, duration or data.
- The IP address comes from accounting. Many switches only learn it after the session started, so it appears with the next interim update. Turn interim updates on. When RADIUS sends none, Stratum shows the address its own search saw that MAC address with at the time, marked **seen on the network**. A sign-in takes the address of the session that followed it. Nothing is shown when neither is known.
- A session keeps only its latest IP address. A device that changes address in the middle of a session shows the last one.
- The log's lines about the health check are exact to five minutes. A CSV download holds up to 20,000 lines.
- Certificate expiry of devices is known where the RADIUS server names the certificate in its log: Cisco ISE and ClearPass do for EAP-TLS.
- NPS has no syslog. Its events reach Stratum only through an event forwarder.
- Switch messages are read for Cisco IOS and IOS XE. Other vendors need the RADIUS server's log.
- One person at two sites compares user names without their domain, and only sessions on different devices.
- RADIUS accounting is signed with MD5 and a shared secret and is not encrypted on the wire. This is how the protocol works. Keep it on the management network. RADIUS over TLS is not supported yet.

## What is kept

User names, MAC and IP addresses, switch ports, VLANs and times are stored as the server gave them, because they are the point of these pages. Passwords never arrive: accounting has none, and the log readers cut a password that a server logged anyway. The shared secret is stored encrypted and never leaves the server. The Stratum Sensor passes accounting on as it came, and the server checks it and signs the answer.

Sign-ins are folded per ten minutes. They and ended sessions are kept 30 days, or 90 days with an external PostgreSQL server (3 to 400, under **Settings › History**). A session that nobody ended and nobody mentioned for a day is taken to be over. Turning authentication off for a site keeps what was stored.

## How it works

`radius_journal.py` writes the RADIUS log from what the other pages store, so it keeps nothing of its own. `radius_collector.py` runs in the Stratum Sensor. It accepts accounting only from addresses inside the site's management networks, checks each packet against the shared secret, answers it, and passes on a fixed set of fields. It also runs the health and certificate checks. `radius_logs.py` on the hub reads server and switch log lines. `radius_auth.py` stores sessions, sign-ins, checks and certificates (migration 115), answers the pages (`/authentication/...`) and decides alerts. `radius.js` draws the five pages.

## Sources

The log readers and the setup steps follow each product's own documentation. They have not yet been run against a real server.

- Cisco ISE Administrator Guide, logging: remote logging targets, logging categories and the syslog message format.
- Aruba ClearPass Policy Manager User Guide: syslog targets and syslog export filters with the Session Logs template.
- Microsoft Learn, Network Policy Server: events 6272 to 6278, RADIUS clients, remote RADIUS server groups and accounting in connection request policies.
- FreeRADIUS 3 `radiusd.conf`: the `log` section and `clients.conf`.
- Cisco IOS XE Security Command Reference: `aaa accounting` with `broadcast`, `aaa accounting update`, and the DOT1X, MAB, SESSION_MGR and RADIUS system messages.
- RFC 2865 and 2866 (RADIUS and accounting), RFC 2869 (Message-Authenticator), RFC 5997 (Status-Server), RFC 3579 (EAP over RADIUS).
