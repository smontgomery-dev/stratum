# DNS lookups per client

**Security → DNS lookups** shows which client asked your Windows DNS server for which name, and warns when a name is on a threat list. The [DHCP/DNS agent](dhcp-dns-agent.md) on the DNS server reads it. The page is for administrators only.

![DNS lookups](dns-lookups.png)

## What you do

Nothing on a DNS server that already has the agent. It updates itself with Stratum and starts reading within minutes. On a DNS server without one, add an agent under **Sites → DHCP/DNS agents**. Put one on every DNS server that clients use: each agent sees only the questions to its own server.

**DNS servers** at the bottom of the page says how each one does:

| Status | Meaning |
|---|---|
| Reading | Every lookup is read. If Windows had to drop events under load, the number is shown |
| Starting | The agent updates itself first, or was just turned on |
| Not reading | The agent could not start. The reason is beside it, and the agent tries again by itself |
| Agent is quiet | No report for 15 minutes. See Sites → DHCP/DNS agents |
| Off | Somebody turned it off |

**Turn off** stops the reading on one server and keeps what is stored. **Delete stored data** removes its lookups and findings. Both are in the audit log.

Lookups in a firewall's log do not come here. They are under **Firewall logs › DNS** and are compared with the same lists, and matches show under **Threat intelligence** and **Suspicious clients**. To try the whole chain, see [Test the detection](detection-test.md).

To stop bad names and not only see them, turn on [DNS blocking](dns-blocking.md) on the same page.

## Malicious names

Every name from outside your own zones is compared with the threat lists of Stratum when it arrives. When a list changes, the last 7 days are compared again, so a name that is listed later is still found.

| What it says | What it means |
|---|---|
| The client got an address and may have connected | Check the client for malware first |
| The DNS server gave no address | The client did not reach it this way, but something on it asked |
| The name points to a listed address | The name itself is not listed. Harmless names can share an address with bad ones, so it counts one step less |
| This is a DNS server | It passes on what other computers ask. Look for the client on that server: put an agent there too |

**Quarantine** opens the normal [quarantine](client-quarantine.md) of the client. **Mark as expected** stops alerts for that name and client, for example for a security test. Other clients are still watched.

For an alert, turn on the rule **Client looked up a malicious domain** under **Alerts**. One alert covers all names of a client and ends after a day without one. Findings of low severity raise no alert.

A client's own lookups are also in its [profile](client-profiles.md), on the Traffic tab.

## What it cannot see

- Clients that use another DNS server, such as 8.8.8.8 set by hand. [Intrusion detection](intrusion-detection.md) on the firewall's logs can see those.
- Encrypted DNS in a browser (DNS over HTTPS), which goes past the DNS server.
- Names a client still remembers. It asks once and then uses its own memory for a while.
- The real client behind another DNS server that forwards to this one.

## What is kept

One row per client, name and hour with the number of lookups, how many had no answer, and the record types. Never the contents of answers. When one client asks for thousands of different names in an hour, they are counted together as `*.example.com`.

Rows are kept 7 days (30 with an external PostgreSQL server) and then deleted. Change it under **Settings → History**. Who looks up what is personal information: tell the people on the network if your rules ask for it. Viewers never see it, in the page or in a client's profile.

## How it works

The DNS Server service describes each answer it sends as an event for Windows event tracing. The agent opens a tracing session of its own, `StratumDnsLookups`, and reads events 257 and 258 of the provider `Microsoft-Windows-DNSServer` (`dns_watch.py`). It adds them up per hour, client and name, and sends the sums with its reports every 2 minutes.

- No setting of the DNS server is changed, no log is turned on and nothing is written to disk. [Microsoft](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics) expects no noticeable effect up to 50,000 queries per second.
- Between two reports the agent holds up to 60,000 pairs of client and name. When the Stratum Sensor is out of reach it keeps them up to 24 hours.
- Each report has a number, and Stratum takes each number once. A report that is sent twice is not counted twice.
- Agents get this in Stratum's signed release. No installer changes.

## API

All routes are for administrators.

| Route | Purpose |
|---|---|
| `GET /dns-lookups?site=&hours=` | Servers, totals, chart, most used names, most active clients, findings. `hours` is 1, 24, 168 or 720 |
| `GET /dns-lookups/summary?site=` | A few numbers for the last 24 hours |
| `POST /dns-lookups/log` | Every lookup, with search. POST keeps names out of URLs and access logs |
| `POST /dns-lookups/threats/{id}` `{expected, note}` | Mark as expected, or watch again |
| `POST /dns-lookups/servers/{id}` `{enabled}` | Turn the reading on or off |
| `POST /dns-lookups/servers/{id}/clear` | Delete what is stored of one server |

Migration **148**: `dns_lookups`, `dns_threats`, and `lookups`, `lookups_state`, `lookups_at`, `lookups_seen` in `dhcp_servers`.

## What was tested

- A real DNS server on Windows Server 2022 and on 2025 (`windows/verify_dns_lookups.py`, job `dns-lookups` of the workflow *Windows Stratum Sensor*): lookups over UDP and TCP, own and outside names, 3,000 questions in under a second with none missed, a tracing session that somebody ends, and a restart over an old session. The settings of the DNS server were the same afterwards.
- 60,000 rows in one report took 1.1 seconds to store on SQLite and 2.8 seconds on PostgreSQL. The Stratum Sensor waits 10.
- Not yet with a DNS server in production, and not on Windows Server 2016 or 2019.
