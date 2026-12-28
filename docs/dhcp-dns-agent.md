# DHCP/DNS agent and client drill-down

**Network → Clients** lists what switches and controllers see: a MAC on a port or a
station on an access point, often without an IP address or a name. Stratum also reads
the site's Windows DHCP and DNS servers through a **DHCP/DNS agent**, so Clients shows every client's IP address,
host name and likely device type, and each client opens a drill-down with everything
Stratum knows about it.

The agent only reads. It never changes DHCP or DNS. On a DNS server it also reads
which client asks for which name: see [DNS lookups per client](dns-lookups.md).

## What it adds

- **IP addresses and names.** Leases fill in a missing IP address and name (DHCP host
  name, then the DNS A record). What a switch or controller reports is kept, and DHCP
  only fills gaps.
- **Device type.** The vendor class each client sent (DHCP option 60, from the DHCP
  audit log), the parameter request list (option 55, from relayed packets, see below),
  the host name and the MAC address are matched against built-in rules (`client_identity.py`).
  The result is a likely operating system or device type with a confidence and the
  evidence, for example *Windows 10 or 11 · Computer · 85% sure*. It is a best guess:
  a device can copy another's DHCP behavior. A locally administered MAC is marked as a
  private (randomized) address.
- **DHCP only.** Active leases that no managed switch or access point reports (behind an
  unmanaged switch, a phone or a VPN) are listed with a DHCP icon and their own filter.
  They are listed only when every switch and controller report could be read, so a
  missing report never turns a client into "DHCP only".

## Client drill-down

Click a client (its name, MAC or anywhere on its row). Since 2026-12-23 the panel is the
full [client profile](client-profiles.md), with tabs; the sections below are on its
Overview, Traffic and Security tabs. The panel shows:

| Section | From |
|---|---|
| Nickname | Your own name for the client (see below) |
| Connection | The switch port (VLAN, description, how the MAC was placed) or the access point (SSID, band, signal), with **Open switch port** or **Signal and roaming history** |
| Identity | IP, MAC, DHCP host name, DNS names, vendor and user class, DHCP options requested, lease state and expiry, scope, reporting server, first and last seen |
| Why Stratum thinks this is … | The fingerprint evidence |
| Security | Findings from Security › Suspicious clients that name this client |
| Traffic, last 24 hours | Firewall logs (Monitor › Firewall): connections, data, blocked, top destinations |
| DNS lookups, last 24 hours | The DNS server, for administrators ([DNS lookups](dns-lookups.md)), and firewall DNS logs |
| Leases seen by the firewall | Firewall DHCP logs |

The browser asks with `POST /clients/profile {site, mac | ip}` (which includes the
answer of `POST /clients/detail {site, mac | ip}`) so addresses stay out of
URLs and access logs. Viewers address a client by IP only and see shortened MACs.

### Nicknames

Like a UniFi client alias, an administrator of the client's site can give it a nickname
in the drill-down (**Save**, or **Clear** to remove it). The client list then shows the
nickname in bold with the reported name underneath, sorts by it, and its search matches
it. The nickname is kept per site and MAC address, so it follows the client when its IP
or host name changes and also covers DHCP-only clients. It never replaces what a switch,
controller or DHCP server reports. Viewers see nicknames but cannot change them, and
only a client with a known full MAC can be named. Setting and clearing are audited with
the nickname and a shortened MAC.

## How it fits together

The DHCP/DNS agent is a role of the **Stratum Site Connector MSI**. A computer can have
either role, or [both](#on-the-same-computer-as-the-stratum-sensor):

- **Stratum Sensor**: polls devices and talks to Stratum (as today).
- **DHCP/DNS agent**: runs on a Windows DHCP or DNS server and pushes leases, client
  classes and DNS names to the **Stratum Sensor on the same network**. It never talks
  to the hub, so the DHCP server needs no internet access and no inbound rule.

```
DHCP/DNS server ──TLS, TCP 6516──> site connector ──its existing hub channel──> Stratum
  (agent role)       agent link     (dhcp_role.Listener)   message["dhcp"]     client_identity.exchange
```

Both ends live in `dhcp_role.py`, which ships in every signed Stratum Sensor release, so the
agent updates with the hub: the agent asks its Stratum Sensor for the Stratum Sensor's release
and installs it (the bundle is signed by the hub and checked before install).

## Add an agent

Three steps, all from **Sites**:

1. Choose **DHCP/DNS agents** on the site's row (also under Site settings and at the
   bottom of the site's Stratum Sensors), type the server's name and choose **Add agent**.
   Stratum creates a one-time setup code (24 hours; it keeps only the SHA-256 hash) and
   copies it to the clipboard.
2. Choose **Download DHCP/DNS Agent** and run `Stratum-DHCP-DNS-Agent-x64.msi` on the
   DHCP or DNS server (Windows Server 2016 or later). When setup opens it is already on
   the agent page with the code filled in from the clipboard (on the server itself or
   through Remote Desktop); otherwise paste it and choose **Pair**.
3. The agent shows as **Reporting** within a few minutes.

The site needs a paired Stratum Sensor that reported its LAN address; Stratum puts that
address and the Stratum Sensor's certificate fingerprint in the setup code.

The agent installer is the same program and release as the Stratum Sensor MSI under its
own name: it opens on the agent role and adds no inbound firewall rules, except to keep
those of a Stratum Sensor already on the computer. The Stratum Sensor MSI also opens on
the agent role by itself when the computer runs the DHCP Server or DNS Server role and is
not already a paired Stratum Sensor, or when an agent setup code is on the clipboard; **Set
up a Stratum Sensor** goes to the Stratum Sensor setup.

### On the same computer as the Stratum Sensor

From MSI 0.10.0 one Windows computer can run the Stratum Sensor and the DHCP/DNS agent.
One agent covers both the DHCP Server and the DNS Server role. There are two ways to add
it to a Stratum Sensor:

- Run the DHCP/DNS Agent installer there. It upgrades the app, keeps the Stratum Sensor's
  pairing, ports and firewall rules, and opens on the agent page.
- With 0.10.0 or later installed, open **Stratum Site Connector** and choose
  **DHCP/DNS agent**, or **Stratum DHCP-DNS Agent** in the Start menu.

Paste the setup code and choose **Pair**. The Stratum Sensor keeps running. The other order
works too: on an agent, choose **Set up a Stratum Sensor**.

- Each role is a Windows service of its own with its own folder. `StratumSiteConnector`
  runs as LocalService with `Site`, `StratumDhcpDnsAgent` runs as LocalSystem with
  `Agent`. The Stratum Sensor's account cannot read or write the agent's folder. A service
  whose role is not set up stops at once.
- The agent uses the Stratum Sensor's LAN address and falls back to `127.0.0.1`. The
  computer's own address need not be one of the site's management networks.
- The tray icon shows both roles, and the color of the one that needs attention.
- **Remove agent** on the agent page takes only the agent off the computer. Uninstalling
  the app removes both roles.
- Windows lists the app under the name of the installer that ran last.
- A setup code made before the Stratum Sensor was installed on this computer names another
  Stratum Sensor. Choose **New setup code** in Stratum to move the agent to this one.

**Before 0.10.0** the app had one role at a time: pairing the agent stopped the
Stratum Sensor. Upgrade the app before you add the second role. An agent paired by an earlier
version moves to its own service and folder during the upgrade and stays paired.

**New setup code** replaces the agent's secret at once (run setup again on the server
with the new code). **Remove** deletes the agent and everything it reported.

The setup code (`stratum-dhcp:…`) carries the pairing code, the Stratum Sensor LAN addresses,
the SHA-256 fingerprint of the Stratum Sensor's certificate, the site and the public key that
signs releases (once Stratum has signed one). The agent pins that key, so it checks even
its first update against Stratum rather than against the Stratum Sensor that delivers it. The
code holds no secret that is useful after pairing.

### Pairing and reports

1. The agent connects to the Stratum Sensor on TCP 6516 (TLS 1.2 or later), checks the
   certificate against the pinned fingerprint, and sends the pairing code.
2. The Stratum Sensor passes the pairing to Stratum in its next exchange. Stratum checks the
   code (same site, not expired, not used), creates a secret, stores only its hash and
   answers through the Stratum Sensor. The agent stores the secret with DPAPI (machine scope).
3. Stratum sends the Stratum Sensor the list of paired agents and secret hashes. The Stratum Sensor
   checks each agent's hello against that list and never stores a secret.
4. Every 2 minutes the agent sends changed leases (all leases every hour) and DNS A
   records (every hour). The Stratum Sensor queues at most 400 reports and relays them in its
   exchanges, 200 at a time; Stratum accepts reports only for agents of that Stratum Sensor's
   site.

### Agents that are already installed

Nothing has to be done on the DHCP or DNS servers after Stratum is upgraded.

1. Each Stratum Sensor takes Stratum's signed release by itself (Sites › Stratum Sensors).
2. At its next report, within two minutes, each agent sees that its Stratum Sensor runs a newer
   release, asks for it, checks Stratum's signature and runs it on trial. An update that
   fails to start is rolled back. The pairing is not touched.
3. **Sites › DHCP/DNS agents** names each agent by the Stratum version it runs, the same
   number the server and the Stratum Sensors carry (for example 2026.12.23.24), with **(up to
   date)** or **(updating to …)**.

An agent has no version line of its own to keep in step: it runs the release the server
signed, and that release is named by the Stratum version. The Stratum Sensor tells Stratum
which release each agent runs (`agents_seen`, kept in `dhcp_servers.code_version`,
migration **123**). An update is chosen because the release differs, never because one
number is larger, so going back to an earlier Stratum version brings the agents back too.
A Stratum Sensor that runs the code it was installed with (a Docker Stratum Sensor whose image is
current) has no release folder, so the hub gives it the signed release to hand to its
agents.

The release carries all of the agent's own code (`dhcp_role.py`: everything under *When
something goes wrong* except the next sentence). The Windows app around it (the service,
the tray and setup windows, the installer's firewall rules) updates itself separately,
with a second signature: see
[updates of the install itself](connectors.md#automatic-updates-of-the-install-itself).
An agent whose app cannot do that yet installs the first app that can by itself. An agent paired
by 0.7.0 or later updates this way; `test_agent_hardening.py` runs it end to end
(installed code, signed release through a real `Listener`, report with the new version).

### When something goes wrong

The agent is built to get through the ordinary failures by itself (agent 2.2.0, MSI
0.10.1). Nothing below needs a restart or a new setup code unless it says so.

| What happens | What the agent and the Stratum Sensor do |
|---|---|
| The Stratum Sensor is off or out of reach | The agent asks the Stratum Sensor first and reads the server only when it answers. It tries again every 2 minutes and sends everything that changed in the meantime. |
| The Stratum Sensor restarts while Stratum is out of reach | The Stratum Sensor keeps Stratum's list of agents on disk (`dhcp-agents.json`: SHA-256 hashes, never a secret), so agents keep reporting. Up to 400 reports wait for Stratum. A Stratum Sensor that never had the list answers "has not reached Stratum yet", and the agent waits. |
| The Stratum Sensor gets another LAN address, or the site gets a second Stratum Sensor | Stratum tells the agents where the site's Stratum Sensors are and which certificates they have, through a Stratum Sensor they already trust (`dhcp_role.follow`). The agent keeps the address that works first. A setup code for a site with several Stratum Sensors carries each certificate. |
| The Stratum Sensor is reinstalled (new certificate) and it was the only one | The agent cannot know it is the same Stratum Sensor: **Stratum Sensor certificate changed**. Choose **New setup code**. |
| The server's address is not in the site's management networks | The Stratum Sensor answers with that sentence and the address, instead of closing the connection. Add the network to the site. The agent gets through by itself afterwards. |
| The DHCP Server or DNS Server service is stopped, or PowerShell fails | Reported as a problem, in every report until it is over. Nothing is reported as gone: scopes, reservations and leases in Stratum stay as they were. |
| A server has the DHCP or DNS administration tools but not the role | The role is the Windows service, not the PowerShell module, so such a server reports no problem. A role without its module names the feature to install. |
| A read takes very long | It ends after 5 minutes and is reported. Stopping the service (an upgrade, a shutdown) ends a running read at once, so an upgrade never waits for it. |
| A very large audit log | Only the lines added since the last run are read, never a whole file into memory. |
| The link breaks in the middle of a report | Nothing counts as sent. The next run sends it all again. |
| Another program holds TCP 6516 when the Stratum Sensor starts | The Stratum Sensor says so in its log and tries again every minute. |
| The agent's files are damaged, or the disk is full | A damaged pairing reads as **Not paired**; damaged progress means everything is sent once more. A full disk does not stop the reports. |
| The agent crashes | Windows starts the service again (after 5, 30 and 60 seconds), and the service itself retries with a growing pause. |

The tray, the status word and the Windows Application log (one line per change, in fixed
words) name the state: **Reporting**, **Reporting, with a problem**, **Cannot reach the
Stratum Sensor**, **Stratum Sensor certificate changed**, **Removed from Stratum**, **Refused by
the Stratum Sensor**, **Restarting**, **Not paired**.

In Stratum, turn on the alert rule **DHCP/DNS agent stopped reporting or cannot read its
server** under **Alerts**. It fires when a paired agent has been silent for 30 minutes
(the list shows **Quiet** after 15, and **Paired, waiting for its first report** right
after setup), and when an agent reports but could not read its
server. Each ends with its own message.

### What the agent reads

`Get-DhcpServerv4Scope` and `Get-DhcpServerv4Lease`; since agent 2.1.0 also scope
statistics, exclusion ranges, failover partner and declined addresses, and once an hour
reservations and the router option, for [IP addresses](ipam.md); the vendor and user class of new
leases and renewals from today's and yesterday's DHCP audit log (`DhcpSrvLog-<day>.log`,
event IDs 10 and 11), and A records from primary forward zones (not `_msdcs` or
TrustAnchors, at most 50,000). Scripts are fixed text run through `powershell.exe`; no
raw output is logged. A script sent on standard input must end with an empty line, or
PowerShell never runs its last block and answers nothing (agents before 2.1.0).

### Plain-language errors

| Message | Fix |
|---|---|
| Stratum did not accept this setup code | It was used, expired or belongs to another site: choose **New setup code**. |
| The Stratum Sensor's certificate is not the one Stratum expects | The Stratum Sensor was reinstalled or another machine answers at that address: create a new setup code. |
| Stratum did not answer through the Stratum Sensor | The Stratum Sensor cannot reach Stratum right now: check it under Sites › Stratum Sensors. |
| Stratum does not know this agent any more | The agent was removed or given a new code: run setup again with a new code. |
| Could not reach the Stratum Sensor | Allow TCP 6516 inbound on the Stratum Sensor host and check the address. |
| This server's address is not in the site's management networks | Add the server's network to the site in Stratum. |
| The Stratum Sensor has not reached Stratum since it started | Wait, or check the Stratum Sensor under Sites › Stratum Sensors. |
| The DHCP Server service is not running on this computer | Start the service on the server. |
| The DHCP Server role has no PowerShell module | Run `Install-WindowsFeature RSAT-DHCP` (or `RSAT-DNS-Server`) on the server. |

## DHCP fingerprints from relayed packets

The audit log has no parameter request list (option 55), which is the strongest DHCP
fingerprint. A Stratum Sensor that receives a copy of client DHCP requests (an extra
`ip helper-address` pointing at the Stratum Sensor) can forward them as `stratum-dhcp-packet`
records. The hub already reads them (`client_identity.packet`: DISCOVER, REQUEST and
INFORM only; option 55, 60, 12, 81, requested address) and they add detail to what the
agent reported without taking over its source. How to turn the listener on is in
[dhcp-arp.md](dhcp-arp.md#client-requests).

## Data and retention

Migration **065**: `dhcp_servers`, `client_identities` (one row per site and MAC: IP,
host name, vendor and user class, option 55, fingerprint, lease state, expiry, scope,
source), `client_dns_names` (A records by IP). Migration **068** turns `dhcp_servers`
into agents: `connector`, `pair_expires`, `paired`, `hostname`, and the address is no
longer unique (it is what the agent reported). Names not reported for 3 days and clients
not seen for 30 days are pruned. Migration **076**: `client_aliases` (tenant, site, MAC,
nickname, updated, actor); nicknames are kept until cleared.

## API

| Route | Who | Purpose |
|---|---|---|
| `GET /dhcp-servers?site=` | Administrators | Agents with state, counts, `version` (the Stratum version of the release it runs), `update` (`current` or `updating`) and the server's own `release` |
| `POST /dhcp-servers` `{site,name}` | Administrators | Add; returns the setup code once |
| `POST /dhcp-servers/{id}/code` | Administrators | New setup code (the old secret stops working) |
| `POST /dhcp-servers/{id}/remove` | Administrators | Remove with its data |
| `GET /clients/identities?site=` | Anyone with client access | Identities for Clients (viewers get shortened MACs) |
| `POST /clients/detail` `{site, mac or ip}` | Anyone with client access | The drill-down, with `nickname` |
| `POST /clients/nickname` `{site, mac, name}` | Administrators of the site | Set a nickname (up to 64 characters); an empty name clears it |

`GET /clients/identities` also returns `aliases` (`site`, `mac`, `name`); viewers get
shortened MACs there too.

Agents have no hub route: pairings and reports arrive as `message["dhcp"]` in the
Stratum Sensor exchange and answers go back as `jobs["dhcp"]`.

## Stratum Sensor and installer work

| Part | Where | What it does |
|---|---|---|
| Listener | `connector.agent_listener`, `connector.agent_release` | Firewalls read [threat lists](firewall-feeds.md) on the same port. Every Stratum Sensor listens on TCP 6516 with the receiver's certificate, accepts only addresses inside the site's networks and offers agents the signed release it runs itself. `CONNECTOR_AGENTS=off` turns it off. |
| Docker | `compose.connector.yaml`, `install-site.sh` | Publishes `AGENT_PUBLISH` (set to `0.0.0.0:6516` when the port is free). |
| MSI 0.7.0 | `windows/installer.py` | Inbound Windows Firewall rule for TCP 6516 on Stratum Sensor hosts. From 0.10.0 both installers register both services, and the agent installer adds the rules only on a paired Stratum Sensor. |
| Setup | `windows/site_setup.py` `pair_agent`, `windows/site_menu.py` `apply_agent` | Pairs with `dhcp_role.pair` into the protected `Agent` folder and starts `StratumDhcpDnsAgent`. The Stratum Sensor's service, settings and firewall rules are not touched. `remove_agent` takes the agent off again. |
| Service | `windows/site_service.py` `AgentService`, `agent_work` | `StratumDhcpDnsAgent` runs as **LocalSystem**, because LocalService cannot read the DHCP and DNS server roles. It runs the agent loop when `Agent\dhcp-agent.json` exists (`adopt_agent` first moves a pairing that 0.7.0 to 0.9.1 kept in `Site`): `Collector` and `run_once` every two minutes. An update offered by the Stratum Sensor is verified against the pinned release key by `connector_runtime.Runtime.stage`, runs on trial and is rolled back if it fails to start. |
| Tray | `windows/site_status.py` | **Reporting**, **Starting**, **Cannot reach the Stratum Sensor**, **Not paired** and the states under [When something goes wrong](#when-something-goes-wrong) (`site_service.AGENT_STATES`). It shows fixed words only, never the contents of `dhcp-agent-status.json`. |
| Removal | MSI | Uninstalling the app removes the `Site` and `Agent` folders with the pairings, the collector state and the status. |

A Stratum Sensor installed from an MSI before 0.7.0 listens after its automatic update, but
Windows Firewall blocks TCP 6516 until the MSI is upgraded.

## Tested

`test_client_identity.py` on SQLite and PostgreSQL 16: fingerprints, packet parsing,
setup codes, the collector (changes only, hourly full sends, restarts), the audit log
reader, pairing through a real `Listener` and the hub exchange (wrong code, wrong pin,
one-time codes, forged secrets, new codes), reports only for the Stratum Sensor's own site,
drill-down and viewer masking. On a Windows 11 PC without the DHCP role: the service's
agent loop against a real `Listener` over TLS on loopback (unpaired, paired, report
relayed, secret stored with DPAPI, clean stop) and MSI 0.7.0 installed over 0.6.1 on a
paired Stratum Sensor. Not yet run on a Windows DHCP server: the cmdlets, the audit log, the
LocalSystem switch and an agent update need a pilot on Sam's server.

Failures: `test_agent_hardening.py` (a read that fails or is stopped, DNS problems, the
audit log as it grows, a Stratum Sensor that restarts without Stratum, an address outside the
site's networks, something else on the port, a changed certificate, a broken link, the
Stratum Sensor's queue, a lost pairing exchange, a held port, moved Stratum Sensors, the alert rule
and the service's status words).

Both roles on one computer: `test_windows_roles.py` (stand-ins for the Windows services:
each role leaves the other's files alone, the move from an earlier version, pairing and
reporting over loopback) and `test_site_firewall.py` on Windows (the rules and services in
both MSIs). `windows/verify_install.py` runs both services on a disposable Windows host.
On 2026-12-22 the 0.10.0 installers were tried on a Windows PC without the DHCP role: over a
paired 0.9.1 Stratum Sensor, both services running, each role kept by the other installer, and a
clean uninstall. Reading real leases and names beside a Stratum Sensor still needs a pilot.
