# Remote Stratum Relays

<img src="connector-logo.svg" alt="Stratum Relay logo" width="72">

Stratum can poll devices behind a site firewall. The Stratum Relay opens an outbound WebSocket over TLS to the full installation on **TCP 443**. Only the hub listens for Stratum Relay traffic. The dashboard and the existing polling worker continue serving other sites.

```text
Remote site                                      Full installation
switches / C9800                                 operator browser
       ↑                                                ↓
passed-on connections                             Stratum API
       ↑                                                ↓
site connector ─── outbound WSS 443 ───→ hub ─── database + vault
```

The site service has no HTTP listener, database, Stratum user account, installation key or device password. vPC changes stay unavailable for remote sites. Routing reads follow the server (on unless it sets `STRATUM_ROUTING=0`), and SSH reads use the host key confirmed on the Routing page. See [routing](routing.md).

## Passwords stay on the server

The server signs in to the devices of a site itself. The Stratum Relay opens the connections it asks for and passes the bytes on, the way a network cable would (`site_relay.py`, `connector_link.Edge`).

- **A Stratum Relay never gets** a device password, API token, SNMP secret, SNMPv3 trap user or RADIUS shared secret. That covers polls, connection tests, scans, port changes, the console, configuration backups, software updates, password rotation, traps and RADIUS.
- **HTTPS and SSH end on the server.** It checks the device's certificate or host key before it signs in, so the Stratum Relay sees encrypted traffic only. A Stratum Relay that answered for a switch itself would show another certificate and get no password.
- **Traps and RADIUS accounting** are passed on as they came. The server checks and reads them. While the server cannot be reached, RADIUS accounting gets no answer: senders repeat it or turn to their next accounting server. What the Stratum Relay heard is kept and delivered later.
- **It connects only inside the site's management networks**, which the Stratum Relay checks for itself as well.
- **Nothing is kept at the site by hand either.** Until 2026-12-26 remote Stratum ChangeGuard signed in from the site with an account in `guard-grants.json`. A Stratum Relay no longer reads that file. Stratum shows **Credential at the site** when one is left, or when a Cloudflare Access token is stored there. To put a Stratum Relay on its own mini PC, see [the Stratum Relay](connector-box.md).

What a taken-over Stratum Relay could still do: cut connections, send made-up syslog, and reach devices inside the site's networks as any computer there could. Two things need care:

- **The first time you trust a device**, compare its certificate or SSH fingerprint with the device's own screen, not only with what Stratum shows. That first reading came through the Stratum Relay.
- **SNMPv2c** has no encryption, so its community string can be read by whoever passes the traffic on, the Stratum Relay included. Use SNMPv3.

### Trusted certificates and host keys

**Sites → Stratum Relays → Device sign-ins** holds the private certificate authorities (PEM) and SSH host keys that apply to the whole site. The first Stratum Relay of a site that connects after this update hands over the `devices.pem` and `known_hosts` it was installed with, once. After that only an administrator of the organization changes them, here, and every change is audited. The files at the site are no longer used. Without a certificate authority of its own, a site uses the server's `DEVICE_CA`.

### Stratum Relays from before this change

A Stratum Relay that has not been updated gets no passwords either, so **its site is not polled until it has updated**. The dialog shows **Update needed**. Automatic updates install the new version by themselves; at a site set to manual, choose **Update**. Update Stratum Relays soon after the server. A Stratum Relay that updates by itself does so as soon as it reconnects, which takes about a minute. Before you upgrade the server, open **Overview → Stratum Relays**. A Stratum Relay that is **Connected** and shows a version without **Update pending** updates by itself, unless its site is set to manual updates. One without a version was installed before 2026-12-16 and has to be installed again once.

Every request to a device now crosses the site's internet link, so a poll of a far site takes longer. Software images cross it once per switch.


The quickest way to add one Stratum Relay is **Wizards → Stratum Relay setup**: it asks for the site and offers the same three ways (installer, Linux, Windows), gives you the download and a one-time code or command, and shows when the Stratum Relay connects. **Sites → Stratum Relays** has the same pairing plus everything else (a second Stratum Relay, failover, updates, certificate rotation, uninstall).

## Three ways to install, one relay

The installer for a mini PC or a virtual machine ([connector-box.md](connector-box.md)) is the first choice. A relay on a computer of your own does the same work, where that computer allows it.

| | Installer (ISO) | Your own Ubuntu or other Linux | Windows |
|---|---|---|---|
| Polling, syslog, SNMP traps, flows, RADIUS accounting, DHCP/DNS agents | yes | yes | yes |
| Updates from your Stratum Core, of the relay and of its install | yes | yes | yes |
| Serial number | yes | yes | yes |
| The relay's own web page on TCP 447, for the site's networks only | yes | yes | yes |
| Packet capture | yes | yes, on a new install | no |
| Intrusion detection | yes, from 4 GB of memory | yes, in Docker from 4 GB of memory | no |
| Decoys and DNS blocking | allowed, off until turned on in Stratum | the same, unless the server already uses TCP 23, 80, 445 or port 53 | no |
| Joins with | a claim code on its screen | a setup code | a setup code |
| Ubuntu hardened, disk encrypted, nobody can sign in, tamper alerts | yes | no: the computer stays as you set it up | no |

What stays different, and why:

- **Windows** has no way for the relay to read other computers' traffic or to hold ports 53, 80 and 445, which Windows uses itself. Packet capture, intrusion detection, decoys and DNS blocking need a relay on Linux.
- **A computer of your own** is not hardened, encrypted or locked by Stratum. Stratum adds rules to an active ufw or firewalld for its own ports and changes nothing else. The relay kit (`box-setup.sh adopt`) adds the security report of a relay from the installer, without changing the system.
- **An install from before 2026.12.30** keeps what was chosen then. `sudo STRATUM_CAPTURE=1 STRATUM_DECOYS=1 STRATUM_DNS=1 sh /opt/stratum-site/install.sh` allows the rest, and `STRATUM_IDS=1` adds intrusion detection in Docker.

## Download a Stratum Relay

To add a relay you need nothing from here: **Add Stratum Relay** has the download in its steps. **Relays › All relays › Download** has the files by themselves, for example to prepare a USB stick, even if there is no site yet. Downloads come from the console. The site PC needs no GitHub access. Downloading leaves polling unchanged and never issues a code or exports keys.

- **Installer (ISO)** for a mini PC or a virtual machine sets up the whole computer: see [connector-box.md](connector-box.md).
- **Linux** needs no download. Behind a public certificate the window shows the line to paste, which asks for a setup code. Otherwise the line carries the code, so you get it when you add the relay.
- **Windows** (MSI, x64) installs the [service, tray and guided setup](windows-connector.md#guided-setup-recommended). It works with a direct TLS hub and, from 0.5.0, through [Cloudflare Tunnel](cloudflare-tunnel.md#windows-app-through-the-tunnel).
- **Other files and checksums** has the DHCP/DNS agent, the relay kit and the Docker build files (ZIP) for the [manual setup](#1-prepare-the-installation) with your own certificates.

Use a trusted connection to the console. Expand **Other files and checksums** to compare the SHA-256 with `Get-FileHash .\Stratum-Site-Connector-x64.msi` on Windows or `sha256sum stratum-site-connector.zip` on Linux. Create a pairing code only when ready to move the site off the local polling worker.

## Who can manage Stratum Relays

Platform administrators, and administrators with Full access to an organization for the sites of that organization: create setup codes, see, prefer, update, rotate, uninstall and forget Stratum Relays, and change their syslog and trap ports. Site administrators, read-only accounts and other organizations are refused by the server. A site administrator can change the subnets of the site under **Site settings → Edit subnets**.

Setting up a Stratum Relay shows nobody a password: [they stay on the server](#passwords-stay-on-the-server). Use dedicated read-only accounts for monitoring all the same.

The server's own list of allowed networks and the hub certificate are shown to platform administrators only.

## Set up the first Stratum Relay

**Sites → Stratum Relays** on a site lists what pairing still needs and fixes what it can:

1. **This site's management network.** Enter it in the dialog and choose **Save network** (or use **Edit** on the site). For a platform administrator, a network that the server or the organization does not include yet is added to both as it is saved. Server-wide networks added this way are stored in `/state/management-networks`, combined with `MANAGEMENT_CIDRS` from `.env`, and audited as *allow management networks*. Only `.env` can narrow the list. Ranges wider than /8, loopback, link-local, multicast and reserved ranges are refused. Organization administrators can enter any private subnet of the site here, /16 or smaller, without anybody adding it to the organization first; see [subnets entered on a site](administration.md#subnets-entered-on-a-site).
2. **Stratum Relay hub.** The address Stratum Relays dial on TCP 443. The dialog shows *Not running* when the hub has not checked in for 90 seconds (it beats every 30). Run `cd /opt/stratum && sudo ./stratumctl setup` on the server: it asks for the address (suggesting the server's IPv4) or restarts a stopped hub, and waits until the hub is ready. `sudo ./stratumctl set-hub ADDRESS` does the same directly; it refuses when another program holds TCP 443 and puts `CONNECTOR_HOST` back if the hub cannot start.

The Stratum Relay name and **Create setup code** appear only when both are done, so the dialog never hands out a code the Windows app cannot use.

### Choose how to install it

**Add a Stratum Relay** asks one thing first, and then shows only the steps of that way:

- **Installer (ISO)**, the first choice. Pick **Mini PC** or **Virtual machine**, download, start from it and enter the claim code from its screen. See [connector-box.md](connector-box.md).
- **Linux** or **Windows**, on a computer of your own. Enter a name and choose **Create setup code**, then follow the three steps below.

### Install on your own computer in three steps

1. **Copy the setup code.** It is one line, `https://HUB CODE.FINGERPRINT`, works once and lasts one hour.
2. **Install on the site computer.**
   - Windows: choose **Download the installer** (or **Copy link** and open the link on the site computer) and run it.
   - Linux, as a system service: `wget -qO- https://HUB/stratum/site/linux.sh | sudo sh`
   - Linux or Raspberry Pi, in Docker: `wget -qO- https://HUB/stratum/site/docker.sh | sudo sh`

   No `wget`? `curl -fsSL URL | sudo sh` does the same. Each line is the whole install: see [Linux: a service or Docker](#linux-a-service-or-docker).
3. **Paste the code when it asks.** The Stratum Relay pairs, connects out to the hub on TCP 443 and shows as **Connected** in the dialog.

The Linux script and the Windows installer are the same for every site and hold no code or key, so the hub serves them without a sign-in. The script reads the code from the terminal: it is not in the command, the shell history or the process list. For an unattended install set `STRATUM_SETUP_CODE` instead. The Linux command is offered when the hub has a public certificate ([Cloudflare Tunnel](cloudflare-tunnel.md)). A hub with only its own certificates shows the [one-line install](#one-line-site-install) for Linux, which pins the hub's key.

### Linux: a service or Docker

Both lines install everything they need, show six numbered steps and end when the Stratum Relay is connected. Choose by what the computer is for:

| | Linux service (`linux.sh`) | Docker (`docker.sh`) |
|---|---|---|
| Runs as | systemd service `stratum-site`, user `stratum-site`, never root | A container, restarted by Docker |
| Needs | 64-bit Intel, AMD or ARM with systemd. No Docker | Any Linux with Docker, also 32-bit Raspberry Pi OS. Docker Engine and Compose are installed if missing |
| Installs | Its own Python 3.12 and the pinned packages in `/opt/stratum-site`, each checked by SHA-256. The computer's Python is not touched | The image, built on the computer |
| Reaches out to | The hub, `github.com` (uv and Python) and `pypi.org` | The hub, Docker Hub and `pypi.org` |
| Updates | Stratum Relay code, Python and packages by themselves ([automatic updates](#automatic-updates-of-the-install-itself)) | Stratum Relay code and the image by themselves ([automatic updates](#automatic-updates)) |

Both also install `curl`, `tar` and `iproute2` when missing, with `apt`, `dnf`, `yum` or `zypper`, allow syslog through ufw or firewalld from the site's networks only, and leave a port another program holds alone, saying which program it is. The Docker install tells Stratum the computer's address on the site network (the one it reaches the hub from), which DHCP/DNS agents and switch setup aim at; `sudo STRATUM_LAN_ADDRESS=192.0.2.10 sh /opt/stratum-site/install.sh` chooses another. A computer keeps the kind it was installed with: to change, run `sudo stratum-site uninstall` and paste the other line with a new setup code.

What you see:

```text
[1/6] Checking what this computer needs
[2/6] Downloading the connector from HUB
[3/6] Building the connector's Python 3.12 (about 150 MB)
[4/6] Pairing with HUB
[5/6] Setting up ports and the firewall
[6/6] Starting the connector
Connected to Stratum.
```

Output of the programs it runs (package manager, Docker, uv) goes to `/var/log/stratum-site-install.log` with times, not to the screen. When a step fails, the screen shows the step, the last lines of that program and one sentence on what to do. The log never holds the setup code or a setting. Running the same line again is safe.

Afterwards the computer has one command for both kinds:

| Command | What it does |
|---|---|
| `stratum-site status` | Is it running, connected and paired; which ports it listens on |
| `stratum-site logs -f` | What the Stratum Relay is doing (journal or container log) |
| `stratum-site doctor` | Checks DNS, TCP 443 to the hub, the clock, the pairing, the service and disk space, with the next step for each failure |
| `sudo stratum-site restart` | Also `start` and `stop` |
| `sudo stratum-site update` | Rebuilds with the hub's current version. No new code |
| `sudo stratum-site auto-update off` | No automatic updates of the install on this computer. Also `on` and `status` |
| `sudo stratum-site uninstall` | Removes the service or container, the pairing, the folder and the firewall rules |
| `stratum-site install-log` | Shows the install log |

`sudo sh install.sh --linux` or `--docker` does the same from a downloaded `https://HUB/stratum/site/install.sh`, and `--help` lists the options. `STRATUM_SITE_LOG` chooses another log file.

**Other ways to install** in the dialog has the one-line installs that carry the code, Docker on Windows, and the manual install. A hub with operator certificates shows **Create pairing code** for the site's `pairing-code` file instead.

## Reach the hub from other sites

Stratum Relays open a direct TLS connection to the hub on **TCP 443** and prove themselves with their own certificate. Nothing in between may end that TLS session.

- **On the server's own network**, the server's LAN address works as is, for example `10.10.10.254`.
- **From other sites**, use a public DNS name that points straight at your public IP, and forward TCP 443 on your router to the server. In Cloudflare this record must be **DNS only** (grey cloud). A proxied record (orange cloud) or a Cloudflare Tunnel hostname ends TLS at Cloudflare, so the direct hub cannot pair through it. Use [Cloudflare Tunnel mode](cloudflare-tunnel.md) instead, or add a second, DNS-only name such as `hub.example.net` for Stratum Relays.
- Give the hub both names so either works: `sudo ./stratumctl set-hub hub.example.net 10.10.10.254`. The first name goes into setup codes, and every name is in the hub certificate (`CONNECTOR_HOST`, `CONNECTOR_ALIASES`). In the Stratum Relays dialog, the **Windows app** tab then asks where the site computer is and shows the matching setup code. `sudo ./stratumctl setup` asks for the public name when the hub only has a private address, and `set-hub` warns when a name resolves to Cloudflare.
- [Cloudflare Tunnel mode](cloudflare-tunnel.md) carries Docker Stratum Relays and the Windows app (MSI 0.5.0 and later) through the tunnel instead, with no inbound port.

Paste the whole setup code (`HOST CODE.FINGERPRINT`) into the Windows app. The bare one-time code is only for manual installs with your own certificates, and the dialog keeps it behind **Manual install with your own certificates**.

## One-line site install

Behind [Cloudflare Tunnel](cloudflare-tunnel.md), sites connect to the tunnel hostname and the hub's key is proven inside the connection instead of by TLS. Everything below applies the same way.

This is the easy path. The hub runs its own certificate authority and each site pairs with one command. Steps 1 to 3 below are for operator-managed certificates instead.

1. On the central host, turn on the hub with the address sites will use: `./stratumctl set-hub stratum.example.net` (or `--hub` when installing). Allow **TCP 443** to it from the sites. The hub creates its CA and server certificate in the state volume on first start.
2. In **Sites → Stratum Relays**, choose **Linux** or **Windows**, enter a Stratum Relay name and choose **Create setup code**. The dialog shows a ready-to-paste command on the **Linux · with the code**, **Docker · with the code** and **Windows · Docker** tabs, with the code filled in. It works once, for one hour. **Wizards → Stratum Relay setup** shows the same command. If the hub has a LAN address as well, choose where the site computer is and the command uses the matching address.
3. Paste it on the site host. On Ubuntu, Debian and Raspberry Pi OS (64-bit or 32-bit) use root or a user with `sudo`. A minimal install without `curl` or `sudo` is fine: the command adds `curl` itself, and root needs no `sudo`. Windows needs an administrator PowerShell.

The command downloads the site installer from your hub and checks its SHA-256 before running it. The installer installs Docker and Docker Compose if they are missing (Docker Desktop on Windows; on Linux from Docker, or from the distribution's own packages when Docker's site is unreachable), waits for a new machine's own background updates to finish, downloads and checks the Stratum Relay bundle, builds the image for the host's CPU (x86-64, arm64 or armv7), pairs, writes `.env` with the site's management networks, starts the Stratum Relay and says when it is connected. It lives in `/opt/stratum-site` or `C:\ProgramData\StratumSite`.

How pairing stays safe:

- The command carries the pairing code and the SHA-256 of the hub's CA. Downloads pin the hub's server key, so the code is only sent to your hub.
- The site makes its own key. It checks the CA against the fingerprint and that the hub's certificate was issued by it before it sends the code with a certificate request. The private key never leaves the site.
- The code is spent in the same database transaction that records the new certificate, so it yields one Stratum Relay at most. Only its hash is stored.
- The hub serves the Stratum Relay bundle and `install.ps1` only to a pending code or a paired Stratum Relay. `install.sh` holds public values only (the hub's name and key fingerprints) and is served to anyone, so it can ask for the code itself. The separate console downloads require an administrator session; they hold no pairing code, key or site profile.

To rebuild a site later, run `sudo stratum-site update`, which is `sudo sh /opt/stratum-site/install.sh` (Windows: `C:\ProgramData\StratumSite\install.ps1` as administrator). It fetches the hub's current version over mutual TLS without a new code. For private device HTTPS trust or SSH host keys, see [Trusted certificates and host keys](#trusted-certificates-and-host-keys).

The Windows app pairs through its [guided setup](windows-connector.md#guided-setup-recommended), with the setup code from the **Windows app** tab on direct TLS hubs.

Limits: Client certificates are short-lived and [rotate on their own](#certificate-rotation), so a connected site never needs pairing again for expiry. Pair again only if a Stratum Relay stays offline until its certificate expires (45 days by default). Docker Desktop on Windows starts only after a user signs in. The Docker install has been run on Ubuntu 22.04 and 24.04. The Linux service install has been run on Ubuntu 24.04 up to a connected Stratum Relay, but its systemd service has only been checked with `systemd-analyze verify`, not started on a real host yet. Neither has been run on a real Debian, Fedora or Raspberry Pi host yet. A Linux service does not update its Python or packages by itself.

## 1. Prepare the installation

Use the same Stratum version on both ends. Back up the full installation before upgrading. Stop old pollers before enabling remote sites. Migration 009 adds site assignments, Stratum Relay sessions and job ownership. Pre-upgrade polling workers do not honor remote assignments. Set the full installation's `MANAGEMENT_CIDRS` to the approved management networks. Set the organization's ranges and a more specific network under **Sites → Edit**. Use distinct collector pools for organizations with overlapping addresses.

Give the hub its own reachable DNS name, for example `hub.example.net`. Route **TCP 443** to its listener on port 8443. If the dashboard already occupies 443, use a separate IP or route by SNI with TLS passthrough. The hub verifies the client's certificate itself. A conventional HTTP reverse proxy that terminates TLS will break pairing. Keep the UI behind its usual HTTPS access controls. Allow only approved site sources where practical.

Use a dedicated private CA and a unique client certificate per Stratum Relay. The hub certificate needs server authentication and a subject alternative name matching the configured DNS name. Client certificates need client authentication. Keep the signing key offline. Store PEM files outside source control, readable only by the service account (container UID 10001). Include the leaf and any intermediate certificates in `cert.pem`.

| File | Central host in `connector-secrets/hub/` | Site host in `connector-secrets/site/` |
|---|---|---|
| `cert.pem` | Hub certificate chain | Unique client chain |
| `key.pem` | Hub private key | Client private key |
| `ca.pem` | CA trusted to sign clients | CA trusted to sign the hub |
| `pairing-code` | Never needed | Temporary file from step 3 |

**Isolated lab only.** Run `python connector_lab.py hub.example.net --sites 2` in a trusted, empty staging directory using the script's absolute path if needed. This generates seven-day credentials under a new `connector-secrets` directory and discards the signing key. The second client lives under `site-2`. Securely transfer just the appropriate directory to each machine. Use the name `site` on each site host. Never distribute another site's key. Use managed certificates for long-lived deployments.

## 2. Start the hub

On the **central host** with the existing Compose project, put the hub files in place and set `CONNECTOR_BIND` to the IP that should serve 443. The opt-in profile otherwise publishes 443 on all interfaces. Confirm that the firewall allows the intended site egress addresses. Leave the profile off to keep the default installation unchanged.

```sh
docker compose --profile connectors up -d --build
docker compose --profile connectors logs --tail 30 hub
```

The hub shares the API's state volume, database configuration and installation key. Keep these exclusively on the central side. A native installation can run `python connector_hub.py` with the same environment as the API. Set `CONNECTOR_TLS` to the hub directory and forward TCP 443 to `HUB_BIND` and `HUB_PORT` (default 8443).

For Helm, set `connectorHubSecret` to an existing Secret containing `cert.pem`, `key.pem` and `ca.pem`. The chart adds a hub Deployment and an internal `stratum-hub` Service on TCP 443. Provide an external TCP load balancer with passthrough. Leave this value empty to omit both resources.

## 3. Pair a site

**Windows x64** users can follow the [MSI and Start menu instructions](windows-connector.md) after starting the hub. The menu handles the certificate files, pairing code, service startup and reconnection. The following steps cover Docker and native Python installations.

1. Sign in as a platform administrator or an administrator with Full access to the organization. Choose the organization, then **Sites → Stratum Relays**. Prepare the remote host before creating the code. **Creating the first code pauses local polling for the site immediately.** Wait for any active local poll, check, console or vPC change to finish first.
2. Enter a unique Stratum Relay name. Choose **Create pairing code**. The code is shown once and expires in one hour. The server stores its hash.
3. Transfer the code securely to the site's `connector-secrets/site/pairing-code` file as a single ASCII line. Keep it out of command lines, logs, URLs and version control. Use the site archive built with `python package_connector.py` on the central checkout, a dedicated site checkout or a site image. Never copy the central `.env` file.
4. Set the following variables in the **site host's** `.env`. Replace the example network with the smallest permitted local management range. It is checked independently by the site process.

```dotenv
CONNECTOR_HOST=hub.example.net
MANAGEMENT_CIDRS=192.0.2.0/25
```

5. Start the site service. For private device HTTPS trust, enter the certificate authority under [Device sign-ins](#trusted-certificates-and-host-keys) once it is connected. For SSH reads, confirm each switch's host key on the Routing page.

```sh
docker compose -f compose.connector.yaml up -d --build
docker compose -f compose.connector.yaml logs --tail 30 connector
```

A native site host can install `requirements-connector.txt` and run `python connector.py` with the same environment variables exported and `CONNECTOR_TLS` pointing to the site directory. The site process always dials port 443. A native process does not read Compose's `.env` automatically.

6. Check for **Connected** and a fresh heartbeat in the site dialog. Compare the SHA-256 fingerprint with the client certificate issued for this site. Remove the pairing-code file once connected. The bound certificate handles subsequent reconnects. Use **Devices → Add switch → Test connection** against an approved lab device, then verify its first poll and history.

![Pairing status in the Sites dialog](connector.png)

## Restart a Stratum Relay

Open the Stratum Relay under **Relays** and choose **Restart**. An organization administrator can do that at any time while it is connected.

|What|Where it works|How long|
|---|---|---|
|The relay software|Every install: mini PC, virtual machine, Docker, Linux service, Windows|Less than a minute|
|The whole computer|A Stratum Relay or Stratum VRelay installed from Stratum's own image, once its current install offers it|A few minutes|

- The order is offered for two minutes and has a number that the relay takes once. A relay that was away finds no old order waiting.
- The relay finishes what is under way first, for a minute at most. While it tries out an update it refuses.
- The page says what came of it, and Activity and the audit log keep who asked.
- On a computer of your own (Docker, Linux or Windows) Stratum never restarts the computer: other programs run there too.

## The log of a Stratum Relay

The **Logs** tab on the page of a Stratum Relay shows what its software says about itself: starts and stops, the connection to Stratum and why it broke, updates, parts that failed, devices that stopped answering, and every 15 minutes its memory, open files and free disk. Choose **Warnings and errors**, search, or download all of it as a text file.

- The relay keeps the log on its own disk, in two files of 1 MB. Lines from an outage, a crash or a power cut arrive when it is connected again. After a crash the log says that the software ended without stopping.
- In **Activity**, **Its log before that** at an outage shows the lines that came just before it.
- Stratum keeps 30 days and at most 20,000 lines of each relay (`connector_self.py`, migration 176).
- The log holds our own sentences, numbers, addresses and kinds of errors. It never holds passwords, configurations or what a device sent, and anything that looks like a secret is taken out at the relay and once more on the server.
- A relay sends its log after its next update.

## Remove a Stratum Relay

Open it under **Relays** and choose **Remove**. The dialog says first what the site loses: devices that are not read any more, devices that send their logs to its address, and DHCP/DNS agents that report through it.

- **Connected**: it finishes its work, deletes its key and stops. If it does not confirm within 10 minutes, or you choose **Remove it at once**, Stratum ends its certificate without waiting.
- **Offline**: it is removed at once. If it ever comes back, it cannot connect.
- **Lost or stolen**: tick that, and its serial number can never join again. Stratum also tells you if it tries.
- **The last one at a site**: choose whether the server itself reads the devices from then on.

Its certificate, status, own log and open alerts go, and channels that got an alarm about it hear that it is over. History, logs of devices and the audit log stay. **Relays › To clean up** lists relays that have been offline for 30 days, setup codes nobody used, and sites that wait for a relay and have none. Unused setup codes go by themselves 7 days after they ran out. **Removed in the last 90 days** says who removed what and how to take the software off its computer.

To replace a relay, use **Manage › Swap** instead: the new one keeps the name and the settings.

On a Linux or Raspberry Pi site host, remove the software with `sudo stratum-site uninstall`. An install from before that command existed:

```sh
cd /opt/stratum-site
sudo sh site-firewall.sh remove   # syslog rules it added to ufw or firewalld
docker compose -f compose.connector.yaml down -v
```

`down -v` also deletes the volume with downloaded Stratum Relay updates. Delete the folder afterwards if you no longer need its certificates and settings. A Windows site is removed through **Installed apps** (see [windows-connector.md](windows-connector.md)).

## Redundant Stratum Relays at one site

Install two Stratum Relays at the same site on **separate machines**, for example two Windows hosts, two Docker hosts or one of each. Each machine needs its own client certificate and key and its own pairing code. Both dial the same hub on outbound TCP 443. Nothing at the site listens, and the two hosts never talk to each other. Migration 013 adds the failover mode, the preferred Stratum Relay and per-connector delivery counts.

1. Pair the first Stratum Relay as above.
2. Open **Sites → Stratum Relays** again. The form now reads **Add a backup Stratum Relay** and suggests the next name, such as `branch-02` after `branch-01`. Create the code. Pairing a second Stratum Relay never pauses polling.
3. On the second machine, use its own certificate folder. With the lab script, `python connector_lab.py hub.example.net --connectors 2` writes `site` and `site-2`. Copy `site-2` to the second machine and name it `site` there. Never copy one host's key to the other.
4. Choose a failover mode in the dialog:
   - **Shared** (default): every connected Stratum Relay claims work. A device lease lets only one Stratum Relay read a device at a time, so nothing is polled twice. If one host fails, the other keeps going without any switchover.
   - **Active / standby**: only the preferred Stratum Relay claims work. The standby stays connected and reports *Standby* on its Windows status or in the dialog. When the active Stratum Relay disconnects, or misses heartbeats for 15 seconds, the standby takes new work on its next exchange. A returning preferred Stratum Relay waits 30 seconds of stable connection before taking work back, so a flapping link cannot bounce polling. Use **Make preferred** to pick the host. Choose this mode when one host has the better path to the devices or you want predictable load.
5. The dialog shows **Redundant**, **Degraded**, **No backup** or **Down**, each Stratum Relay's role and how many polls it delivered. The Health page lists every Stratum Relay with its role.

A device read already leased to a failed Stratum Relay finishes or times out after 60 seconds before another Stratum Relay can lease that device. Other devices move immediately. Revoking a Stratum Relay hands its work to the other. For certificate rotation with no monitoring gap, pair the replacement, confirm it is connected, then revoke the old registration.

## Find and adopt switches with a scan

A Stratum Relay can look for switches on its site and hand them to you to adopt. Open **Devices → Stratum Discover**, choose **New scan**, pick the Stratum Relay site, the ranges (up to 1024 addresses inside the site's management networks), a dedicated read-only monitoring account and the platforms to try. Migration 014 stores scans and their results.

- The server, through the Stratum Relay, checks each address for the management port of the chosen platforms (HTTPS 443, Junos 3443, SSH 22 for classic IOS), 32 at a time, and runs the same fixed identity read as **Test connection**. It tries at most three platforms per address and stops at the first rejected login, to avoid account lockouts.
- **The account is only sent to devices the site already trusts.** HTTPS reads verify the device certificate and SSH reads the host key, against the [lists of the site](#trusted-certificates-and-host-keys), before authenticating. Switches with untrusted certificates show **Not identified** with a trust reason. Add their CA or host keys there and scan again.
- Results list address, hostname, platform, model, serial and release, and mark addresses that are already managed. Tick the switches and choose **Adopt selected**. Adoption enrolls them at that site with the scan's account through the same site, organization and `MANAGEMENT_CIDRS` checks as the wizard. They are polled through the site's Stratum Relays from then on.
- The encrypted account and results are deleted after 24 hours, or at once with **Discard**. The API never returns the account. A scan whose Stratum Relay disappears is retried once on another Stratum Relay, then marked failed. Only an active Stratum Relay runs scans; a standby does not.
- Scans need administrator rights for the site and a paired Stratum Relay. Sites polled by the central worker cannot be scanned yet.

## Automatic Stratum Relay updates

Stratum Relays keep themselves on the central version. Each one reports the version of its code on every exchange with the hub. When central is updated, the hub offers the new Stratum Relay code over the same outbound connection, and the Stratum Relay installs it, restarts on it and confirms. Nothing at the site listens, and no package registry or Docker socket is involved. Migration 024 stores what each Stratum Relay runs and what it was offered.

- **What updates:** the Stratum Relay's own modules (`connector.py`, `connector_link.py`, `drivers.py`, `config_reader.py`, `routing.py`, `wireless.py`), exactly as central runs them. Launchers from this release (launcher API 2: the Docker image or Windows MSI built from it) also take `site_receiver.py`, `snmp_trap.py`, `site_guard.py`, `guard_device.py` and `wizard_commands.py`, so syslog intake and Stratum ChangeGuard follow central too. The hub builds both releases and offers each Stratum Relay the one its launcher accepts. The version is a SHA-256 over those files, so "up to date" means byte-for-byte the same code.
- **Named after Stratum:** each release carries the Stratum version it shipped with (for example `2026.12.19.24`, from `releases.js` or `STRATUM_VERSION`). The console and Health show that name, with the code hash under it, and migration 054 keeps the names of earlier releases so an older Stratum Relay still shows which Stratum it matches. Every Stratum update is a Stratum Relay update: when you run `./stratumctl upgrade`, Stratum Relays pick up the matching code within a minute, without a restart of the host. The small launcher (`connector_runtime.py`), Python and the pinned packages in `requirements-connector.txt` do not change this way. When a release needs different packages or a newer launcher, the Stratum Relay refuses it and the console shows **Needs reinstall**: rebuild the Docker image or install the new MSI.
- **Signed releases:** the hub signs each release with an Ed25519 key that is separate from its TLS key, created as `connector-release/signing.key` in the state volume on first start. Set `CONNECTOR_SIGNING_KEY` to a PEM file to use your own. Back this key up with the installation: if it changes, Stratum Relays refuse updates. A Stratum Relay pins the key the first time it sees one, over the mutually authenticated hub connection. For strict pinning, copy `connector-release/signing.pub` to the site as `release.pub` beside `cert.pem` before the first update. **Sites → Stratum Relays** shows the key's SHA-256 for comparison.
- **Checks at the site:** the signature, every file's SHA-256, plain module names only, at most 4 MiB, the launcher API, the Python version and the exact package versions. A refused release is never staged.
- **Trial and rollback:** the Stratum Relay finishes the jobs in hand, takes no new ones, then restarts on the release in place. The release must connect to the hub and complete three exchanges within three minutes. It must also receive everything the version before it did: a syslog, trap or DHCP port that no longer opens counts as a failure. If it crashes, fails to connect in time or the process dies before it confirms, the previous code returns and that release is not tried again on that host. The console shows **Update rolled back**. Certificates, the pairing, the profile and the trust files are untouched.
- **One at a time:** at a site with two Stratum Relays only one updates at a time, and in active/standby mode the standby goes first, so the site stays monitored. A single Stratum Relay updates on its own and is back within seconds.
- **Policy:** each site defaults to **Automatically**. Choose **When I choose Update** in **Sites → Stratum Relays** to hold updates and use the **Update** button per Stratum Relay. Set `CONNECTOR_UPDATES=0` on the hub to stop all offers.
- **Health:** the Health page has a **Stratum Relay versions** panel with the version central offers and, for every Stratum Relay, its version, how it runs (Docker, Windows service or Python) and **Up to date**, **Updating**, **Patch requested**, **Update queued**, **Update available**, **Update rolled back**, **Needs reinstall**, **Cannot update** or **Version unknown**. The Stratum Relays tile counts how many are on the central version, and **Needs attention** lists Stratum Relays stuck off it.
- **By hand:** **Overview → Stratum Relays** has an **Update** button on every Stratum Relay that is behind, and says what to do where no button can help (**Installer needed once**, **Needs reinstall**).
- **Manual patching:** organization and platform administrators can choose **Patch now** on a Stratum Relay, **Patch site** for every Stratum Relay at a site that is behind, or **Retry update** on a Stratum Relay that rolled a release back. A patch installs at the Stratum Relay's next check-in even when the site is set to manual, still one Stratum Relay per site at a time. A retry clears that release from the Stratum Relay's rolled-back list only after the release verifies again. Stratum Relays that need a reinstall or report no version cannot be patched remotely.
- **Where updates are kept:** Docker uses the `updates` volume at `/state` (see `compose.connector.yaml`). The Windows service uses `Site\updates`, which the configuration tool creates with write access for the service only; open the menu and save once after upgrading the MSI. A native install uses `CONNECTOR_STATE` (default `connector-state`) and must be started with `python connector_runtime.py`.
- **First time:** Stratum Relays installed before this feature report no version (**Version unknown**). Reinstall each once (new image or MSI) to get the launcher. After that they follow central automatically.
- **API 2 safety:** an API 2 launcher refuses any release that would replace the launcher, Python packages, the Windows service or the setup tools, or a standard-library module name, and still checks every signature and hash. A release that needs a newer launcher is refused with **Needs reinstall**.
- **Helm:** set `connectorSigningSecret` to a Secret holding `signing.key`. Without it the hub has no persistent key, so the chart turns Stratum Relay updates off.

The next three points need the launcher of the next signed install:

- **An outage is not a bad update:** when the previous code cannot reach the hub for a while either, the release was not at fault, and it may be offered again.
- **A confirmed update that starts to crash:** three crashes without reaching the hub in between bring the previous version back.
- **A restart during the trial:** starts the trial again instead of rejecting the release.

## A test group gets updates first

**Relays › Updates** shows which version runs on which Stratum Relay, those that are behind first, and decides how updates go out (`connector_rollout.py`, migration 168).

- **Test group:** tick one or two sites, for example your own office. Their Stratum Relays take a new version at once. The other automatic sites wait. Sites set to **When I choose Update** still wait for you. Without a test group every automatic site updates at once, as before.
- **When the others follow:** after every Stratum Relay in the test group that could take the version has run it for the time you choose (1 hour to 1 week, 1 day at first), has been connected for at least 10 minutes without a break and has no serious problem, such as a full disk. A new Stratum version starts again from the test group.
- **What stops it:** one in the test group went back to its earlier version, was not seen again after it got the update, or has a serious problem. If nothing in the group can take the version, nothing goes out either. The page says which and why.
- **What you can decide:** **Hold back** keeps a version where it is. **Continue** lets the test group decide again. **Release to all sites now** does not wait. All three are for this version only and are in the audit log. **Update** on one Stratum Relay always installs it there.
- **The install around the code** (Windows app, Docker image, Linux service) is judged by itself. When the test group has none of that kind, one computer goes first, as before.
- **Several organizations:** an organization follows its own test group, and also the one of the default organization when there is one, so your own office can protect every client. Its administrators can still release to their own sites.
- **After a rollback of Stratum itself** every Stratum Relay is asked to follow at once, without the test group, because it must match the server.

## When the link breaks

A Stratum Relay keeps one outbound connection to Stratum and exchanges with it every 1.5 seconds. Nothing at the site has to be touched when that connection is lost (`connector.run`, `connector_hub.exchange`, `test_connector_link_faults.py`).

- **An outage:** the Stratum Relay tries again after 1, 2, 4 and up to 30 seconds, for as long as it takes. A reset connection is back in a few seconds. A path that goes silent without closing is noticed within 25 seconds.
- **One feature's fault is not the link's:** every feature's share of an exchange stands alone, at the site and on the server. When a report cannot be used, or a feature at the site fails or hangs, that share is left out and the Stratum Relay stays connected, so the update that repairs the feature still arrives. The server writes **Stratum Relay rejected** with the name of the part to the System log, at most once in ten minutes per part, and never the report itself. From a batch of logs only the lines that cannot be stored are dropped, and the rest is stored. A database that is away still fails the whole exchange: nothing is acknowledged that was not stored.
- **A slow server:** the Stratum Relay waits up to 30 seconds for an answer and the server up to 45 seconds for the next report. Before 2026-12-27 it was 10 and 12, so a busy server made every site hang up and connect again.
- **A link that opens and fails at once** waits longer each time, like one that does not open.
- **A hang:** when the link does nothing at all for 5 minutes, not even a try, it is stopped and started again. After three such stops in a row, or when the program stands still for 10 minutes, the process ends and systemd, Docker or the Windows service starts a fresh one.

## Logs during an outage

A Stratum Relay on this version keeps syslog, SNMP traps and firewall logs on its own disk when it cannot reach Stratum, and sends them after it reconnects (`log_spool.py`, `connector_health.py`, migration 153).

- **When:** 20 seconds without an answer from the server, or when more than 10,000 messages wait in memory. What is in memory is written out about every minute, and when the service stops or the computer restarts. A power cut loses at most about the last minute.
- **Nobody can read them on the relay.** Each file is encrypted for this server only (`sealed.py`), before it touches the disk. The Stratum Relay itself cannot read it back, and a stolen disk gives nothing away. A message can hold a password that somebody typed in the wrong place, so nothing is ever written in the clear. A Stratum Relay that has not received the server's key yet keeps messages in memory only.
- **The disk cannot fill:** the files take at most 10 GB, or 10% of the disk if that is less. They always leave at least 2 GB and 10% of the disk free. When the space is used up, the oldest are deleted first. Files older than 14 days are deleted.
- **You are told:** the Stratum Relay's page shows how much waits. Deleted messages are counted, shown under **Needs attention** and reported by the site's **Stratum Relay** alert rule.
- **After the outage:** new messages go first, the kept ones follow, oldest first. They keep the time they arrived at the Stratum Relay, corrected when its clock is wrong. Each file is stored once, even when the link breaks while it is sent. Old messages do not open new issues, because a port that went down hours ago may be up again.
- **Not kept:** flow records, decrypted traffic, RADIUS accounting and copies of DHCP requests wait in memory only, as before. A long outage loses them.

## System status of a Stratum Relay

**Relays › All relays** lists every Stratum Relay of the organization. What needs attention stands above the list. Click a name to open its page, which has four tabs: **Status**, **Activity**, **Devices** and **Features**.

**Status** shows the processor, memory, disk and how long the computer has been running, the last 24 hours as charts, the logs that wait on its disk, its version, and each of its jobs: device monitoring, everything it listens for, the copy of the traffic and intrusion detection. Each job says whether it runs and when it last heard something. The Stratum Relay reports every 15 seconds and the page refreshes with the console. Only administrators of the whole organization can open it.

The page also answers three questions about a Stratum Relay that is on site:

- **How reliable is it?** The share of the last seven days that it was connected, with every outage on a line.
- **What happened?** The **Activity** tab. The last 30 days, newest first: outages, restarts of its computer, updates, a new address, problems that began or ended, tamper alerts, logs delivered after an outage, and what an administrator did. Gaps of a minute or less are not outages; three or more of them within an hour get one line. A restart of Stratum itself is not counted against the Stratum Relay.
- **What does it receive?** The **Devices** tab. Messages and device readings per 10 minutes, which devices at the site do not answer, and every device that sends something: what it sends, when it was last heard, and why Stratum refuses its messages if it does. Senders with a problem come first. An unknown address is a device that is not in Stratum yet.

The **Features** tab has everything that can be switched on for its site: DNS blocking, threat lists for the firewall, decoys and intrusion detection. A feature runs on every Stratum Relay of the site. What it found is on its own page, under **See results**.

**All relays** shows the last seven days of all of them under **Lately**, and what each one received in the last hour. The history is kept for 90 days and starts with the update that brought it. It never holds the contents of a message.

These show under **Needs attention**, in the list, and send an alert through the site's **Stratum Relay** rule, once when they start and once when they end:

| Problem | Limit |
|---|---|
| Disk nearly full, full | 85%, 95% |
| Memory | Less than 8% free |
| Processor | 90% busy on average over 10 to 15 minutes |
| Clock | More than 2 minutes off |
| Kept logs | Cannot be written, or some were deleted in the last day |
| Intrusion detection | Missed 1% or more of the copied traffic |
| Update | One went back by itself |

Processor, memory and running time are read on Linux. A Windows Stratum Relay reports its disk only.

## Automatic updates of the install itself

The section above replaces the Stratum Relay's own code. The rest of an install (the Windows app, the Docker image with its Compose file and scripts, or the Linux service with its Python) changes rarely, and updates itself too, with a second signature that no Stratum Core can make. How it is protected is in [connector-security.md](connector-security.md#updates-of-the-install-itself).

| Install | What updates it | First time |
|---|---|---|
| Windows Stratum Relay | The service **Stratum Updater** (`StratumUpdater`) | Run the new installer once |
| Windows DHCP/DNS agent | The same service | Arrives by itself with a normal release |
| Linux service (`linux.sh`) | A systemd timer, every minute as root (`site-service.sh`) | From the first install |
| Linux, Raspberry Pi with Docker | A systemd timer (or cron), every minute as root | `sudo sh /opt/stratum-site/install.sh` once |
| Docker Desktop | A scheduled task of the person who installed it, while signed in | `C:\ProgramData\StratumSite\install.ps1` once |
| ZIP package, plain Python | Nothing: update by hand | |

- **Order:** a Stratum Relay's code goes first. Then one computer in the whole installation takes the new install, and the others wait until it runs it. After that one computer at a time at each site, the standby before the active Stratum Relay.
- **Going back:** the new version has ten minutes to reach Stratum. Otherwise the old one is put back and the new one waits for **Retry update**. If the old one cannot reach Stratum either, it was an outage, and the update is tried again after six hours. A power cut continues where it stopped. The very first self-updating Windows app of a DHCP/DNS agent has only Windows Installer's own undo.
- **Policy:** the site's setting applies. At a manual site **Update** covers the code and the install. `CONNECTOR_UPDATES=0` stops both everywhere.
- **Off on one computer:** Linux `sudo stratum-site auto-update off` (without that command `sudo sh /opt/stratum-site/site-update.sh off`); Docker Desktop `site-update.ps1 off`; Windows, as administrator: `reg add "HKLM\SOFTWARE\Stratum\Site Connector" /v UpdaterOff /d 1`. Delete the value, or use `on`, to turn it on again.
- **Logs:** Linux `journalctl -u stratum-site-update` and `/var/lib/stratum-site-updater/*.log`; Windows `C:\Program Files\Stratum Site Connector\Updater\install.log`.
- **Needs:** a Docker site builds its image, so it must reach Docker Hub and PyPI. A Linux service builds its Python in a new folder beside the one in use, from github.com and PyPI. The old Stratum Relay keeps working during the build. `.env`, certificates and pairing are never touched.

## Certificate rotation

With the built-in CA (the one-line install, the Windows setup code and every tunnel hub), each Stratum Relay swaps its key and certificate on its own, so a leaked key stops working within days and nobody has to re-pair a site. Migration 054 adds the tracking.

- **How often:** every `CONNECTOR_ROTATE_DAYS` (default 7). New client certificates last `CONNECTOR_CERT_DAYS` (default 45, so a site can be offline for weeks and still reconnect). Set both on the hub.
- **Two steps, never a lockout:** the hub asks a connected Stratum Relay to rotate. The site makes a new P-256 key, which never leaves it, and sends a certificate request inside its authenticated link. The hub signs it (the hub decides the name, usage and lifetime, never the request) and keeps the old certificate valid. The Stratum Relay stores the new one in its state folder (Docker `/state`, Windows `Site\updates`, native `CONNECTOR_STATE`, mode 600) and reconnects with it. The first connection with the new certificate makes it the current one and ends the old sessions. If the new certificate is refused before that first use, the Stratum Relay goes back to the previous one by itself.
- **Key protection:** the new key is created in the host's TPM when it has one, in Windows key storage with export blocked otherwise, and in a file only where neither exists. The state folder then holds a reference, not a key. A Stratum Relay whose key is still in a file on a host with a better store rotates at its next check-in, without pairing again. The console shows the store per Stratum Relay. Details and limits: [connector-security.md](connector-security.md#key-protection).
- **Overlap window:** the certificate a Stratum Relay rotated away from still opens a session for `CONNECTOR_OVERLAP_HOURS` (default 24, 0 to 168, set on the hub; 1 hour at most when the old key was a file and the new one is protected). A host restored from a snapshot, or one that lost its last disk writes, comes back with the previous certificate and is told to rotate at once. After the window the old certificate is refused and the console shows **Old certificate used** if anyone presents it.
- **No reboot:** the Stratum Relay reconnects in about a second. Polling, syslog and consoles continue on the new session.
- **Pairing still wins:** pairing a host again (new setup code) always uses the new install certificate, not a rotated one left in the state folder.
- **Retired certificates:** after the overlap window they are kept only so an older install script can still download install files, and only until they expire (at most `CONNECTOR_CERT_DAYS`). They never open a Stratum Relay session.
- **Direct hub and protected keys:** a key in a TPM cannot be a TLS client certificate, so such a Stratum Relay checks the hub with TLS and then proves its key inside the signed channel that tunnel hubs already use. Stratum Relays with a key in a file keep using mutual TLS. Both arrive on the same port.
- **Console:** **Sites → Stratum Relays** shows "Certificate rotates every 7 days · current since … · next …", **Rotation in progress**, or the last rotation problem. **Rotate certificate** asks a connected Stratum Relay to rotate at its next check-in (audited). Health lists a Stratum Relay that could not rotate.
- **Hub certificate:** the built-in hub certificate lasts 90 days and is renewed 45 days before it ends. The direct hub loads the new one within an hour without a restart; the tunnel uses it on the next connection. A hub certificate from before this release (825 days) is replaced on the next start. The CA itself lasts 10 years.
- **Event log:** `connector.certificate.rotated`, `connector.certificate.reverted`, `connector.certificate.retired_used`, `connector.key.protected`, `connector.hub.renewed` and `connector.hub.renewal_failed`.
- **Limits:** Stratum Relays with operator-managed certificates, and Stratum Relays whose code predates this release, show **Certificate does not rotate**. They update their code automatically and then rotate. Sessions are capped at 12 hours so every connection proves a current certificate.

## What a Stratum Relay receives

**Sites → Stratum Relays** shows on each Stratum Relay what it receives right now and what it refuses. **What it receives** opens the details, also from **Syslog → Receivers**. Use it when a device's logs, traps, flow records or RADIUS do not show up.

- One block per port: syslog (UDP, TLS, TCP), SNMP traps, NetFlow and IPFIX, sFlow, DHCP requests, and RADIUS accounting on Stratum Relays that receive it. Each says how much arrived in the last hour and since the Stratum Relay started, with a bar per minute and when something last arrived.
- **Receiving**: something was taken in the last ten minutes. **Quiet**: it was heard before, not lately. **Nothing yet**: no packet ever reached the port, so look at the device's settings and the firewalls on the way.
- **Refusing**: packets arrive and are not taken, by the Stratum Relay or, for a wrong trap or RADIUS password, by the server. The reason and what to do about it are listed, such as a sender outside the management networks, or SNMP v2c instead of v3.
- **Senders** names who sent, how much was taken and refused, and when. A syslog or trap sender that is not a device in Stratum is marked: its messages are not kept.
- **Not listening for** lists what is off, and where to turn it on.

The Stratum Relay counts in memory and reports every 15 seconds while something arrives, else every minute. Its counts start again when it restarts; the time something was last heard is kept on the server (`connector_listeners`, migration 116). It sends counts, sender addresses, times and reasons, never a message. A Stratum Relay remembers 256 senders per kind and reports the latest 12 it took from and 12 it only refused. Older Stratum Relays show their ports without counts until they update.

SNMP polling is not listed, because there the Stratum Relay asks the devices. API: `GET /connectors/listeners?site=&connector=` (administrators, their own organization and site).

A new listener calls `site_receiver.ACTIVITY.saw`, `.refuse` and `.port`, and has a line in `listeners.KINDS`.

## Client DHCP requests (optional)

A Stratum Relay can listen for client DHCP requests so Stratum learns hostnames and device fingerprints (DHCP option 55) even without access to the DHCP server. It only listens and never answers, so the real DHCP server is unaffected.

1. Add `dhcp` to the Stratum Relay's `CONNECTOR_INTAKE` (for example `udp,tls,snmp,dhcp`). Docker listens on UDP 6767 inside the container: publish host UDP 67 to it. A native install sets `CONNECTOR_INTAKE_PORTS` with `dhcp=67` and needs an inbound firewall rule for UDP 67.
2. On each client VLAN's gateway add a second `ip helper-address` pointing at the Stratum Relay, next to the one for the DHCP server.

Requests are accepted only from relay addresses inside the site's management networks. Anything that is not a client request is dropped.

## Settings from the hub

The hub sends each Stratum Relay its site's management networks and the addresses of the site's [firewalls](firewall.md) whenever they change (the Stratum Relay reports a digest, so nothing is resent otherwise). The Stratum Relay applies them at once, without a restart, and keeps them in its state folder for the next start. A setting outside sane limits (a network wider than /8, a firewall that is not a single IPv4 address, more than 64 firewalls) is refused and the old one stays. `connector.config.applied` records each change.

## Outbound proxy

Set `CONNECTOR_PROXY=http://proxy.example.net:3128` on a site that must leave through an HTTP proxy. The Stratum Relay sends `CONNECT` to it and keeps every certificate check end to end. Only `http://` or `https://` with a host and port is accepted.

## Operation and limits

- The hub derives the tenant, site and collector from the authenticated registration. No credentials are sent to the site ([passwords stay on the server](#passwords-stay-on-the-server)). Still isolate the site host and limit its outbound device access with firewall rules.
- For each Stratum Relay the server has up to `STRATUM_SITE_POLLS` poll slots (3 unless set, at most 4) and an independent identity check slot. Pair additional Stratum Relays with separate certificates for parallel work and failover. See [redundant Stratum Relays](#redundant-stratum-relays-at-one-site). Active leases prevent duplicate writes. A disconnected device job can be reassigned after its 60-second lease. A check expires after 22 seconds and requires a manual retry.
- The site sends exchanges roughly every 1.5 seconds. A lost session goes offline on disconnect or after 15 seconds without a heartbeat. Reconnects use increasing delays up to about 30 seconds. A job that is under way when the link drops waits up to 20 seconds for it. Expired leases, revoked sessions and duplicate results cannot update history. No new polling occurs without the hub. Reports are limited to 16 MiB and timestamps represent central receipt.
- **Revoke** invalidates the registration at the hub. Connections it carries end within seconds. Device passwords need no change because of a compromised Stratum Relay, unless a device uses SNMPv2c or Stratum ChangeGuard was set up there before 2026-12-26. Built-in CA Stratum Relays [rotate their certificates on their own](#certificate-rotation). With operator certificates, pair a replacement with a new name and key, verify its heartbeat, then revoke the old registration. The hub records each Stratum Relay's client certificate expiry at every handshake (migration 027). From 30 days before it, the Stratum Relay dialog shows **Certificate expires**, Health lists it under **Needs attention**, and a site's **Stratum Relay** alert rule sends one message when it starts expiring and another if it expires. An expired certificate cannot reconnect. Stratum Relays paired before 027 show their expiry after their next reconnect. The hub records its own server certificate expiry when it starts and whenever it renews it (migration 028), and Health warns 30 days ahead; the built-in certificate renews itself, while an operator certificate needs a hub restart after you install a renewed one. Restart the hub when changing its TLS files.
- With no paired Stratum Relay, monitoring stays paused. To return to the original worker, revoke every Stratum Relay, including expired codes, then choose **Restore polling worker**. Confirm the worker has an authorized network path first.
- For a pending or offline site, check the DNS name, certificate expiry, clock, mutual trust, pairing deadline, firewall and TLS passthrough. Check the host process can read the key. For missing data, compare the central and site CIDRs, collector pool and device trust files.
- Under Python 3.12 with development dependencies installed, `python -m pytest -q test_connectors.py` runs isolated simulated monitoring. `python tests/connector_install.py` requires free loopback TCP 443 and stages the two Dockerfile file sets in temporary directories. It runs separate API, worker, hub and site processes and verifies pairing, disconnect, hub restart and certificate-only reconnect. It does not build container images or contact switches.
