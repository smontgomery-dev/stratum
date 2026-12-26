# Routing and switch access

## Start with a switch

Open **Network → Devices** and select a switch. The actions above its existing switch face keep that switch selected. A wireless controller has its own workflow. Choose a numbered port before **Configure** to start with that port.

- **Routing** opens the selected switch in the [routing workspace](routing.png). The sidebar also opens Routing directly. Select a site, switch and reported VRF. The protocol filter narrows the table while the summary counts cover the entire VRF.
- **Configure** creates a [reviewable plan](configure.png) on supported releases. Administrators can prepare and copy a plan without connecting. The plan is held in the page. Check current settings, licensing, interface mode, routing policies and an independent recovery path first.
- **Remote console** expands the [terminal](terminal.png) directly below the switch face. You can also choose **Open terminal** above the port list. The same panel opens from Routing, peer details or a reviewed plan. Inventory refreshes preserve the session. Expand the terminal for more space or return to the [inline view on mobile](mobile-terminal.png). Closing the terminal or switch panel ends the session. An administrator needs an explicit server-side grant. Connect starts an interactive session with the switch account in that grant. Neither enrollment credentials nor credentials entered into the browser can open this session.

**Manual SSH changes can interrupt connectivity immediately. There is no automatic rollback for this work.** The vPC rehearsal timer is separate. With a reviewed plan, **Type next line** types one line into the active terminal. Verify the prompt and text before pressing Enter, then inspect the response before continuing. The line counter tracks typing only. Reconnecting resets it. The operator owns verification, reversal and any decision to persist changes.

For offline exploration open `index.html` and choose **Explore demo**. Type `help` in the simulated console. The demo models selected commands and a session-local configuration buffer. It does not run a network OS or converge a routing topology.

## Read the observations

Select a path or neighbor count on **Protocols** to see records. **Routing table** shows IPv4 and IPv6 prefixes, next hops, interfaces, distances and metrics as available. Select a [neighbor](peer.png) to compare its latest state with the previous sample and inspect a reported path to the peer when the identifier is routable. A change of peer address, interface or VRF starts a new identity. **Changes** compares normalized records across the latest two reports. A state transition can appear as a removal and an addition. An unavailable table is excluded from comparisons.

**Troubleshoot** offers protocol-specific checks. Enter a destination IP to find the longest reported prefix and all matching paths of that length across protocols in the selected VRF. This uses the reported routing table. It cannot verify actual forwarding, recursive resolution, policy routing, hardware programming or end-to-end connectivity. A missing match can reflect a collection gap. For live diagnostics use an authorized console.

“Observed” means a matching path or adjacency was reported. “Present” is a membership observation only. Transient states can be normal. Missing, incomplete, denied or oversized tables may be unavailable. Unrecognized individual rows may be omitted. A reported zero applies only to parsed records. The display does not establish whether a protocol is configured or healthy.

## Enable read-only collection

Upgrade with migration `007.sql` after following the backup and worker shutdown guidance in the [README](../README.md). The migration adds two normalized routing snapshots per switch and short-lived console reservations. Database access exposes network topology. Protect the database and backups accordingly.

Routing reads are **on by default** (fixed show commands over the monitoring login, no writes). To turn them off set `STRATUM_ROUTING=0` in `.env` (Compose) or `routing=false` (Helm). The server decides for its Stratum Sensor sites too: the poll job says whether to read routing, and a site's own `STRATUM_ROUTING` setting no longer blocks it (the Windows app no longer has its own routing box).

**SSH host keys.** Platforms read over SSH (Catalyst IOS XE and IOS, SONiC) log in only to a switch whose SSH host key an administrator confirmed in Stratum. Until then the poll reads the key without logging in, and **Routing** shows its SHA256 fingerprint with **Trust this SSH key and poll again** (`POST /devices/{uid}/ssh-key`, audited). Compare the fingerprint with what an SSH client shows on the same network. A key confirmed in the device page's Terminal setup is used too. The key is stored with the device (`devices.ssh_key`, migration 048), travels to Stratum Sensor sites in the poll job, and is cleared by **Replace hardware**. A changed key stops routing reads and is offered again as changed. An operator-managed `DEVICE_KNOWN_HOSTS` file is still honoured for devices with no key stored in Stratum. Permit the fixed reads below on the enrolled monitoring account. Do not grant configuration privileges to that account.

After an inventory poll, a supported switch gets at most 18 additional seconds for routing. **Poll now** queues an inventory poll. Neither opening Routing nor looking up an address sends a new command. Check the routing timestamp separately from the inventory refresh. Each normalized table is limited to 4,096 rows and 4 Mi characters of output. The fixed commands generally cover the default VRF. The selector includes additional VRFs only when the display identifies them. Avoid full Internet tables. Check load and command duration in an isolated lab before enabling a profile.

| Profile | Read transport and scope | Guided configuration |
|---|---|---|
| Nexus NX-OS 10.3(x) | NX-API HTTPS text. IPv4, IPv6, BGP, OSPF, OSPFv3, IS-IS, EIGRP, RIP and PIM | Cisco plans below |
| Catalyst IOS XE 16.12, 17.3–17.18, 26.1 and 26.2 (commands from the 17.12 guide) | Pinned SSH exec. IPv4, IPv6, IPv4 BGP, OSPF, OSPFv3, EIGRP and PIM. IS-IS and RIP routes may be visible without peer records | Cisco plans below |
| Catalyst IOS 15.2 | Pinned SSH exec. IPv4 routes only | Manual SSH |
| Arista EOS 4.3x | HTTPS eAPI text. IPv4, IPv6, BGP, OSPF, IS-IS and PIM | Manual SSH |
| SONiC | Pinned SSH exec. IPv4, IPv6 and BGP where supported by the distribution and account shell | Manual SSH |
| Other switch releases | No matching automatic profile | Manual SSH with separate permission |

The [fixed read lists](../routing.py) and [plan generator](../switch.js) are release-specific starting points. The release match alone cannot establish support for a particular SKU or license. Cisco plans cover interface description and state, VLAN creation, access and trunk membership, routed ports, SVIs, adding or removing IPv4 and IPv6 static routes, IPv4 unicast BGP peering, OSPFv2, OSPFv3, IS-IS, EIGRP, RIP and PIM sparse mode. Plans target the default routing context. Redistribution, authentication, policy, advanced BGP address families and non-default VRF configuration require manual review and entry. These are partial workflows and have not been exercised on physical hardware.

- Nexus commands reference the [10.3(x) show command index](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/n9k_show_commands_103x_CLT_chapter.html), [unicast routing](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-103x.pdf), [multicast routing](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/multicast/cisco-nexus-9000-series-nx-os-multicast-routing-configuration-guide-release-103x.pdf) and [interfaces](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x.pdf) guides.
- Catalyst commands reference the [9300 IOS XE 17.12 routing guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/rtng/b_1712_rtng_9300_cg.pdf), [multicast routing](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/ip_mcast_rtng/b_1712_ip_mcast_rtng_9300_cg.pdf), [VLANs](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/vlan/b_1712_vlan_9300_cg.pdf) and [2960-L IOS 15.2(7)E routing](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960l/software/15-2_7_e/configuration_guide/rtng/b_1527e_routing_2960l.pdf) guides.
- Check [Arista EOS](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf) and the installed [SONiC utilities](https://github.com/sonic-net/sonic-utilities) against your release. A CLI variant may require a separate sanitized fixture and parser.

## Enable an interactive session

Keep the gateway off by leaving `STRATUM_CONSOLE_GRANTS` unset. Access requires an administrator for the switch's organization and site, a matching collector, a permitted management address and an unexpired device grant. Discovery, monitoring and console credentials are separate. A console reservation blocks another console, a device move and vPC staging on the switch.

**Configure mode is a device write.** Stratum cannot limit what is typed in a console, so a console that uses a login able to change the switch counts as a device write. It is on by default. A platform administrator can turn it off under **Settings › Device writes › Configure-mode console**. While it is off, the automatic setup below is refused, Configure cannot be chosen, saved Configure access stops working (it comes back when the setting is turned on again), and the console opens only in **Observe** mode with its own login that the switch keeps read-only (for example privilege 1). Observe never uses the monitoring login, which is often privilege 15. Setting up console access needs an organization administrator. Operator grant files (`STRATUM_CONSOLE_GRANTS`, below) are set on the host and are not affected.

**No questions (with Configure-mode console on).** The first time an administrator opens **Terminal** on a switch, Stratum reads the switch's SSH host key, pins it (trust on first use), uses the monitoring login and opens the session. A later key change is refused until an administrator confirms the new key under **Change SSH login or key**. Set `STRATUM_CONSOLE_AUTO=off` on the API to require the confirmed setup below instead. UniFi switches have no command line and no console.

**No key step.** The terminal never opens with a request to read the SSH key. While Configure-mode console is off, a platform administrator sees one **Turn on configure mode** button in the terminal (other administrators are told who can turn it on), and the console opens right after. Applying a reviewed plan on a switch whose saved access is Observe moves it to Configure with the monitoring login and keeps the pinned key (`POST /devices/{uid}/console-setup/auto` with `{"configure": true}`). The hand setup, which reads and shows the key by itself, is behind **Change SSH login or key**, **Use a read-only login instead** or **Set up the SSH login by hand**.

**Older switches.** The console uses the same login path on every platform and answers a password or a keyboard-interactive prompt. When a switch shares no modern SSH algorithm with Stratum (Cisco IOS 12 and 15, early NX-OS), the console alone retries with SHA-1 key exchange and MAC, CBC ciphers and ssh-rsa signatures, shows that in the terminal and logs event 1621. The pinned host key is still checked and polling never uses these. Set `STRATUM_CONSOLE_LEGACY=off` on the API to refuse such switches.

**From the device page (confirmed setup).** Administrators open a switch, choose **Terminal**, then **Read SSH key**. Stratum reads the switch's SSH host key without logging in and shows its SHA-256 fingerprint; compare it with your SSH client (PuTTY: Event Log, "Host key fingerprint"). Choose **Use the monitoring login** or enter another SSH login, pick Configure or Observe, and choose **Trust this key and turn on console**. Access is stored per device (table `console_access`, login encrypted with the Stratum key), applies to every administrator in the switch's organization and site, lasts 7, 30 (default) or 90 days (**Available for**), and is audited (`console access set …`, `console access renewed …`, `console access removed`). When it runs out the panel says so and offers **Renew** with the same pinned key and login; renewing ends an open session. **Change SSH login or key** in the panel replaces or turns it off. Offboarding or replacing the switch forgets the key. Set `STRATUM_CONSOLE=off` on the API to turn the console off for the whole server.

**Switches at Stratum Sensor sites.** The server reads the SSH key and runs the SSH session itself, over the Stratum Sensor's relay link; the Stratum Sensor only passes the encrypted connection on ([connectors.md](connectors.md#passwords-stay-on-the-server)). The API queues an encrypted request ([console_relay.py](../console_relay.py), migration 046 `console_relays`); the process that holds the relay takes it within about 1.5 s, only for addresses inside the site's management networks. It checks the switch's key against the pinned line before it sends the login. Through Cloudflare Tunnel that process is the API itself; with a direct hub, the hub passes the terminal to the API at `STRATUM_API_URL` (default `http://api:8000`). The Stratum Sensor needs a release that passes device traffic (it updates itself from the hub). HA installs with several API nodes are not supported for Stratum Sensor consoles yet: the terminal and the stream must reach the same API process.

**Session reliability.** The SSH session belongs to the server (or the Stratum Sensor), not to the browser tab ([gateway.py](../gateway.py) `Live`).

| Event | What happens |
|---|---|
| The browser's connection drops (Wi-Fi change, laptop sleep, proxy or tunnel reset) | The switch session stays open for 90 seconds. The terminal reconnects by itself, first after 0.4 s, and continues the same session. Output the switch sent meanwhile is replayed from a 256 KiB buffer, so nothing is lost or shown twice. |
| The page was reloaded or more than 256 KiB was missed | The terminal is redrawn from what is kept. |
| The browser stays away longer than 90 seconds | The switch session is closed and the device is released. |
| **Disconnect**, or closing the terminal panel | The switch session ends at once. |
| The same sign-in opens the console on that switch again (another tab, a closed tab) | The earlier session ends and the new one opens, instead of "already in use". |
| The switch goes quiet | SSH keepalives every 15 s; a switch that stops answering four in a row is reported as closed. |
| The API or the Stratum Sensor restarts | The session is lost. The terminal opens a new one by itself, up to three times. |
| Access is revoked, the sign-in ends, or the device grant expires | Checked on every input and every 5 s. The session ends and the terminal says why. |

Limits: `STRATUM_CONSOLE_IDLE_MINUTES` (default 15, 1–120) without keyboard input, `STRATUM_CONSOLE_LIMIT_MINUTES` (default 240, 5–720) in total. Both are set on the API; the Stratum Sensor follows the limit the server sends. Large output is flow-controlled end to end: 8 KiB reads from the switch, numbered frames to the browser, and the SSH window fills when the browser cannot keep up. One input message is at most 8,192 characters. Soak-tested on a Catalyst 9300 (IOS XE 17.12): 120 commands, twelve `show running-config` + `show interfaces` + `show logging` runs with the browser connection cut at random points, 70 s away, four minutes idle; the terminal's stream matched the switch's byte for byte.

**From the command line.** `./stratumctl console-grant SWITCH` writes an operator grant file instead (below), for scripted setups.

1. Use an isolated management network, TLS and trusted operators. Restrict API egress to approved management endpoints on SSH port 22. Configure the proxy to forward WebSocket upgrades, preserve the public host and scheme and keep the same URL prefix as the app. Set `LOCAL_HTTP=0` outside loopback. The terminal accepts `STRATUM_PUBLIC_URL` and the HTTPS hostname the page was opened at. To allow a single origin only, set `STRATUM_CONSOLE_ORIGIN` to it, including a nonstandard port if present, without a path or trailing slash. Avoid third-party page scripts, session recording and logging WebSocket contents. See the [xterm.js security guidance](https://xtermjs.org/docs/guides/security/).
2. Create a dedicated device account with the required CLI permissions. **The switch must enforce command authorization.** An `observe` grant requires a device account restricted to observation. A `configure` grant permits the reviewed plan workflow. Both are raw interactive sessions. A label cannot constrain the capabilities of a privileged shell. On platforms with a system shell, restrict the account to the intended CLI.
3. Verify the host key independently. Provision the pinned known-hosts file and a UTF-8 JSON grant array through a secret manager. Limit permissions to the API service. Use the exact organization and device IDs returned by `GET /inventory`, the site name and the signed-in username. The example below is intentionally expired. Replace every placeholder and set a short expiry in Unix seconds.

```json
[
  {
    "tenant": "default",
    "actor": "operator",
    "device": "replace-with-device-id",
    "address": "192.0.2.21",
    "site": "Test lab",
    "expires": 0,
    "access": "observe",
    "username": "dedicated-cli-user",
    "password": "replace-at-deployment",
    "known_hosts": "/console-secrets/known_hosts"
  }
]
```

4. Set `STRATUM_CONSOLE_GRANTS` to the absolute path of the grant file on the API only. Compose mounts the ignored `./console-secrets` directory read-only at `/console-secrets`. Set `STRATUM_CONSOLE_GRANTS=/console-secrets/grants.json` in `.env` and recreate the API. Helm accepts `consoleSecret` naming a separate Secret containing `grants.json` and `known_hosts`, with `consoleOrigin` set to the public HTTPS origin. Keep passwords out of Git, chart values and logs.
5. Verify scope, expiry, host key rejection and actual device authorization in an isolated lab. A requested ticket expires in 30 seconds and can be claimed only once by its browser session. Access is rechecked before input and every five seconds. Remove the matching grant to revoke access, allowing for secret propagation. Sessions close after 15 minutes without keyboard input or four hours in total (see **Session reliability** above). Inspect **Audit log** for request, open and close events. Stratum does not retain keystrokes or device output. Use protected device-side AAA accounting when command accountability is required.

The terminal bundles @xterm/xterm 6.0.0 and @xterm/addon-fit 0.11.0 with their [terminal](../vendor/xterm-LICENSE.txt) and [fit addon](../vendor/addon-fit-LICENSE.txt) licenses. It runs without a CDN.
