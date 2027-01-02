# Change a firewall from Stratum

Stratum only reads a firewall until an administrator turns on more, for that one firewall. There are three things to turn on, each on its own:

- **Changes**: rules, addresses and services in Stratum's own forms, with a review and a way back. FortiGate for now.
- **Quarantine**: hold a client by banning its IP address at the firewall. FortiGate for now. See [client-quarantine.md](client-quarantine.md#block-it-at-the-firewall).
- **Its web page**: the firewall's own web page, opened through Stratum and the Stratum Relay. Every firewall with an HTTPS page. A Meraki firewall has none.

Open the firewall on **Devices** and choose **Configure** or **Web page**. Both are for administrators.

## Turn it on

1. Under **Configure › Access**, tick what you want. Only an administrator of the whole organization can change this. Each change is in the audit log.
2. For changes, **Settings › Device writes › Port changes** has to be on, and the REST API token on the FortiGate needs **Read/Write** on **Firewall** and **Read** on **Network** in its administrator profile (see [firewall.md](firewall.md#fortigate-rest-api-token)). With a profile that only reads, the firewall itself refuses every change, whatever Stratum is set to.
3. For quarantine, **Settings › Device writes › Block clients on controllers and firewalls** has to be on, and the token needs **Read/Write** on **User & Authentication** and **Read** on **Network**.
4. For the web page, choose who may open it, and give the pages a web address of their own (below).

A Stratum Relay needs this release. It updates itself. An older one leaves both alone, and the page says so.

## Change rules, addresses and services

| | FortiGate |
|---|---|
| Rules | Add, change, move, switch on or off, remove |
| Addresses | A network, a range or a domain name |
| Services | TCP and UDP ports |
| VDOMs | Yes |

1. Stratum reads the firewall and lists what it has.
2. A form changes one item. The review says what the change does, warns when it lets too much through or does nothing, and shows the same change as FortiOS commands. Nothing has been sent yet.
3. Stratum reads the item again and stops when it is no longer what the review showed. It sends the change and reads it back over a new connection. When the firewall did not take all of it, the old settings are put back.
4. A new rule stays off until it is in its place in the list. A rule can be removed only after it was switched off.

With [approvals](approvals.md) turned on, a second administrator approves each change first.

**When a change cuts Stratum off.** FortiOS cannot undo a change by itself. Stratum checks after every change that it still reaches the firewall, and at a site with a Stratum Relay that the Stratum Relay still answers. If not, it keeps trying for a short time to put the old settings back. It can only do that over a link that works again, because [no password is kept at the site](connectors.md#passwords-stay-on-the-server). So a change that cuts the site off for good has to be undone on the firewall. The review says so and asks for a tick.

A rule with settings Stratum does not show, such as users, internet services, IPv6 or negated lists, takes only a new name, state, position and comment. New rules have no security profiles. Address groups, virtual IPs, NAT pools, VPN, routes and system settings are changed on the firewall, for example through its web page.

## Open the firewall's own web page

The pages need a web address of their own, once for all firewalls. A browser keeps two addresses apart, so nothing on a firewall's page can read or do anything in Stratum. A platform administrator sets it:

1. Open a firewall, choose **Web page**, and keep or change the suggested name, such as `firewalls.example.net`. It must be another host name than any Stratum itself uses, not another port. A name in a separate domain keeps the two apart best.
2. Point the name at Stratum, the same way as Stratum's own name. Behind Cloudflare Tunnel, add it to the same tunnel (**Networking › Tunnels**, your tunnel, **Routes › Add route › Published application**) with the same service URL (`http://SERVER:8000`), and leave the HTTP Host header as it is. Use a name directly under your domain: Cloudflare's own certificate does not cover `firewalls.stratum.example.net`. If Cloudflare Access protects Stratum, protect this name the same way.
3. **Save and check** asks the name for an answer and says what is wrong, if anything. **Allow me and open** then turns the page on for you, for this firewall. **Access** lists everybody who may open it.

The server can set the address instead, and then wins over the console: `STRATUM_FIREWALL_WEB_URL=https://firewalls.example.net` in `.env`.

The port starts at the one the make uses: 8080 for a WatchGuard Firebox, 4444 for Sophos, 443 for the others. A Firebox answers only the networks in its policy **WatchGuard Web UI**, so the network of the Stratum Relay has to be one of them.

The first time, Stratum shows the fingerprint of the firewall's certificate. Compare it with the certificate on the firewall, because you are about to type your password there. Stratum compares it again on every connection and stops when it changes.

- The administrator signs in on the firewall as usual. Stratum adds and keeps no sign-in.
- A page closes after 30 minutes, after 10 minutes without use, and within about 10 seconds after somebody signs out of Stratum, loses access, or the switch is turned off. One firewall at a time in one browser.
- The Stratum Relay passes encrypted bytes to one address and port inside its own networks. It cannot read the page. The server can, in memory, because it has to pass the page on; it writes none of it down.
- The audit log has who opened which firewall and when it closed, not what was done there. The firewall's own log has that, under the name used to sign in.

## Limits

- Tried on simulated firewalls only, not yet on a real one.
- The command line inside a firewall's page needs a WebSocket, which is not passed on. Pages over plain HTTP are not opened.
- Open pages are in the memory of the server process. A restart closes them.
- When FortiManager manages the firewall, it can overwrite what was changed here.
- Other makes: only the web page for now. Their forms come one at a time.

## For developers

`firewall_device.py` has one adapter for each make, with the same items for all (rules, addresses, services), and runs on the server, for a site with a Stratum Relay over its relay. `firewall_config.py` plans, reviews and queues (`port_jobs`, port `(Firewall)`). `firewall_access.py` is the switch (migration 137). `firewall_web.py` is the web address (kept in `firewall_web_address`, migration 201), and `firewall_tunnel.py` carries its connections to the process that holds the Stratum Relay's relay (`site_relay.py`). The page is `firewallsetup.js`. Tests: `test_firewall_config.py`, `test_firewall_web.py` and, in Chromium with a stand-in Firebox, `tests/firewall_web_app.py`.
