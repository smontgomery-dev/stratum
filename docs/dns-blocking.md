# DNS blocking

The Stratum Sensor at a site can answer DNS and leave out the names on the [threat lists](threat-intel.md). A device that asks for a bad name gets no address, so it does not connect. This works with any firewall, also with one that cannot read [the lists itself](firewall-feeds.md).

It is off until an administrator turns it on for a site, and turning it on changes nothing for the clients. They use it once your own DNS or DHCP server sends them there.

![DNS blocking](dns-blocking.png)

## Turn it on

1. Open **Security › DNS lookups** and find **DNS blocking**. Choose **Turn on** next to the site.
2. Choose who answers the names that are not blocked: Quad9, Cloudflare for Families, Google or your own servers. Add your own domains with their DNS servers. With a [DHCP/DNS agent](dhcp-dns-agent.md) they are filled in: check them.
3. If the page shows a command, run it once on the Stratum Sensor's computer: `sudo STRATUM_DNS=1 sh /opt/stratum-site/install.sh`. A [Stratum box](connector-box.md) set up from now on needs no command.
4. Choose **Send clients here** and follow the steps for your network.
5. Look up `stratum-dns-test.example` on a client. It does not exist, and within a minute or two it shows under **Blocked names**.

It needs a Stratum Sensor on Linux, as a service or in Docker. Windows Stratum Sensors cannot do it.

## Two ways to send clients there

| | Windows DNS servers forward (best with Active Directory) | DHCP hands out the Stratum Sensor |
|---|---|---|
| What you change | The forwarders of each DNS server | The DNS server in DHCP |
| Clients | Keep their DNS servers | Ask the Stratum Sensor directly |
| Your own domain | Is not touched | Must be entered in Stratum, or sign-in stops working |
| Stratum Sensor is off | Windows asks the second forwarder: names work, without Stratum's blocking | **Names stop working**, unless a second Stratum Sensor is in the list |
| Who asked | The DNS server. An agent on it adds the device, see [DNS lookups](dns-lookups.md) | The device itself |

## When something is away

| What is away | What happens |
|---|---|
| Stratum, or the link to it | The Stratum Sensor goes on answering and blocking with its last list. What it blocked is sent later |
| The Stratum Sensor program, for example during its update | Nothing changes: DNS runs in a program of its own |
| The list, on a new install | Names are answered and nothing is blocked. The page says so |
| One DNS server it asks | It asks the next one |
| All DNS servers it asks | It gives an answer from its memory if it has one, otherwise an error |
| The Stratum Sensor's computer | See the table above. Two Stratum Sensors at a site both answer, so one can restart |

The alert rule **Client looked up a malicious domain** also warns when no Stratum Sensor of the site answers DNS for ten minutes, once it has worked.

**Before you turn it off, uninstall the Stratum Sensor or remove it from Stratum, point the clients somewhere else.** Removing it closes the port at once.

## What is blocked

- The domains of the same list that firewalls get: lists of high and medium weight, up to 1,000,000 names, the strongest first. A listed domain also blocks every name below it.
- A name that leads to a listed one (CNAME).
- Never: the allowlist, big providers, well-known sites, the Stratum server, and the domains you entered as your own.

A blocked name is answered with "does not exist" and the note "Blocked" (EDE 15). If something harmless is blocked, a platform administrator chooses **Allow** beside it. That puts it on the allowlist for every site and every list, and it works again within minutes.

Names of your own domains, and names and addresses that only mean something inside (`.local`, `.internal`, private reverse lookups), are never sent to the internet.

## What goes around it

- A client with another DNS server set by hand. On your firewall, block TCP and UDP 53 and 853 from clients to the internet, except from the Stratum Sensor and your DNS servers.
- DNS over HTTPS in a browser or program. Firefox is told not to use it by itself. Others may, and it looks like normal web traffic.
- IPv6: the Stratum Sensor answers on IPv4. If your router also hands out a DNS server over IPv6, turn that off.
- Malware that uses an address and no name. Block the bad addresses on the firewall.

## Privacy

Only blocked names are kept with the client, for as long as **DNS lookups** under Settings › History. For the rest, Stratum keeps how many questions there were per hour. Only administrators see the page.

## Security

DNS runs apart from the Stratum Sensor: a container of its own, or a service with a user of its own (`stratum-site-dns`). Its only right is to open a low port. It sees no key, password, log or setting of the Stratum Sensor, and only the Stratum Sensor's user may give it orders.

It listens on UDP and TCP 53 of the computer's private addresses inside the site's networks, never on a public one, and answers private addresses only. The computer's own DNS service on 127.0.0.53 stays as it is. If another program already holds port 53, the page says so.

## For agents

- `dns_block.py`: the service (`Resolver`, `Server`) and `Link` inside `connector.py`. Only the standard library. `dns_blocking.py`: settings, what arrives, alerts, incidents, API. `dns_blocking.js`: the panel on Security › DNS lookups. Migration 165.
- The list is the file `domains` at 1,000,000 entries from `firewall_feeds.py`, downloaded by `connector.lists_fetch`.
- Site settings always say `dns`, `null` for off. A Stratum Sensor that hears nothing about it changes nothing, and settings it cannot read are ignored: neither must take a site's DNS away.
- API: `GET /dns-blocking`, `POST /dns-blocking/settings`, `POST /dns-blocking/allow`.
- `DNS=1` in the site's `.env` runs it: profile `dns` in `compose.connector.yaml`, unit `stratum-site-dns` from `site-service.sh`, UDP and TCP 53 in `site-firewall.sh`.
- Tests: `test_dns_block.py` (the service on real sockets), `test_dns_blocking.py` (the server, and one run through a real Stratum Sensor link), `tests/dns_blocking_app.py` (Chromium).
- An existing Stratum box where nobody can sign in does not get `DNS=1` with an update. It has to be set up again.
