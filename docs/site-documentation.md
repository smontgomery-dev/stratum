# Site documentation

**Site documentation (PDF)** makes one PDF that describes a site as Stratum knows it now. It is made for handing over: to a customer, an auditor, a colleague or a new supplier. Only administrators of the site see the button.

## Make it

- choose the site and open **Administration › Site settings › Site documentation (PDF)**, or
- choose **All sites** in the site switcher, then **⋯ → Site documentation (PDF)** in the row of the site.

The browser downloads the file. Stratum makes it from what it already keeps, contacts no device and does not store the file. The audit log records who made one, for which site.

## What is in it

| Part | Contents | Where it comes from |
| --- | --- | --- |
| Network diagram | Devices and the cables between them, on one page | LLDP and CDP, with the corrections made on the Network diagram page |
| Devices | Name, model, address, software and serial number, by kind, and the access points with their switch port | Last poll |
| Cables | Both ends and the speed of each cable | As the diagram |
| VLANs | Number, name, subnets, gateways, how many access ports, on which devices | Last poll, last configuration backup, IP addresses page |
| IP ranges | Range, name, VLAN, gateway, size and what DHCP gives out | [IP addresses](ipam.md) |
| Ports | Every port with its description, VLANs, speed and what it connects to | Last poll, last configuration backup |

- When every device has a saved place on the Network diagram page, the drawing uses those places. Otherwise the firewall is at the top and the rest below it.
- Four or more devices that are cabled to the same neighbors share a frame. On a site too large for one page a frame gives only the number of devices. The cables and devices are always listed in full.
- Ports next to each other that are not up, have no description and have the same VLAN share one line.
- A device that does not answer is described from its last answer. The document lists those devices with the time.
- The time is that of the site, else of the organization, else of the browser. Paper is Letter in the Americas and A4 elsewhere.
- Something unknown shows a dash. IP ranges that could not be read are named, not left out silently.
- The PDF has Western European letters only, like the [weekly report](reports.md).

## What is never in it

- **Passwords, SNMP secrets, keys and tokens.** The document is built from a fixed list of fields. No sign-in, SNMP setting or configuration text is one of them. From a backup only VLAN names and the VLAN settings of ports are read.
- **Secrets that somebody typed in a name or description.** A text that reads like a password, such as `pw: …` or `password …`, is replaced whole by `[left out]`. So is a text that contains a device, SNMP or RADIUS secret that Stratum keeps for the organization. The first page says how many texts were replaced.
- **Notes**, and the names, addresses and MAC addresses of clients.

Limit: a secret in a description that Stratum does not know and that nothing marks as one, such as `Desk 4 tr0ub4dor`, looks like any other text. Read the port descriptions before you share the document.

The document still describes the network in detail, with addresses, software releases and serial numbers. Share it only with people who need it.

## API

`GET /documentation?site=<name>` returns the PDF. `timezone` is optional and used when neither the site nor the organization has one. Administrators of the site only (403 for others, 404 for a site outside their access).
