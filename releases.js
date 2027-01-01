const stratumReleases = [
  {
    "version": "2027.01.01.4",
    "date": "2027-01-01",
    "id": "79ddf5921a4c",
    "features": [],
    "fixes": [
      "Switches are drawn like the real front panel on many more models: Catalyst 1000, 1300, 2960, 9200CX and 9500, Nexus 3000 and 9300, Arista, Juniper EX and QFX, Dell, Aruba, FortiSwitch and UniFi. Ports sit in the real blocks and order, and a two-unit switch has its two rows of ports.",
      "A switch cage with a 1G and a 10G name is drawn once, and the copper and fiber side of a combo port both show."
    ]
  },
  {
    "version": "2027.01.01.3",
    "date": "2027-01-01",
    "id": "ebfdfd04e3c5",
    "features": [],
    "fixes": [
      "WatchGuard, FortiGate, Palo Alto and Meraki MX and MS models are drawn like the real front panel: ports in their real order, rows and groups, SFP ports as SFP, and WAN, DMZ, HA and management ports where they are on the device."
    ]
  },
  {
    "version": "2027.01.01.2",
    "date": "2027-01-01",
    "id": "9bdc7a331597",
    "features": [],
    "fixes": [
      "A WatchGuard Firebox M270, M370, M470, M570 or M670 is drawn like the real one: ports 0 to 7 in one row, and the ports of its interface module, 8 to 15, in their own slot on the right."
    ]
  },
  {
    "version": "2027.01.01.1",
    "date": "2027-01-01",
    "id": "493862d202f5",
    "features": [
      "Stratum has a new default look on every page, the sign-in screen and the phone app: deep blue-black surfaces, green for status and for where you are, orange only for the main button, and simple line icons.",
      "Stratum has a new logo, a hexagon with an S. It is also the browser icon and the icon of the phone app.",
      "The earlier look and logo stay as a theme called Havron, under Appearance.",
      "Click Links and ports, Routing, Hardware or Unreachable at the top of Stratum Pulse to see what is wrong: the device, the port or neighbor, since when, and the message the device sent. Clicking an issue in the list shows the same.",
      "The top of Stratum Pulse shows only the counts.",
      "The menu has a Troubleshooting section with ping and traceroute, speed test, cables and optics, packet capture, call quality, syslog and traps, and the system log. These pages moved there from Operations, Network and Administration. Links to them still work.",
      "Stratum sets up the quarantine network of a site. One question, **Set up the quarantine network?**, under Security › Quarantine and at the end of Add firewall. Stratum adds the VLAN `stratum-quarantine-vlan`, a network in 172.16, DHCP and the policies to a FortiGate or WatchGuard Firebox, and then carries the VLAN to the switches.",
      "A client in the quarantine network reaches the internet and none of your networks: every private network is blocked and logged, and nothing is opened from the internet. You can still reach the client with RDP, SSH, VNC and ping from your own networks, and with ScreenConnect.",
      "Everything Stratum adds is named `stratum-quarantine-…` and says \"Created by Stratum\". Nothing that exists is changed, a failed step is taken back, and Remove takes away only Stratum's parts.",
      "Move to the quarantine VLAN is offered on a switch once it has the VLAN. Until then Stratum says so and offers Shut the port.",
      "Stratum makes an administrator account for itself on a switch and signs in with that one. It gets a new random password every 15 days. Cisco IOS, IOS XE, NX-OS, Catalyst 9800 and Cisco Business, Arista EOS, Aruba CX, Juniper and Dell OS10.",
      "A switch you add gets its account after the first poll, when Let Stratum make its own account is ticked. For devices already in Stratum, choose Create on all once under Configuration › Device logins. Nothing changes there by itself.",
      "The account and the SNMP user Stratum made on a WatchGuard Firebox now get new passwords every 15 days as well.",
      "The page Switch passwords is now called Device logins. It shows when each password was changed and when the next change is due. Choose 7, 15, 30, 60 or 90 days, or never.",
      "A change that fails leaves the working login in place. Stratum tries again, sends an alert after the second failure, and says why.",
      "Adding a firewall also turns on logging in its rules, so allowed traffic shows under Firewall logs: FortiGate, Palo Alto, WatchGuard, Sophos, Juniper SRX, MikroTik, OPNsense and pfSense. What the rules allow does not change, and a tick in the review leaves them alone.",
      "pfSense is set up completely from its administrator sign-in: the SNMP package, the SNMP user, the rule for it, logs and the entry in Stratum.",
      "OPNsense takes an administrator sign-in, not only an API key, and gets its firewall rule for SNMP from Stratum.",
      "A UniFi console at a site sends its logs to the Stratum Relay as soon as it is added.",
      "When device changes are turned off, a platform administrator can turn them on right in Add a firewall.",
      "Security › Segmentation knows more kinds of networks: DMZ, Untrusted, Transit, Applications, Databases, Storage and backup, Remote access (VPN), Industrial systems, Payment terminals, Quarantine, and Test and lab. Each has its own rules for what it should not reach, and Stratum guesses them from the name.",
      "Security › Threat intelligence shows under each list whether one match is a finding, needs a second list, or is context only. Platform administrators can have a finding for one wide list again under Keys and allowlist."
    ],
    "fixes": [
      "Lists of one site no longer repeat the site's name on every row, such as Interfaces, Devices, Access points and Backups. Lists that hold several sites still show it.",
      "When a WatchGuard Firebox refuses the syslog command, Stratum asks the Firebox itself how it wants it and uses that. It also picks a free syslog server by itself and tries other ports than 514.",
      "A name or address that only one wide, machine-made threat list names is no longer a finding. It is noted under Security › Threat intelligence, marked \"Noted only\". It becomes a finding when a second list of another publisher names it too. The wide lists are HaGeZi, Phishing.Database, Phishing Army, DigitalSide, Botvrij.eu, Threatview.io, Infoblox and CIRCL OSINT.",
      "Lists of attackers and of addresses taken from name lists (Emerging Threats compromised hosts and block list, HaGeZi addresses) no longer raise a finding at all. A device that reaches such an address, or an attacker that reaches an open port, is noted only.",
      "A connection from outside to a device is a finding only when a checked list names the address, such as Spamhaus DROP.",
      "Lists whose entries somebody checked still raise a finding with one match: Spamhaus DROP, Feodo Tracker, SSL Blacklist, CERT Polska, URLhaus, ThreatFox, C2IntelFeeds, OpenPhish, Stratum Flare and VirusTotal.",
      "DNS lookups, blocked DNS lookups, decrypted traffic, incidents and the security overview follow the same rule. A client that was stopped at a name on one wide list no longer raises an alert.",
      "Names of Instagram, Netflix video and Google's AMP cache, which one list called phishing, no longer match and are no longer blocked."
    ]
  },
  {
    "version": "2026.12.31.3",
    "date": "2026-12-31",
    "id": "5a9a7148a219",
    "features": [
      "The console says things in fewer words. Introductions, hints, empty pages, dialogs and messages are about half as long, and some that only repeated the page are gone.",
      "Findings under Suspicious clients, Exposure scan and Intrusion detection are shorter: what it can be, and what to do."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.31.2",
    "date": "2026-12-31",
    "id": "2126d04d8c70",
    "features": [
      "The subnets of a site are entered on the site itself. An organization administrator does it with Add site, Edit site or in the Stratum Relays window, without a platform administrator adding them to the organization first. A subnet the organization does not have works through the Stratum Relay of that site.",
      "A site administrator can change the subnets of the site under Site settings, Edit subnets.",
      "The alert rule for a device that is down now sends its alert after 5 minutes without an answer. A device that answers again sooner sends nothing, and the recovery is still sent at once."
    ],
    "fixes": [
      "The installer of a Stratum Relay now says before it loads that the screen can stand still for several minutes, and shows \"STRATUM RELAY - checking\" and \"INSTALLING. Leave it on.\" once it runs. Download the ISO again to get it."
    ]
  },
  {
    "version": "2026.12.31.1",
    "date": "2026-12-31",
    "id": "d6658f5e786d",
    "features": [],
    "fixes": [
      "Adding a WatchGuard Firebox always makes a new service account for Stratum and never changes an account that is already there. If `stratum` is taken, it makes `stratum-2`.",
      "A WatchGuard Firebox that refuses the syslog command is added anyway, and the last step says what to enter on the Firebox.",
      "When a WatchGuard Firebox refuses a change, Stratum shows the Firebox's own reason, names what it could not take back, and makes its account last, so a failed setup leaves none behind."
    ]
  },
  {
    "version": "2026.12.30.9",
    "date": "2026-12-30",
    "id": "492a4bf2ae4a",
    "features": [],
    "fixes": [
      "The start menu of the Stratum Relay and VRelay installers has \"Black screen? Install with basic graphics\" for computers whose screen goes black after Enter, and says \"Loading the installer\" while it reads the stick. Download the ISO again to get it.",
      "When the installer of a Stratum Relay stops before it changes anything, for example on a computer without a security chip, its reason now stands in the middle of the screen under the heading \"STRATUM RELAY - NOT INSTALLED\". It was two small lines in the corner, which looked like a black screen."
    ]
  },
  {
    "version": "2026.12.30.8",
    "date": "2026-12-30",
    "id": "024dd97924b3",
    "features": [],
    "fixes": [
      "The start menu of the Stratum Relay and VRelay installers has \"Black screen? Install with basic graphics\" for computers whose screen goes black after Enter, and says \"Loading the installer\" while it reads the stick. Download the ISO again to get it."
    ]
  },
  {
    "version": "2026.12.30.7",
    "date": "2026-12-30",
    "id": "3fadf0759834",
    "features": [
      "The spanning tree priority of a Juniper switch can be set from Configure, for RSTP and MSTP.",
      "Link aggregation on Cisco Business 250 and 350 switches can be set from Configure: the ports of a port-channel, with LACP or always on, its VLANs and its description."
    ],
    "fixes": [
      "A Stratum Relay that was just claimed no longer says that it is too old and must be reinstalled before it has connected for the first time."
    ]
  },
  {
    "version": "2026.12.30.6",
    "date": "2026-12-30",
    "id": "cdfebeb5354b",
    "features": [
      "Network › VPN tunnels has Connect two firewalls: choose them, see what Stratum will add to each, and it builds an IPsec tunnel with its routes and rules, then checks that it is up. For FortiGate, Palo Alto, Cisco ASA, Juniper SRX, MikroTik, WatchGuard, OPNsense, Sophos and Cisco Meraki MX, each with each. Two Meraki MX stay with Meraki's Auto VPN.",
      "When the other firewall is another make or not yours, Stratum builds its own end and shows what to enter on the other, with a key it makes.",
      "If one firewall fails, Stratum takes the tunnel back on both. A tunnel it built is removed with one click. A WatchGuard Firebox end can only be disabled, and the review says so before anything is built.",
      "Where Stratum may only read a firewall, it asks for an administrator's sign-in for the tunnel and does not store it.",
      "Advanced in Connect two firewalls: which network of one site reaches which of the other, allowed ports, encryption, how often the keys are renewed, and a pre-shared key of your own.",
      "Network › VXLAN fabric shows the Nexus switches that carry networks between each other over BGP EVPN: tunnels, neighbors, networks, tenants, and which switch has what.",
      "Stratum compares the switches of a VXLAN fabric and says which one stands apart, such as another gateway or a missing tunnel, with what to do. These are issues, so alerts work for them.",
      "An administrator adds and removes networks and tenants of a VXLAN fabric on several Nexus switches at once. The review shows every line, each switch holds an undo, and a switch that refuses goes back to what it had."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.30.5",
    "date": "2026-12-30",
    "id": "ea7e4837a964",
    "features": [
      "Adding a Stratum Relay starts with one question: Installer (ISO), Linux or Windows. The window then shows only the steps of your choice, in a few words each. The installer asks for a mini PC or a virtual machine and has one download button.",
      "Download under Relays has the same three choices, now with both installers (ISO). The DHCP/DNS agent, the Docker files, the relay kit and the checksums are under Other files and checksums.",
      "The Stratum Relay setup wizard offers the installer (ISO) too.",
      "Configuring a switch is the same on every make: the same menu, the same forms and the same three steps, Settings, Review and Apply.",
      "Every review shows the commands for that switch's own software, with a Copy button. The commands are the only part that differs between makes.",
      "The Ports page of Configure shows the front of the switch. Tick several ports, or Ctrl-click them on the switch, and edit them together.",
      "A port change is reviewed before it is sent, like every other change to a switch.",
      "A setting or topic that Stratum has no commands for on a switch stays in its place, greyed out, and says so.",
      "Spanning tree on Cisco Business 250 and 350 switches can be set from Configure: RSTP or MST, and how likely the switch is to be the root.",
      "Edge port and BPDU guard can be set on the ports of Dell OS10 and ArubaOS-Switch switches, and BPDU guard on Cisco Business 250 and 350.",
      "Switch faces have a cleaner look on every make: sharper ports, empty sockets that show their contacts, and one outline around the ports you select. Each vendor keeps its own faceplate."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.30.4",
    "date": "2026-12-30",
    "id": "02924e079bea",
    "features": [],
    "fixes": [
      "Signing in and other requests have size limits, so a stranger cannot overload the server with very large or specially built ones.",
      "A viewer's syslog search no longer finds user names that viewers are not shown.",
      "Updates bring the operating system fixes of the server's images."
    ]
  },
  {
    "version": "2026.12.30.3",
    "date": "2026-12-30",
    "id": "cd5e2047403d",
    "features": [],
    "fixes": [
      "A link that went down or came back while a switch did not answer is now noticed at the first answer. Before, such a link problem could stay on Monitoring for ever, or never appear. Old ones that no longer apply close by themselves.",
      "A power supply, fan or temperature that recovered closes its problem, also on switches that log the recovery as critical (Nexus and Catalyst).",
      "Log messages about 2.5 and 5 gigabit ports are matched to the right port, and the wizards offer these ports.",
      "Top talkers and link problems no longer miss a poll when a roaming Wi-Fi client is listed at two access points.",
      "The result of a scheduled restart or a clock check is kept when the switch answers slowly.",
      "Searching logs for text with an underscore or a percent sign finds it.",
      "A wrong value while setting up a new organization says which field is wrong instead of \"internal error\"."
    ]
  },
  {
    "version": "2026.12.30.2",
    "date": "2026-12-30",
    "id": "9f4b96ba1306",
    "features": [
      "Switches, firewalls and other devices, access points, clients and people under Administrators open in the center of the screen instead of at its side. On a phone they fill the screen."
    ],
    "fixes": [
      "A person's details under Administrators open on a phone too.",
      "On a phone, the buttons above a switch are no longer cut off."
    ]
  },
  {
    "version": "2026.12.30.1",
    "date": "2026-12-30",
    "id": "79e5a052836d",
    "features": [
      "Every install opens TCP 447 for the relay's own web page, for the site's own networks only. Relays in Docker get it with the update of their install, when the port is free.",
      "A relay installed from Stratum's image takes a new network address from its own page, once it has this update of its install.",
      "A Stratum Relay you install on your own Ubuntu or other Linux server now allows the same as one from the installer: packet capture, intrusion detection (in Docker, from 4 GB of memory), decoys and DNS blocking. Nothing opens until you turn it on in Stratum. Where the server already uses TCP 23, 80, 445 or port 53, decoys or DNS blocking stay off.",
      "The installer for a mini PC or a virtual machine is the recommended way in Sites › Stratum Relays and opens first. The guide lists what each way to install does and what Windows cannot do."
    ],
    "fixes": [
      "A folder where the relay's restart request belongs no longer stops the security check of a relay from the installer."
    ]
  },
  {
    "version": "2026.12.29.16",
    "date": "2026-12-29",
    "id": "4e308f67ff8b",
    "features": [
      "On a relay installed from Stratum's image, its own page at the site sets the network address: automatic or fixed, with subnet mask, router, DNS servers and network socket. If the relay does not reach Stratum with new settings within a minute, it goes back to the old ones by itself. The relay needs the next update of its install for this; until then the page says so.",
      "The relay's page shows the relay's clock and says when it differs from your computer's."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.15",
    "date": "2026-12-29",
    "id": "7f30738abd27",
    "features": [
      "Add a firewall in one form: choose the make, give its address and an admin sign-in or API key. Stratum shows what it will change, then sets up SNMP and logging, tests SNMP and adds the firewall. For FortiGate, Palo Alto, Cisco ASA, Juniper SRX, Check Point, MikroTik, OPNsense, Sophos and WatchGuard.",
      "The sign-in you give for a firewall is used once and not stored. When a step fails, Stratum takes its changes back and says what it could not."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.14",
    "date": "2026-12-29",
    "id": "33e66ed25587",
    "features": [
      "Every Stratum Relay has its own page at its site, at https://its-address:447: whether it reaches Stratum, a connection test that says which step fails, a proxy setting, its log, and a restart.",
      "An administrator of the site signs in at a relay's page with their Stratum account. The password is typed at Stratum only and never reaches the relay.",
      "Each relay has its own sign-in for its page, shown under Relays › the relay › Its own page at the site. Its password changes every 12 hours, works while the relay cannot reach Stratum, and can be changed at once.",
      "Sign-ins, changes and restarts made at a relay's page appear in the relay's history and in the audit log. The page can be turned off for each relay.",
      "Add a WatchGuard Firebox with its admin sign-in: Stratum shows every change first, then makes its own administrator, sets up SNMP, a policy for it and logging to the Stratum Relay, and tests SNMP. The sign-in you give is not stored.",
      "Stratum manages the passwords of a Firebox it set up. Access Stratum manages on the firewall's page changes the administrator and SNMP passwords, and keeps the old ones until the new ones are proven.",
      "Adding Cisco Meraki with the key of a full administrator now sets up syslog, SNMP and logging of connections at every chosen site with one click. Stratum lists what it will change first, reads it back, and puts the old settings back if Meraki saved something else.",
      "Stratum can turn on logging for the outbound rules of a Meraki firewall, so you see which connections the firewall allowed and which it blocked. This had to be done by hand in the Meraki dashboard.",
      "Access on a Meraki firewall lets Stratum replace your API key with one that only Stratum knows, and change it and the SNMP password later with one click. The old key stays in use until Meraki accepts the new one everywhere."
    ],
    "fixes": [
      "SNMPv3 on a WatchGuard Firebox works. A Firebox offers only SHA-1 and DES, which Stratum could not speak, and the steps on the page asked for settings a Firebox does not have."
    ]
  },
  {
    "version": "2026.12.29.13",
    "date": "2026-12-29",
    "id": "30a9609aac6c",
    "features": [
      "Click an address in Stratum Flare to see what it tried: the ports and their usual service, which of your addresses, when, and whether anything got through.",
      "A device inside that tries to reach an address on Stratum Flare's list is an incident with the name of the device.",
      "Stratum opens an incident when a firewall stops reading the Stratum Flare list, or when its block rule is turned off or gone.",
      "The threat level in Stratum Flare also counts whether an address attacked or guessed passwords, and whether other threat lists name it.",
      "A site can begin Stratum Flare with a trial of 7 days that blocks nothing and shows what would have been blocked. Sites that block today go on.",
      "A monthly PDF about Stratum Flare: how many attackers were blocked, and which ones other clients caught first, without naming them."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.12",
    "date": "2026-12-29",
    "id": "06e7e87aa9eb",
    "features": [
      "Stratum can set up Stratum Flare on a UniFi gateway for you: it shows every change first, then adds an address list and policies that block inbound, outbound and at the gateway itself, and keeps the list up to date. It can remove everything again.",
      "On a UniFi controller with several UniFi sites, Stratum Flare is set up for each site by itself, with that site's own addresses. Turning it off at a site takes its policies and list out of that site's UniFi gateway.",
      "Security › Flare has the steps for a WatchGuard Firebox with Fireware 2026.4 or later: it reads the list every 20 minutes and blocks these addresses in both directions.",
      "UniFi gateways and WatchGuard Fireboxes report port scans to Stratum Flare from their logs. Stratum now reads the log format of UniFi Network 9.3 and later."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.11",
    "date": "2026-12-29",
    "id": "ec334d769301",
    "features": [
      "Each site has its own Stratum Flare settings: from which threat level its firewall blocks, and after how many days an address leaves its list. The page marks sites that got Flare through Every site.",
      "Stratum Flare keeps one address database for all clients, with a threat level: high when 3 or more sites saw an address, medium at 2, low at 1. Search it under Security › Flare.",
      "An address stays on the list until no firewall saw it for 30 days. It was 2 days for scanners and 7 for attackers.",
      "Stratum Flare writes at most 100, 250 or 500 addresses to a Meraki MX, by its model and with your own rules counted, once an hour at most, and stops when Meraki refuses."
    ],
    "fixes": [
      "The Add window of a plugin no longer has Every site selected beforehand. Stratum Flare is now chosen for each site by itself, and a new site does not get it.",
      "A site where Stratum Flare is turned off sends its firewall an empty list, so the firewall stops blocking instead of keeping its last copy."
    ]
  },
  {
    "version": "2026.12.29.10",
    "date": "2026-12-29",
    "id": "df1039cef22d",
    "features": [
      "Stratum can set up Stratum Flare on a Palo Alto for you: it shows every change first, then adds the list and rules that block inbound and outbound, and commits. It does not start while somebody else's changes wait for a commit, and it can remove everything again.",
      "Stratum Flare on a Meraki MX: Stratum writes the addresses into the MX's outbound rules and keeps them up to date. Outbound only; inbound is not blocked there."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.9",
    "date": "2026-12-29",
    "id": "d43f2f653a0c",
    "features": [
      "Security › Flare shows the hits on the list: for each address how many connections were blocked inbound and outbound, how many got through, at which sites and when. Click an address for its history.",
      "Take an address off Stratum Flare's list with False positive. It leaves every firewall with the next update and does not come back by itself."
    ],
    "fixes": [
      "Stratum Flare no longer takes a mail program that looks for its server for a port scan, and never lists Microsoft 365 or Google's own services. A service your devices used before a weekend still counts as in use."
    ]
  },
  {
    "version": "2026.12.29.8",
    "date": "2026-12-29",
    "id": "b32e108fe5fa",
    "features": [
      "Stratum Flare works at sites without a Stratum Relay: the firewall reads the list straight from Stratum, at a secret address made for that site under Security › Flare.",
      "Stratum can set up Stratum Flare on a FortiGate for you: it shows every change first, then adds the list and rules that block inbound, outbound and at the FortiGate itself. It can remove them too."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.7",
    "date": "2026-12-29",
    "id": "5dca778681b3",
    "features": [
      "A Stratum Relay or Stratum VRelay installed from Stratum's own image can restart completely, with its operating system, from its page in Stratum.",
      "The Logs tab also shows the warnings and errors of the relay's own computer: hardware, network, Docker and system services, also from before a crash."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.6",
    "date": "2026-12-29",
    "id": "ece99ed5d447",
    "features": [
      "New plugin Stratum Flare (Relays › Plugins): when one firewall sees an internet address scan or attack, every firewall with Flare gets that address and can block it, at every client. Nobody sees whose firewall reported it.",
      "Security › Flare shows who is on the list and why, what your own firewalls reported, and the steps to let a FortiGate, a Palo Alto or another firewall read the list.",
      "Security › Threat intelligence watches for lookalikes of a client's domains, such as example-login.com for example.com. Stratum finds them in the public certificate records, often before the first phishing mail, shows why each one was picked, and sends an alert for the serious ones. Add the client's domains there to start. No watched domain is sent to anybody.",
      "Stratum learns what each device usually does on the network and flags what it never did before: a camera that uploads gigabytes at night, a PC that contacts a hundred others, or a printer that starts to use Remote Desktop. See Security › Suspicious clients, with a chart of the two weeks before. Learning takes a week, and Mark as expected teaches Stratum that something is normal.",
      "A new alert, Unusual behavior of a device, and a sensitivity for each site: Off, Low, Normal or High. Turn the alert on under Alerts."
    ],
    "fixes": [
      "Long connections in FortiGate logs were counted again with every interim report, so their traffic looked larger than it was. Each report now counts only what was new."
    ]
  },
  {
    "version": "2026.12.29.5",
    "date": "2026-12-29",
    "id": "bb7d2b65be70",
    "features": [
      "Restart a Stratum Relay whenever you want, from its own page. Stratum says first what stops meanwhile, and afterwards whether it came back.",
      "Every Stratum Relay has a Logs tab: what its software did, why a connection broke, which devices stopped answering, and its memory and disk over time. Lines from an outage or a crash arrive when it is connected again. Search it, show only warnings and errors, or download it.",
      "One Remove button for a Stratum Relay. It says first what the site loses, and then clears its access, status, log and open alerts. A lost or stolen one can be kept from ever joining again.",
      "Relays shows what is left to clean up: Stratum Relays that have been offline for 30 days, setup codes nobody used, and sites that wait for one. It also lists who removed which in the last 90 days.",
      "Security › Segmentation shows for each site whether guest, camera and phone networks can reach its servers. It compares the routing tables, FortiGate rules, access lists and the connections really in use, and says where it cannot tell.",
      "For each gap it writes the FortiGate rules or access list entries that close it. You choose which connections keep working, and add the lines to the device yourself."
    ],
    "fixes": [
      "Alerts and status of a removed or replaced Stratum Relay stayed in Stratum.",
      "A Stratum Relay that did not confirm its removal stayed on the list. It is removed after 10 minutes now."
    ]
  },
  {
    "version": "2026.12.29.4",
    "date": "2026-12-29",
    "id": "2ea1939baee5",
    "features": [
      "Add device can set up a FortiGate for you. Paste one block of commands on the FortiGate and its API key in Stratum. Stratum shows what it will change, then turns on SNMP, sends the firewall's logs to the Stratum Relay and allows blocking clients at that firewall. If a step fails, it takes its changes back.",
      "Adding a FortiGate by hand now asks for its API key as well, next to SNMP and the syslog commands.",
      "Adding Cisco Meraki is one setup, the same for a site with only a firewall and for a whole stack: paste an API key, choose the sites, done. For the next site Stratum uses the key it already has.",
      "A Meraki firewall works without a Stratum Relay at the site. It is on Devices as a firewall, with its VPN tunnels, clients, VLANs and internet lines, and its intrusion and malware events are under Security › Firewall logs.",
      "The last step of the Meraki setup guides you through syslog and SNMP. Stratum shows what it will set, sets it in the Meraki dashboard and checks it, or gives you the exact values to enter yourself.",
      "Checkboxes draw their check, and settings that turn something on or off are switches with a spring now. Buttons give way more clearly when pressed, also in the phone app.",
      "With a mouse, a soft light follows the pointer along the borders of cards.",
      "The sign-in page shows only the animation and the form."
    ],
    "fixes": [
      "A switch that saves at once goes back when the server refuses the change.",
      "The firewall cards of the Devices page no longer stay on screen when you open another page."
    ]
  },
  {
    "version": "2026.12.29.3",
    "date": "2026-12-29",
    "id": "e4949fc5f690",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.2",
    "date": "2026-12-29",
    "id": "87e67f65a87e",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.29.1",
    "date": "2026-12-29",
    "id": "a93088be56cf",
    "features": [
      "The parts of Stratum have their own names now. The program at a site is a Stratum Relay (before: Stratum Sensor, connector or box), and in a virtual machine a Stratum VRelay. The server is Stratum Core. Monitoring is Stratum Pulse, Automations is Stratum Flow, discovered devices are under Stratum Discover, Local AI is Stratum Intelligence, HA setup is Stratum Continuity, and ChangeGuard is Stratum ChangeGuard. Searching for the old page names still finds them.",
      "Relays is a section of the main menu, with All relays, Stock, Updates and Plugins. The list finds a Stratum Relay by name, site, version or serial number, and what needs attention at any site stands above it.",
      "Every Stratum Relay has its own page with Status, Activity, Devices and Features. It shows what happened in the last 30 days, how much of the last week it was connected, and every device that sends logs or traps to it.",
      "The Features tab switches DNS blocking, threat lists for the firewall, intrusion detection and plugins on and off for the site.",
      "Plugins add a feature to the Stratum Relays of every site or of some. Removing one keeps its settings and history.",
      "Decoys are now the plugin Stratum Deception. It describes each visit: when, how long, what the visitor tried, with which program and which accounts, and whether it showed up at your other sites. Passwords are still never kept. Sites that had decoys on keep them.",
      "Reading a copy of a site's traffic is now the plugin Stratum Intake, with the port mirror setup, Decrypted traffic and Call quality. Sites that use a copy keep it.",
      "There are two installers for a site now: Stratum Relay for a mini PC, and Stratum VRelay for a virtual machine on Hyper-V, VMware or another host. A mini PC without a security chip (TPM) can be installed too. Its disk is then not encrypted, and Stratum shows that.",
      "A Stratum Relay on a mini PC can be repaired on site with a screen and a keyboard: set the network address, test the connection and restart. Network settings that do not reach Stratum are taken back by themselves.",
      "Ubuntu on a Stratum Relay is hardened further, and Docker there gets its security updates by itself.",
      "Updates can go to a test group of sites first. The other sites follow after a time you choose, if the test group ran the version without a problem.",
      "A Stratum Relay can answer DNS for its site and leave out the names on the threat lists. It is off until you turn it on under Security › DNS lookups, which shows what was blocked and for which device.",
      "A Stratum Relay can offer the threat lists to the site's firewall, which blocks what is on them. It works with FortiGate and Palo Alto. Turn it on under Security › Threat intelligence.",
      "A client can be quarantined at the FortiGate, on any make of switch or access point. It is off until you allow it for that firewall under Configure › Access. Stratum Flow can do it too, with a new trigger, action and template.",
      "The red number on Security leads to its cause: each page in the menu has its own number and starts with a list of its alerts. Alerts can be dismissed and brought back.",
      "The NOC dashboard starts with what needs attention, worst first, and shows every device and the internet link of the site. The wall display fits one screen without scrolling.",
      "The main menu has no submenus any more. Opening a section shows all its pages.",
      "The sign-in page has a cleaner layout and a calm moving background. Other scenes, or a still picture, are under Appearance.",
      "The network diagram has a 3D view that you can turn with the mouse. History › Interfaces has a Replay of the busiest ports over time.",
      "Buttons show when they are working, and show a check when your change is saved."
    ],
    "fixes": [
      "Exposure scan, Firewall logs, Decrypted traffic and Intrusion detection had no mark in the menu, and a client held in quarantine counted as a red alert.",
      "The mini PC installer checks the network and your Stratum server before it erases the disk, and names what is missing. Before, it stopped with \"An error occurred\".",
      "The SysRq keys still worked on the keyboard of a mini PC. They are off now.",
      "An automation run that worked on Retry failed steps is shown as succeeded, and on a phone the summary of a new automation no longer covers the form.",
      "A site with only a wireless controller gets a NOC dashboard, and the dashboard says when issues could not be read.",
      "The network diagram stays smooth on very large sites."
    ]
  },
  {
    "version": "2026.12.28.7",
    "date": "2026-12-28",
    "id": "ba96667fd89b",
    "features": [
      "Shipping and swapping also work for mini PCs without a security chip and for virtual machines. Their key can be copied with the disk, so Stratum warns when a second computer asks to join with the same key.",
      "Prepare a connector box in your office and ship it ready to plug in: take it in once with its claim code, then assign its serial number to a client's site. The box joins by itself, with no code to type there.",
      "Swap a failed connector: the replacement takes over its site, name and settings, and the old one is blocked with its serial number."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.6",
    "date": "2026-12-28",
    "id": "aa522beb76b7",
    "features": [
      "Prepare a connector box in your office and ship it ready to plug in: take it in once with its claim code, then assign its serial number to a client's site. The box joins by itself, with no code to type there.",
      "Swap a failed connector: the replacement takes over its site, name and settings, and the old one is blocked with its serial number."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.5",
    "date": "2026-12-28",
    "id": "686fce4d4672",
    "features": [
      "Prepare a connector box in your office and ship it ready to plug in: take it in once with its claim code, then assign its serial number to a client's site. The box joins by itself, with no code to type there.",
      "Swap a failed connector: the replacement takes over its site, name and settings, and the old one is blocked with its serial number."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.4",
    "date": "2026-12-28",
    "id": "5febcf0ffc2f",
    "features": [
      "Every Stratum Sensor has a serial number now, like ST-7K3F-9Q2M. Stratum gives it when the sensor is added, shows it in the Stratum Sensors dialog, and never uses it twice. Sensors you already have get theirs at the update."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.3",
    "date": "2026-12-28",
    "id": "5b0dd944b68c",
    "features": [
      "Every Stratum Sensor has a serial number now, like ST-7K3F-9Q2M. Stratum gives it when the sensor is added, shows it in the Stratum Sensors dialog, and never uses it twice. Sensors you already have get theirs at the update."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.2",
    "date": "2026-12-28",
    "id": "9f90320a04f8",
    "features": [
      "Setting up a mini PC takes one download and one USB stick now. Stratum gives you an installer (ISO) with Ubuntu Server and the Stratum Sensor on it, already set to your server.",
      "The installer says on the screen when Secure Boot, UEFI or the security chip is off, and changes nothing then. A stick that was left in does not install again by itself."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.28.1",
    "date": "2026-12-28",
    "id": "9250730fbdac",
    "features": [
      "Setting up a mini PC takes one download and one USB stick now. Stratum gives you an installer (ISO) with Ubuntu Server and the Stratum Sensor on it, already set to your server.",
      "The installer says on the screen when Secure Boot, UEFI or the security chip is off, and changes nothing then. A stick that was left in does not install again by itself."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.27.2",
    "date": "2026-12-27",
    "id": "d0ae66361965",
    "features": [
      "Network › Call quality shows which voice and video calls were bad, minute by minute, and whether the Wi-Fi, a switch or the internet caused it. It works for Microsoft Teams, Zoom, Google Meet, Webex and phones. It is off until an administrator turns it on, reads packet headers only, and needs a Stratum Sensor on Linux that receives a copy of the firewall's traffic.",
      "A new alert tells you when three or more people at a site have bad calls for the same reason.",
      "When Firewall logs has no security event, the page says why: which security profiles of the FortiGate sent logs, or what to turn on.",
      "Websites, applications and lookups that a FortiGate calls dangerous but lets through are now security events. So are names its DNS filter blocks.",
      "Threat intelligence and DNS lookups say what they compare and what is missing."
    ],
    "fixes": [
      "A lookup that a FortiGate answered with its block page counts as blocked. It was told as answered.",
      "A FortiGate that logs every lookup writes two lines for each. They count as one lookup."
    ]
  },
  {
    "version": "2026.12.27.1",
    "date": "2026-12-27",
    "id": "7b91dd1f656f",
    "features": [],
    "fixes": [
      "A Stratum Sensor stays connected when one feature fails. Before, one report that the server could not use, or one fault in a feature at the site, ended the connection each time it was tried, and the sensor could not be updated either.",
      "A busy server no longer makes its Stratum Sensors disconnect and connect again. They wait up to 30 seconds for an answer instead of 10.",
      "A Stratum Sensor whose connection hangs restarts it by itself, and restarts the whole program if that does not help."
    ]
  },
  {
    "version": "2026.12.26.7",
    "date": "2026-12-26",
    "id": "5184696dc406",
    "features": [
      "Sign in with Face ID, a fingerprint, Windows Hello or another passkey instead of a password and code.",
      "Stay signed in on a phone or computer you choose, for 14 days. An administrator can set 1 to 90 days or turn it off. Such a device asks for a passkey or password before the first change after a break.",
      "Your account lists the devices you are signed in on. Sign out one of them, for example a lost phone, and its alerts stop too.",
      "Strangers who guess at your password can no longer lock you out on a browser where you signed in before.",
      "The sign-in page warns when the connection is not encrypted and links to the secure address.",
      "New passwords made of common words, years or your username are refused. Passwords in use keep working.",
      "Overview › Stratum Sensors has an Update button on each sensor that is behind, and says when an installer has to be run by hand. A sensor that matches the server now carries the server's version number."
    ],
    "fixes": [
      "Sign-in cookies are tied to Stratum's exact address. Everybody who uses the https address signs in once more after this upgrade.",
      "Sign-in limits can no longer be avoided with made-up or IPv6 addresses.",
      "Newer security libraries on the server, including the one that reads Microsoft and Duo sign-ins. Every package is now checked against a known fingerprint when the server is built.",
      "The Linux service of a Stratum Sensor updates by itself again. After an update of the sensor's code it stopped telling Stratum which service it runs, until it was restarted, so it was never offered a new one.",
      "A Stratum Sensor no longer stays on \"Patch requested\" while an update is being installed or has failed. The page says what is happening and what to do."
    ]
  },
  {
    "version": "2026.12.26.6",
    "date": "2026-12-26",
    "id": "13cb27e6333d",
    "features": [],
    "fixes": [
      "Security pages open much faster on a busy network. Stratum compared all traffic of the last 7 days with the threat lists from scratch each time a page or the menu asked."
    ]
  },
  {
    "version": "2026.12.26.5",
    "date": "2026-12-26",
    "id": "61be0d75c85b",
    "features": [],
    "fixes": [
      "The menu and pages open again. One script of the console was missing from the server's package in 2026.12.26.4, so every click stopped with an error."
    ]
  },
  {
    "version": "2026.12.26.4",
    "date": "2026-12-26",
    "id": "7698b8cc43b4",
    "features": [
      "Site connectors are now called Stratum Sensors, with a logo of their own. Installed ones keep working and need nothing.",
      "The main menu starts closed and has 8 sections instead of 10. A closed section shows how many problems its pages count.",
      "Security › Overview shows every Security page of a site in one list: what needs a look, what works and found nothing, and what cannot see anything yet.",
      "Overview › Incidents puts alarms that belong together into one incident per site, says why each event is there, and keeps notes and a history. A new alert rule sends one alert per incident; it is off until you add it to a site.",
      "Security › Threat intelligence reads 36 public lists of known bad addresses, domains, web addresses and files instead of 5, compares everything Stratum sees with them, and lets you look something up. Nothing about your network is sent out.",
      "Security › DNS lookups shows which client asked your Windows DNS server for which name, compares every name with the threat lists, and can raise an alert. Lookups are kept for 7 days unless you change it, and only administrators see them.",
      "Security › Exposure scan shows what a site has open to the internet, and what is open and weak on the site's own network, each with what to do. Scans can repeat, and new devices are listed.",
      "Security › Decoys: the computer of a Stratum Sensor can pretend to be a file share, an old sign-in page and Telnet. Any connection shows that somebody looks around in the network. A password typed there is never stored or sent.",
      "A Stratum Sensor on Linux finds a second DHCP server, a false gateway and unknown switches from its own network port. No switch has to send syslog.",
      "Security › Intrusion detection sets up a port mirror (SPAN) on the switch, with a review, approval and read-back, so that a spare network card of the Stratum Sensor gets everything that goes to and from the firewall.",
      "Troubleshooting › Ping and traceroute also traces the way from a site to a device: every router in between and where the way ends.",
      "When a site's internet drops, its Stratum Sensor keeps the logs on its own disk, encrypted for your server only, and sends them after it reconnects. Up to 10 GB or 14 days.",
      "Click a Stratum Sensor to see its system status: processor, memory, disk, version, and whether each of its jobs runs and receives anything. A full disk, a wrong clock or a failed update can send an alert.",
      "A mini PC with Ubuntu Server becomes a site's Stratum Sensor from a USB kit: it installs itself, encrypts its disk, shows a claim code, and joins the site where you enter that code. It has no accounts and no remote login, and reports tampering."
    ],
    "fixes": [
      "No switch password can be kept at a site any more. Remote ChangeGuard, which used an account typed into a file there, is gone. Use Apply to switch or Configure, which sign in from the server.",
      "An upgrade that goes wrong can be undone on PostgreSQL 13 to 16 too. Restoring the backup failed there, and Stratum stayed stopped.",
      "A threat list that cannot be downloaded keeps its last good copy, and one that comes back empty or much smaller is not believed for 7 days.",
      "Names, warnings and alerts of one site no longer reach people who may only see another site of the same organization, also when both sites use the same private addresses.",
      "Suspicious clients no longer reports ARP spoofing or a cloned MAC address when two sites use the same address range, or when a laptop is carried from one site to another.",
      "A quarantine that waits for approval no longer changes a switch port when the client has left that port in the meantime.",
      "Three faults in ACL plans: a SONiC table that already exists, an entry that moves to another number, and extended entries for a standard list.",
      "When the memory of a Stratum Sensor was full, messages that had not been sent yet could be dropped as if they had arrived."
    ]
  },
  {
    "version": "2026.12.26.3",
    "date": "2026-12-26",
    "id": "75e8690b4838",
    "features": [
      "Intrusion detection no longer needs decrypted traffic. It starts by itself at a site when a firewall sends its logs there, and warns when a client asks for or connects to one of about 41,000 known bad sites and addresses.",
      "Intrusion detection also reads any copy of the traffic that a port mirror sends to a connector, on any network card and encrypted as it is. Mirrors over the network (ERSPAN, GRE, VXLAN) work too. The engine on the connector's computer is needed for this.",
      "Security › Intrusion detection shows whether anything arrives and is checked: the last log line and packet, the last hour, and the last 24 hours, per site. \"Working, nothing found\" and \"nothing arrives\" now look different.",
      "The detection rules are downloaded when the server first starts, without a setting. Rules for encrypted connections, DNS and known bad addresses are used as well, 48,000 in all.",
      "A test page that needs no decryption: open stratum-detection-test.example.com behind the firewall, and the page says that detection works."
    ],
    "fixes": [
      "A DNS question for a bad site no longer recommends quarantine, because the client is often the site's DNS server."
    ]
  },
  {
    "version": "2026.12.26.2",
    "date": "2026-12-26",
    "id": "460bc3a487e0",
    "features": [],
    "fixes": [
      "An upgrade no longer stops and rolls back because the first device in the database is a UniFi, FortiGate or Meraki member. Such a device has no sign-in of its own, and the check of the encryption key tried to read it.",
      "When the health check of an upgrade fails, it says which part failed."
    ]
  },
  {
    "version": "2026.12.26.1",
    "date": "2026-12-26",
    "id": "6ba64d1a2843",
    "features": [
      "Security › DHCP and ARP lists and trusts a Windows DHCP server by itself when the DHCP/DNS agent on it finds the DHCP role. A new list shows DNS servers the same way.",
      "Stratum also warns when another device answers for the address of a DNS server.",
      "Intrusion detection uses the processors and memory of a bigger connector computer by itself. With 4 cores and 8 GB it keeps up with about 2 Gbit/s of decrypted traffic.",
      "The page says Overloaded also when the engine's memory is full, says what the computer needs, and shows the line to run.",
      "The preset Everything also shows 1,334 rules that give hints for a hunt. Recommended and Only clear threats do not change.",
      "Intrusion detection comes with a ready-made preset, Recommended, that needs no tuning. Two others show only clear threats, or everything. A preset is chosen per site and works at once, also for what was found before.",
      "Intrusion detection says in plain words what a client did, how serious it is and what to do, step by step. One entry covers all rules that matched for the same problem, and the rules are under Technical details.",
      "A finding can be marked as handled, and comes back when it happens again. What is normal at a site can be hidden there.",
      "Alerts of intrusion detection use the same words and name the first step. Turning detection on can also turn its alerts on, the way the site sends its other ones.",
      "Mark offline on a device page makes Stratum ignore a device that is off on purpose: no polls, no issues, no alerts, and it is not in the health counts. It stays listed with its history until you choose Back in use.",
      "Capacity covers UniFi: uplinks and internet ports, the PoE budget of switches, and the DHCP ranges a UniFi gateway serves. Uplink traffic recorded before this release counts.",
      "Capacity shows how full things are soon after the first poll, instead of staying empty until a full day has passed.",
      "Wireless › Nearby networks works for UniFi sites: every network the access points hear, with channel, signal, security and the access point that hears it best. It works for a console on site, a hosted controller and Ubiquiti's cloud.",
      "Wireless › Overview, RF and channels, and Events also show UniFi access points: radios, channel use, transmit power, clients per band, and changes between polls. What UniFi does not report is left out or named, never shown as zero.",
      "A switch or gateway that you remove from UniFi is released from Stratum by itself, about ten minutes later. Its history is kept under Offboarded switches, and it is added again when UniFi adopts it again.",
      "The page of a UniFi switch shows its uplink and the uplink's traffic, clients, CPU and memory, and the clients whose port UniFi does not name. It says what UniFi leaves out per port, and what helps.",
      "A UniFi controller hosted by another company needs no port open to the internet. Through Ubiquiti's cloud, with an API key from unifi.ui.com, Stratum now reads the same detail as a sign-in at the controller: each client's switch port and VLAN, port names and traffic, neighbors with both ports, and serial numbers.",
      "The sign-in step for a controller at its own address says that the Stratum server must reach that address, and offers Ubiquiti's cloud in one click for a controller that has to stay closed."
    ],
    "fixes": [
      "Overview > Connectors shows the connectors of the selected site only. Before, it listed those of every site.",
      "Synthetic monitoring shows the checks and results of the selected site only. A new check suggests that site.",
      "Sites is no longer in the menu. The list of every site, where sites are edited and removed, opens with All sites in the site selector.",
      "\"What Stratum can see\" no longer says that no device sends syslog when a firewall does. It counts switches there, and firewalls under Traffic records.",
      "A DHCP/DNS agent on the same computer as the site connector is now known by the connector's address. Before, it could have none.",
      "Intrusion detection looks deeper into web pages and uploads over HTTP/1. Before, only the first 4 KB of each was compared with most rules. Now it is the first 1 MB, and 10 MB on a bigger computer.",
      "The close button of a device page stays in the corner when the buttons need a second line.",
      "Capacity names the UniFi consoles that refuse the detailed read, and says what is missing there.",
      "A wireless report that a controller stopped sending is marked as not current, even while the controller still answers its polls.",
      "A UniFi switch keeps its device and history in Stratum when the way its controller is read changes. Before, it could be added a second time.",
      "The NOC dashboard shows the uplink traffic of a UniFi switch that reports no traffic per port, and no longer points to IOS XE.",
      "UniFi switches have no command line, so Stratum no longer offers a terminal, a console or commands for them.",
      "A UniFi switch that is offline when it is added, or that its controller no longer reports, is now an active issue.",
      "While a UniFi console cannot be read, its switches no longer count as up.",
      "Ports without a link no longer make the total on the NOC dashboard look incomplete.",
      "A UniFi switch page no longer shows link and speed only because the reads ran out of time: the list with port names, VLANs, traffic, neighbors and learned addresses is read first, on its own. The result says whether the console answered it.",
      "UniFi switches, gateways and access points show a serial number with every way of signing in.",
      "Changing a password, logging out other sessions, turning on two-step sign-in, and disabling or signing out an account now also stop the alerts on that account's phones. Before, a phone added with a stolen session kept getting alerts. Turn alerts on again in the phone app afterwards.",
      "When somebody else signs in on a phone, it no longer gets the alerts of the account before.",
      "Signing out of the phone app works when alerts were already removed elsewhere, and for an account that has no access left.",
      "Choosing which alerts a phone gets no longer moves it to the organization on the screen.",
      "At a site with a connector, a port change, bounce or quarantine that ran while the switch was being polled was reported as \"The site connector is too old\", although it went through. Its real result is shown now."
    ]
  },
  {
    "version": "2026.12.25.5",
    "date": "2026-12-25",
    "id": "1d9157e47cba",
    "features": [
      "Test connection works for firewalls, SNMP switches and UPS units, when adding one and on the page of one already added. It shows each step: which connector ran it, whether the address, SNMP, the SNMP sign-in, the HTTPS API and the token work, and how many FortiAPs and FortiSwitches the token lists.",
      "A test that nobody runs says whether the site connector is offline, busy or not paired."
    ],
    "fixes": [
      "A firewall that stops answering SNMP during a poll, or is too slow, keeps what was read and shows the reason. Before, the whole poll was lost.",
      "SNMP reasons tell apart a device that is silent, one that ignores the sign-in, one that stopped answering and a wrong community."
    ]
  },
  {
    "version": "2026.12.25.4",
    "date": "2026-12-25",
    "id": "1e8566a3a239",
    "features": [
      "Device passwords no longer leave the server. Stratum signs in to the devices of a site itself, and the site connector only passes the encrypted connections on. This covers polling, tests, port changes, the console, backups, software updates, SNMP traps, RADIUS, firewall and UniFi changes, and the API keys of UniFi consoles.",
      "Sites > Connectors has a new section, Device sign-ins, with the certificate authorities and SSH host keys trusted at a site."
    ],
    "fixes": [
      "A UniFi console at a site with a connector now shows why it cannot be read. Before, a console that was offline or refused the key kept its last good state."
    ]
  },
  {
    "version": "2026.12.25.3",
    "date": "2026-12-25",
    "id": "ed77560ec721",
    "features": [
      "Maintenance update · Console, Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.25.2",
    "date": "2026-12-25",
    "id": "4c65670293b4",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.25.1",
    "date": "2026-12-25",
    "id": "903ce942b16e",
    "features": [],
    "fixes": [
      "A FortiGate with a REST API token is read over that when SNMP does not answer: its state, interfaces, routing, FortiSwitches, FortiAPs and their clients. The SNMP problem is shown separately. Before, the token was never tried.",
      "The certificate of a FortiGate can be trusted while SNMP fails.",
      "An SNMPv3 device that answers but ignores the sign-in says so, instead of No SNMP answer."
    ]
  },
  {
    "version": "2026.12.24.23",
    "date": "2026-12-24",
    "id": "ff5711b50d8b",
    "features": [
      "A failed poll says where it ran from: the site connector with its address, or the Stratum server."
    ],
    "fixes": [
      "A firewall that does not answer SNMP no longer asks for a REST API token or API key that is already saved, and Edit can remove a saved one while SNMP fails."
    ]
  },
  {
    "version": "2026.12.24.22",
    "date": "2026-12-24",
    "id": "bd2846fae5fb",
    "features": [],
    "fixes": [
      "The Connectors page shows its icon when there are no connectors yet."
    ]
  },
  {
    "version": "2026.12.24.21",
    "date": "2026-12-24",
    "id": "3c337e0a8d26",
    "features": [],
    "fixes": [
      "The Connectors page shows its icon when there are no connectors yet."
    ]
  },
  {
    "version": "2026.12.24.20",
    "date": "2026-12-24",
    "id": "b201033fed7c",
    "features": [
      "An administrator can change the ports of a UniFi switch, its networks and its Wi-Fi from Stratum, for a console on site, a hosted controller and Ubiquiti's cloud. Every change goes through the UniFi controller, so it is still there after a restart. It is off until it is allowed for that controller.",
      "**What works here** on a UniFi console lists what Stratum cannot change and why. The Remote console of a UniFi device says that what is typed there is lost."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.19",
    "date": "2026-12-24",
    "id": "15fe1feba1ce",
    "features": [],
    "fixes": [
      "An approved change to a firewall that is busy with another change is sent when the firewall is free. Before, it stayed at Approved until its approval ended."
    ]
  },
  {
    "version": "2026.12.24.18",
    "date": "2026-12-24",
    "id": "58ed83df3830",
    "features": [
      "An administrator can change the Wi-Fi of a Catalyst 9800 in Stratum: networks and their security, policy, site and RF tags, their profiles, and the name, location, tags, channels, power and restart of access points. The review says how many devices lose Wi-Fi, and the old settings go back when a change goes wrong. It is off until it is allowed for that controller."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.17",
    "date": "2026-12-24",
    "id": "cc592f6eb587",
    "features": [
      "Add a site straight from the site list at the top of the menu. The form asks for a name and an address, then offers to set up a connector or add a device.",
      "Adding an organization is one short form instead of six steps, with an optional first site and first administrator, and the organization is open right away.",
      "Connectors have their own page under Overview: every connector with its state and version, the sites without one, and Add connector.",
      "Sites is in the menu, and each row on Sites and Organizations has Open and one menu for everything else.",
      "An organization left in Onboarding drafts can be opened to its people with one button."
    ],
    "fixes": [
      "Discarding an onboarding draft works again."
    ]
  },
  {
    "version": "2026.12.24.16",
    "date": "2026-12-24",
    "id": "b8138ab961ae",
    "features": [
      "Add device asks one question for Ubiquiti: is the UniFi equipment managed through Ubiquiti's cloud, by a controller hosted somewhere else, or by a console on the site's own network. Each answer opens the right setup. **Something else, or I am not sure** explains how to tell, and what to do with a switch that has no controller.",
      "A UniFi switch now shows what a Cisco switch shows: every address learned on each port with its VLAN, IP address and name, neighbors with the port on both ends (other vendors' switches included), its serial number, and the traffic of each client over time. This needs a sign-in at the controller (user name and password, or its API key); Ubiquiti's cloud does not report switch ports or VLANs of clients."
    ],
    "fixes": [
      "A UniFi switch on a hosted controller is no longer left out when another customer uses the same private address.",
      "Wired clients of UniFi switches show on Clients and VLANs."
    ]
  },
  {
    "version": "2026.12.24.15",
    "date": "2026-12-24",
    "id": "f281b47b2fad",
    "features": [
      "Meraki customers can be added with one API key: Add device, Cisco Meraki, Match networks to sites opens a guided setup that lists every network of every organization the key reaches and lets you match each one to a site, or create the sites in one click.",
      "Each matched Meraki network brings in its switches, MX appliances, access points, SSIDs, wired and wireless clients, and its VLANs with their subnets. The first read runs at once and the setup shows the counts as they arrive.",
      "Update API key on a Meraki network changes the key for every network that used the old one.",
      "The VLANs page shows the names and subnets that UniFi and Meraki report for their VLANs."
    ],
    "fixes": [
      "Wired clients of UniFi and Meraki switches appear on Clients and VLANs."
    ]
  },
  {
    "version": "2026.12.24.14",
    "date": "2026-12-24",
    "id": "6f87d17479df",
    "features": [
      "Administrators with Full access to an organization can set up, update and remove the site connectors of their own organization.",
      "Getting started shows the site connector step to organization administrators too."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.13",
    "date": "2026-12-24",
    "id": "50775c553a84",
    "features": [],
    "fixes": [
      "When an account signs in but has nothing to open, the sign-in page says why and who can fix it: an organization still being set up, a suspended organization, or no site it can open. Before, it said only \"Organization access unavailable\".",
      "Reloading the sign-in page after that no longer shows \"Server unavailable\" with the form locked, so another account can sign in."
    ]
  },
  {
    "version": "2026.12.24.12",
    "date": "2026-12-24",
    "id": "faf5593d13dd",
    "features": [
      "A UniFi controller that is hosted elsewhere can be added without anything at the customer's site: **Add device → Ubiquiti → UniFi hosted or cloud controller** opens a guided setup that signs in, lists the controller's sites and lets you match each one to a site in Stratum, or create the sites in one click.",
      "Three ways to sign in, each with instructions next to the fields: an API key from unifi.ui.com, a user name and password on the controller, or the controller's own API key. Paste the controller's address as it is in your browser; Stratum finds the port.",
      "Each matched UniFi site brings in its switches, gateways, access points, wired and wireless clients, and its networks and VLANs. The first read runs at once and the setup shows the counts as they arrive.",
      "**Update sign-in** on a hosted UniFi console changes the password or key for every site of that controller at once."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.11",
    "date": "2026-12-24",
    "id": "0bf5f71281dc",
    "features": [
      "An administrator can add, change, move and remove rules, addresses and services of a FortiGate in Stratum, with a review first and the old settings back when it goes wrong. It is off until it is allowed for that firewall.",
      "The web page of a firewall opens through Stratum and the site connector, for the administrators you choose. It is off until it is allowed for that firewall."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.10",
    "date": "2026-12-24",
    "id": "12f07730cd58",
    "features": [
      "Security › Decrypted traffic shows which sites each client uses inside HTTPS, how much they move, and what needs a look: threat-listed sites, passwords in web addresses, downloaded programs, large uploads. It reads the decrypted traffic mirror of a FortiGate or the decryption port mirror of a Palo Alto on a network card of a Linux site connector. It never keeps contents, and it is off until an administrator turns it on."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.9",
    "date": "2026-12-24",
    "id": "1885b1fb6a21",
    "features": [
      "Connector traffic has a Projected view: how much each client site will send and receive over its connector in the coming months, with the likely range, month by month and by type of traffic.",
      "A site without history gets an estimate from its number of devices, and you can work out the traffic of a new site or of added devices before connecting them."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.8",
    "date": "2026-12-24",
    "id": "0a32a140db82",
    "features": [],
    "fixes": [
      "Switch software and installer updates reach a site connector that connects through Cloudflare Tunnel, or that keeps its key in a TPM or Windows key storage. Before, every download failed and the switch was not changed.",
      "The DHCP/DNS agents window follows an agent by itself while it is set up: it shows when the agent paired and when it first reported.",
      "A DHCP/DNS agent that just paired shows as waiting for its first report. Before, it showed as quiet or as no longer reporting.",
      "`stratum-site doctor` no longer reports a DNS problem when Stratum is reached at an IP address.",
      "A site connector that disconnects while Stratum answers it is no longer logged as a failure of the hub."
    ]
  },
  {
    "version": "2026.12.24.7",
    "date": "2026-12-24",
    "id": "94ff35106d4e",
    "features": [],
    "fixes": [
      "A connector installed as a Linux service opens its ports for DHCP/DNS agents (TCP 6516), syslog over TLS (TCP 6514) and SNMP traps in ufw or firewalld, for the site's own networks only. Before, only syslog and flow records were let through.",
      "A connector that is already installed behind Cloudflare can be updated by hand: paste the install line from Sites > Connectors again. No new code is needed.",
      "An update of a Docker connector waits for a sign of life from the new version itself. One from the old version in the same second could count for it."
    ]
  },
  {
    "version": "2026.12.24.6",
    "date": "2026-12-24",
    "id": "2f5d4c8a553c",
    "features": [],
    "fixes": [
      "`sudo stratum-site update` and running the installer again work for a site that reaches Stratum through Cloudflare. Before, Cloudflare refused the download and the update stopped with \"Could not download install.sh (HTTPError)\". A refused download now says whether Cloudflare or Stratum refused it."
    ]
  },
  {
    "version": "2026.12.24.5",
    "date": "2026-12-24",
    "id": "b6c63472df01",
    "features": [],
    "fixes": [
      "A site connector that reaches Stratum through Cloudflare Tunnel now reports its address on the site network. Before, Stratum had none for it, so adding a DHCP/DNS agent ended in \"No site connector to pair through\". Connectors get this with the server upgrade, by themselves."
    ]
  },
  {
    "version": "2026.12.24.4",
    "date": "2026-12-24",
    "id": "e380114fb5cb",
    "features": [],
    "fixes": [
      "A site connector installed in Docker on Linux now reports its computer's address on the site network. Before, Stratum had no address for it, so adding a DHCP/DNS agent ended in \"No site connector to pair through\" and switch setup had nowhere to aim syslog. Run `sudo stratum-site update` once on such a connector."
    ]
  },
  {
    "version": "2026.12.24.3",
    "date": "2026-12-24",
    "id": "f38bf7b11b0e",
    "features": [
      "A connector installed as a Linux service updates its Python, packages and service file by itself with Stratum, and goes back by itself when the new version does not connect.",
      "`sudo stratum-site auto-update off` stops the automatic updates of the install on one computer, for the Linux service and for Docker."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.2",
    "date": "2026-12-24",
    "id": "726d300e4461",
    "features": [
      "A site connector installs on Linux with one line, in one of two ways: as a system service with no Docker, or in Docker. Sites > Connectors shows both lines. Each installs everything it needs and asks for the setup code.",
      "The Linux install shows six numbered steps, says in one sentence what to do when a step fails, and writes everything it does to `/var/log/stratum-site-install.log`. The setup code is never in that log.",
      "The new `stratum-site` command on a site computer shows whether the connector is running and connected, follows its log, checks the connection to Stratum (`stratum-site doctor`), updates it and uninstalls it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.24.1",
    "date": "2026-12-24",
    "id": "aca8b31c2c39",
    "features": [
      "The Windows app, the Docker image and the Linux install of a site update themselves with Stratum, and go back by themselves when the new version does not connect. Each site connector needs its installer run once more; pairings stay.",
      "Every agent shows the Stratum version it runs, also in the Windows tray icon, its settings and Installed apps.",
      "The Linux install checks for everything it uses and installs what is missing: curl, tar, the tools that find busy ports and keep updates apart, Docker and Docker Compose. It works with apt, dnf, yum and zypper.",
      "Installing a site connector is three steps: copy the setup code, download the installer on the site computer, and paste the code when it asks. On Linux that is one short command, and the code is no longer part of it.",
      "The Windows setup opens on a single page that asks for the setup code. The code names your Stratum server, so there is no address to type."
    ],
    "fixes": [
      "DHCP/DNS agents at a site set to manual updates wait for Update, like its connectors."
    ]
  },
  {
    "version": "2026.12.23.58",
    "date": "2026-12-23",
    "id": "574f024b6dd3",
    "features": [
      "Configure on a switch opens on its ports. Each port shows whether it is up, down, turned off or blocked and why, its VLAN and what is connected to it. Open a port to change its settings, restart it, or turn a blocked port back on.",
      "One way in: Configure holds the ports, several ports at once, VLANs, VRFs and the command line, grouped by what they are for.",
      "Port settings also work on Juniper Junos, Dell OS10, SONiC and ArubaOS-Switch: description, on or off, access or trunk and the VLANs.",
      "A port's MTU can be set from its settings on Cisco IOS XE, Nexus, Juniper, Dell OS10 and SONiC.",
      "The port view on the Configure page shows port security with its lock, sticky lock and allowed addresses.",
      "Port-channels can be added, changed and removed on Juniper and Dell OS10 switches from the Configure page.",
      "Spanning tree and IPv4 access lists can be set on Dell OS10 switches from the Configure page."
    ],
    "fixes": [
      "A new port-channel on SONiC and ArubaOS-Switch no longer starts with \"all\" VLANs in its form, which those switches do not take.",
      "The name of a port that joins a port-channel is checked as a port name on Junos, OS10, SONiC, ArubaOS-Switch and Cisco Business."
    ]
  },
  {
    "version": "2026.12.23.57",
    "date": "2026-12-23",
    "id": "6bd860a83cee",
    "features": [
      "Clients to quarantine are listed on top of Monitoring and Alerts: rogue DHCP servers, ARP spoofing, and clients that talk to a known bad address. Why? shows the evidence.",
      "The phone app shows them first, explains why, and quarantines or releases a client.",
      "Stratum can quarantine the clearest cases by itself. This is off until an administrator turns it on for a site under Security › Quarantine."
    ],
    "fixes": [
      "Alerts about a client that got out of quarantine now show in the phone app.",
      "A quarantine that would also cut off access points or other devices behind the port is refused."
    ]
  },
  {
    "version": "2026.12.23.56",
    "date": "2026-12-23",
    "id": "e972a70bdda9",
    "features": [
      "Every dialog that changes a switch has a Change impact tab. It lists the services, networks, ports, downstream devices, access points, phones and clients the change can affect, before you send it.",
      "Configure warns when a change takes a gateway, a VLAN or the way out from a network, or when an access list blocks a service in use.",
      "Approvals show the impact of firmware rollouts, wizards and Configure changes too."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.55",
    "date": "2026-12-23",
    "id": "ec953aeee7f2",
    "features": [
      "Security › Firewall rules lists the FortiGate rules you can clean up, with the reason and what to do: rules nothing uses, rules hidden behind an earlier rule, rules that are too open and rules that are switched off.",
      "Stratum remembers when each firewall rule was last used, also on models such as the FortiGate-60F that forget it at every restart.",
      "You can keep a rule as it is with a reason. It comes back when the rule changes."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.54",
    "date": "2026-12-23",
    "id": "bf63db837e7b",
    "features": [
      "New page Wireless › Wi-Fi health: which wireless clients have bad Wi-Fi, the most likely cause and what to do, such as weak signal, a crowded channel, slow roaming, lost frames or no IP address.",
      "The profile and the signal panel of a wireless client show the same answer, with every reading that was checked and the ones the controller does not report."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.53",
    "date": "2026-12-23",
    "id": "9152f0948986",
    "features": [
      "One click makes a PDF of a site with its network diagram, devices, cables, VLANs, IP ranges and port list. Open Site settings and choose Site documentation (PDF), or PDF in the list of sites.",
      "The document is made for sharing: passwords, SNMP secrets, keys, notes and client names are left out."
    ],
    "fixes": [
      "The buttons in the list of sites no longer overlap on narrower screens."
    ]
  },
  {
    "version": "2026.12.23.52",
    "date": "2026-12-23",
    "id": "52c922fe0495",
    "features": [
      "Overview › Timeline shows every configuration change, restart, outage, fault and alert at a site in one list. Filter it by kind, period or device, or go back to a moment in the past.",
      "Each outage, fault and restart on the timeline shows what changed in the hour before, changes on the same device first.",
      "Every issue in Monitoring has a link to what changed before it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.51",
    "date": "2026-12-23",
    "id": "af875e3b4bc6",
    "features": [
      "Outages names the electric utilities that serve the site's county and says whether each one's reports arrive. For Consumers Energy, DTE and Great Lakes Energy it also has the phone number and a link to the outage map."
    ],
    "fixes": [
      "Power outages are read from the national feed (ODIN) itself, with its public copy as the fallback, so they return as soon as either one publishes again."
    ]
  },
  {
    "version": "2026.12.23.50",
    "date": "2026-12-23",
    "id": "0fe1b4cc850c",
    "features": [
      "Configure also works on Juniper Junos, Dell OS10, SONiC, ArubaOS-Switch and Cisco Business 250 and 350 switches, for VLANs, IP interfaces and static routes.",
      "A Juniper switch takes a change back by itself when it cuts Stratum off. For switches that cannot, the review says so first."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.49",
    "date": "2026-12-23",
    "id": "a50c6d825ed5",
    "features": [
      "Administrators can configure a switch without a command line. Open a switch and choose Configure for VLANs, IP interfaces, static routes, port-channels, spanning tree, access lists and VRFs. Works on Cisco IOS XE, IOS, Nexus, Arista EOS and HPE Aruba CX.",
      "Every change shows a plain review first, and the switch undoes a change that cuts Stratum off."
    ],
    "fixes": [
      "The command line console signs in by itself on Cisco Business switches that ask for the login after connecting."
    ]
  },
  {
    "version": "2026.12.23.48",
    "date": "2026-12-23",
    "id": "1e47657d8f78",
    "features": [
      "Security › Firewall logs is split by type: Overview, Traffic log, Security events, VPN, Admin and system, DNS and DHCP.",
      "The traffic log can be searched by address, host name, port, application or firewall rule, and shows allowed and blocked connections.",
      "Security events show the threat, its severity, where it came from, the rule and whether the firewall blocked it.",
      "Firewall sign-ins and configuration changes have their own tab, with who made them and from where."
    ],
    "fixes": [
      "FortiGate high availability, routing, user and system messages were dropped. They are kept now."
    ]
  },
  {
    "version": "2026.12.23.47",
    "date": "2026-12-23",
    "id": "661e82f3a647",
    "features": [
      "Replacing a failed switch now puts its VLANs and port settings back from the last backup, one port at a time with a check after each. Open the switch and choose Replace.",
      "After a replacement, Stratum lists every link that is missing, slower than before or connected to something else, until all are back."
    ],
    "fixes": [
      "Replacing a switch that no longer answers keeps its port descriptions and serial number.",
      "Config backups of Cisco IOS XE switches now keep trunk and PortFast settings that were left out."
    ]
  },
  {
    "version": "2026.12.23.46",
    "date": "2026-12-23",
    "id": "95fddcbf89c8",
    "features": [
      "A port change that cuts Stratum off from a switch is put back by the switch itself, within about 4 minutes. Works on Cisco IOS XE 17.6 and later, IOS, Nexus, Arista EOS and HPE Aruba CX.",
      "Apply to switch does the same for whole plans on Cisco IOS, IOS XE and Nexus, and saves to startup only after the switch still answered.",
      "When a switch cannot hold an undo, a risky change is not sent until you choose Apply without automatic undo."
    ],
    "fixes": [
      "A port change whose answer got lost is followed up: Stratum reads the port again and shows what became of it."
    ]
  },
  {
    "version": "2026.12.23.45",
    "date": "2026-12-23",
    "id": "419418c1ae1c",
    "features": [
      "New page Configuration › Switch passwords: change the password Stratum signs in with on many switches at once, with one password or a random one for each switch.",
      "Each switch must accept the new password in a new session before the old one is given up. If it does not, the old one is put back and the other switches wait for you.",
      "Change a site's SNMP user on its switches the same way. Traps with the old and the new secrets are accepted until every switch has changed."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.44",
    "date": "2026-12-23",
    "id": "487b745385f0",
    "features": [
      "Six more themes: Graphite, Lagoon, Rosewood and Twilight (dark), Stratum light and Paper (light). The Appearance picker groups all nineteen under Dark, Light and Automatic.",
      "The search box (Ctrl+K) lists pages in menu order with their menu icon and section, starts with the pages you opened last, and finds a page by its menu name as well as its title.",
      "Firewall logs opens with one explanation and one Add firewall button until a firewall exists, instead of four empty tabs.",
      "The sidebar shows your name and Log out on one row, which leaves more room for the menu."
    ],
    "fixes": [
      "Wide tables on Wireless, Firewall logs, History, Syslog, Authentication and other pages scroll inside their own box on a phone, instead of the whole page moving sideways.",
      "Firmware inventory rows read as a name, a release and a state, and say \"1 device\" for one device.",
      "CVEs and patching offers Refresh now once under Next steps, not after every step.",
      "Expandable rows on operations pages use one arrow style, and the six Wireless overview tiles no longer leave one alone on a second row."
    ]
  },
  {
    "version": "2026.12.23.43",
    "date": "2026-12-23",
    "id": "a9b9ffb945e6",
    "features": [
      "New Troubleshooting › Cables and optics: ports with damaged frames, half duplex or a lower speed than before, and fiber optics that lose light, with the reason, what to do and 90 days of history.",
      "A fiber whose light fades is reported before it reaches its limit, with an estimate of the days left.",
      "These problems also show in Monitoring and on the NOC dashboard, and end by themselves when the port is healthy. Administrators can mark a cable or optic as fixed."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.42",
    "date": "2026-12-23",
    "id": "12022b7ed5c9",
    "features": [
      "New Overview › Capacity: when uplinks, power over Ethernet budgets and DHCP ranges run out, such as \"in about 6 weeks\", with the days behind it and the likely range.",
      "New alert rule and recommendation: something is full or will be within 30 days.",
      "Overview › History shows how much PoE power a Catalyst, Aruba AOS-CX, FortiSwitch or SNMP switch delivers."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.41",
    "date": "2026-12-23",
    "id": "012c253ea8b0",
    "features": [
      "Sign in with Microsoft now sets itself up: sign in once as a Microsoft 365 administrator and Stratum registers its app, permissions and secret for you.",
      "Alerts warns 30 days before the Microsoft sign-in app's secret expires, and Renew with Microsoft replaces it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.40",
    "date": "2026-12-23",
    "id": "0337d27fad8b",
    "features": [
      "Before a switch restarts or a port is shut, Stratum lists what loses its connection: switches, access points, phones, virtual machines, clients and whole sites. It says which devices keep their connection over a second path.",
      "A warning when a port is Stratum's own way to that switch, when a site loses its internet connection or VPN tunnel, and when the site connector is cut off.",
      "The list is part of Configure port, changes to several ports, scheduled restarts and updates, firmware rollouts (per wave), UniFi wizards, approvals and the port bounce in the phone app."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.39",
    "date": "2026-12-23",
    "id": "d30997e4f9b5",
    "features": [
      "VRFs on a switch and on Network › Routing: see a switch's VRFs with their interfaces, and add one on Cisco IOS XE, IOS and NX-OS, Arista EOS and HPE Aruba AOS-CX. Stratum shows the configuration first, checks the result and removes the VRF again if the switch did not take all of it.",
      "For Juniper Junos, Dell OS10 and SONiC, Stratum writes the VRF commands to paste."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.22",
    "date": "2026-12-23",
    "id": "0155ae01bac6",
    "features": [
      "The DHCP/DNS agent keeps reporting when its site connector restarts while Stratum is out of reach, and follows a connector that moves to another address.",
      "New alert rule: a DHCP/DNS agent stopped reporting or cannot read its server.",
      "The agent's tray icon and the Windows Application log say what is wrong: connector out of reach, certificate changed, removed from Stratum, or the server's address not in the site's networks.",
      "Sites › DHCP/DNS agents shows each agent's version as the Stratum version it runs, like the server and the connectors, and whether it is up to date or still updating itself."
    ],
    "fixes": [
      "DHCP/DNS agents behind a Docker connector with a current image now update themselves too.",
      "A DHCP or DNS read that fails no longer makes reservations disappear from IP addresses for up to an hour.",
      "A server with the DHCP or DNS administration tools but without the role no longer reports a problem.",
      "A DNS problem stays visible until it is over, instead of two minutes in each hour.",
      "A problem an agent reported clears on a server without DHCP scopes.",
      "Upgrading or stopping the agent no longer waits for a long read of the server."
    ]
  },
  {
    "version": "2026.12.23.21",
    "date": "2026-12-23",
    "id": "9146e1791f55",
    "features": [],
    "fixes": [
      "Provider logos no longer disappear when a site gets a new public address, or when the address belongs to one of the regional networks of Comcast, Spectrum, AT&T, Verizon and other large providers.",
      "A site whose firewall sits behind the provider's router shows the provider and its logo on the firewall's own line. A public IPv6 address no longer stops the lookup for every site."
    ]
  },
  {
    "version": "2026.12.23.20",
    "date": "2026-12-23",
    "id": "ba6d5616e124",
    "features": [
      "Speed test results show what the line usually reaches and point out a result well below it."
    ],
    "fixes": [
      "Speed test results no longer drop when the test server is slow to answer. Another connection takes over and those waits are left out of the figures.",
      "A single unanswered latency check no longer fails the whole speed test, and tests finish sooner.",
      "A busy site connector no longer makes a fast line look slow."
    ]
  },
  {
    "version": "2026.12.23.19",
    "date": "2026-12-23",
    "id": "f0bc7084df14",
    "features": [
      "New Troubleshooting › Ping test: ping a device or any address of a site from that site's connector and watch loss, latency and jitter come in, one ping a second.",
      "When no ping is answered, the test also tries the device's management ports, so a device that ignores pings is told from one that is off."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.18",
    "date": "2026-12-23",
    "id": "2c957a72801e",
    "features": [
      "Quarantine a client from its profile: move its switch port to an isolated VLAN, shut the port, or block it on the wireless controller. You review the exact change first, and one click puts everything back.",
      "New page Security › Quarantine: who is held and why, what ended, and the quarantine VLAN of each site. Clients in quarantine are marked in the Clients list.",
      "A quarantine can end by itself after 1 hour to 1 week, and Stratum keeps trying if the switch does not answer.",
      "New alert rule for a client that got out of quarantine: on another port or site, still connected, on a port somebody changed, or probably back under another MAC address.",
      "Suspicious clients and DHCP and ARP findings have a Quarantine button."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.17",
    "date": "2026-12-23",
    "id": "5c82458770cc",
    "features": [
      "New Network › Client VPN page: see who is connected to the remote access VPN of your Palo Alto, FortiGate, Cisco, Check Point and WatchGuard firewalls, with their VPN address, public address, computer, time connected and traffic.",
      "Client VPN history: who was connected, from where and for how long, with a chart of connected users, search, and a notice when one user is connected from two places.",
      "Palo Alto firewalls take an optional read-only API key to list GlobalProtect users."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.16",
    "date": "2026-12-23",
    "id": "3fd13a88f468",
    "features": [
      "Change many switch ports at once with a single approval: the second administrator sees every port with its value before and after, and approves or rejects them together.",
      "Add or remove VLANs on many trunks at once. Each trunk keeps the rest of its own list.",
      "Undo a bulk port change with one click, right after it was applied.",
      "Select all now takes every port that matches your filter, and each switch page has a Change ports button. PoE is on the main form, and speed, duplex and storm control can be set in bulk too."
    ],
    "fixes": [
      "A bulk port change now warns when a VLAN was not seen on a switch, and says when a switch was not saved to startup."
    ]
  },
  {
    "version": "2026.12.23.15",
    "date": "2026-12-23",
    "id": "1972ea2f01bc",
    "features": [
      "New RADIUS log under Authentication: failed and passed sign-ins, devices that connected or disconnected, and RADIUS server trouble, each as one plain sentence with everything known about it one click away. Filter, search and download it as CSV.",
      "Authentication pages tie users, MAC addresses and IP addresses together: when RADIUS does not send an IP address, Stratum shows the one it saw the device with at that time."
    ],
    "fixes": [
      "User names read the same on every Authentication page, with the domain beside the name.",
      "One sign-in reported by both a switch and RADIUS accounting is counted once, and a session keeps its place in the history when a restarted switch uses its number again."
    ]
  },
  {
    "version": "2026.12.23.14",
    "date": "2026-12-23",
    "id": "3e7cddd7f9b3",
    "features": [
      "The vendor of a client is now worked out from more than its MAC address: what it tells the DHCP server and the switch, its host name and the operating system it behaves like. An iPhone with a private address shows as Apple.",
      "A client's profile explains how its vendor was worked out, clue by clue, with how sure Stratum is.",
      "A computer with an Intel or Realtek network adapter is no longer listed as made by Intel or Realtek: it shows the adapter's maker as an adapter."
    ],
    "fixes": [
      "Virtual machines and containers on QEMU/KVM, Proxmox VE and Docker were shown as phones with a private address."
    ]
  },
  {
    "version": "2026.12.23.13",
    "date": "2026-12-23",
    "id": "b41c986e51d2",
    "features": [
      "Click a client under Network › Clients to open its full profile: who made it, every IP address and user it had, where it has been plugged in or connected, its sign-ins, traffic and security findings, and a history of what happened, in six tabs.",
      "Clients now shows the vendor of each device, from its MAC address, and the user signed in on it. The search finds clients by vendor or user name.",
      "Private (randomized) MAC addresses of phones and laptops are marked as private instead of being given a wrong vendor.",
      "A profile lists related devices: other devices the same user signed in on, and the same phone or laptop seen under another private address."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.12",
    "date": "2026-12-23",
    "id": "c96278ca1f99",
    "features": [
      "Write notes on a site, device, port, access point, VLAN or client. Each note shows who wrote and changed it, and important ones can be pinned to the top.",
      "New Operations › Notes page with every note in one place, with a search and filters by site and kind. Search shows matching notes too.",
      "A small sign in the lists of sites, devices, interfaces, access points, VLANs and clients shows what has notes."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.11",
    "date": "2026-12-23",
    "id": "3254bc153447",
    "features": [
      "Backups of Stratum itself can now leave the server, encrypted: `./stratumctl backup offsite` copies every scheduled backup to an S3-compatible bucket, an SFTP server or a mounted folder.",
      "The newest off-box copy is downloaded, decrypted and test-restored every week, and Health tells platform administrators when a backup, a copy or a restore check failed.",
      "With change approvals on, a firmware rollout and a software update of one switch now wait for a second administrator. Nothing is scheduled or copied to a switch before that.",
      "Device testing has five more checklist items: firmware rollout in waves, packet capture, a port change with approvals on, a port bounce from the phone and going back to an earlier backup."
    ],
    "fixes": [
      "A scheduled software update test no longer fails during the first hours of each UTC day."
    ]
  },
  {
    "version": "2026.12.23.10",
    "date": "2026-12-23",
    "id": "7a85f6802074",
    "features": [
      "IP addresses says which DHCP/DNS agents its leases, reservations, scope use and DNS names come from, and warns when one stops reporting, still waits for setup or must update.",
      "IP addresses lists each agent with its scopes, leases, DNS names and last report. Where a site has no agent, administrators can add one from there.",
      "An address shows which DHCP server leased it and where its DNS name comes from. Unused addresses that still have a DNS name are marked."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.9",
    "date": "2026-12-23",
    "id": "28a22a3c9e46",
    "features": [
      "New Authentication section: see who is signed in to the network, on which device, IP address, switch port or wireless network and VLAN, from 802.1X, MAC sign-ins and RADIUS accounting.",
      "Sign-ins and failures: every failed sign-in with its reason in plain words, such as wrong password, expired certificate or unknown device, with what to look at and the users and devices that fail most.",
      "Users and devices: look up a user, a MAC address or an IP address. A user shows every device they signed in from, where and when. An address shows who had it at a time you choose.",
      "RADIUS servers and certificates: whether each server answers and how fast, timeouts, when switches had to move to another server, and server and device certificates that are about to expire.",
      "New alert rule for sign-in failure spikes, password guessing, one user at two sites at once, RADIUS servers that stop answering and certificates about to expire.",
      "Site connectors accept RADIUS accounting (UDP 1813) and Stratum reads the sign-in logs of Cisco ISE, Aruba ClearPass, Microsoft NPS and FreeRADIUS, with setup steps for each."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.8",
    "date": "2026-12-23",
    "id": "147299a9bf85",
    "features": [
      "New Security › DHCP and ARP page: unknown DHCP servers, with the switch port they are on, how many clients use them, and a button to trust your own.",
      "Stratum remembers the MAC address of every gateway, managed device and DHCP server, and warns when another device answers for it or for other clients.",
      "New alert rule for rogue DHCP servers and ARP spoofing, also on phones."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.7",
    "date": "2026-12-23",
    "id": "248ab3c0c16b",
    "features": [
      "Sites › Connectors shows what each connector is receiving: syslog, SNMP traps, NetFlow and sFlow, with the amount per minute, who sends it and when it last arrived.",
      "See what a connector refuses and why, such as a device outside the management networks or SNMP v2c traps, with what to do about it. Also on Syslog › Receivers."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.6",
    "date": "2026-12-23",
    "id": "004d17a2acf3",
    "features": [
      "New Network › Search page: type a MAC address, IP address, host name or VLAN and see the switch port, access point or virtual host and the site, at every site at once.",
      "Search also shows where a client was before, with dates, and who used an IP address earlier. The history starts with this version.",
      "The search box at the top of every page (Ctrl+K) finds clients on the network as well as devices and pages."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.5",
    "date": "2026-12-23",
    "id": "fa60ded70abd",
    "features": [
      "New Troubleshooting › Packet capture page for administrators: capture for up to a minute on a Linux site connector's network card or on a port of a Catalyst switch, look at the first packets, and download the pcap for Wireshark.",
      "Filter by protocol, IP or MAC address and port. By default only packet headers are kept. Captures are stored encrypted, deleted after 7 days, and recorded in the audit log."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.4",
    "date": "2026-12-23",
    "id": "c399e1a8e916",
    "features": [
      "Administration › Connector traffic is now visible to Global administrators only."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.3",
    "date": "2026-12-23",
    "id": "2fec1d9c7299",
    "features": [
      "New Administration › Lifecycle page: when the vendor ends support for each model, with a link to the notice, and what loses support or cover in the next 12 months.",
      "Enter warranties per device and support contracts that cover many devices, or import them from a CSV file. Stratum says when a device was swapped and its cover needs a check.",
      "New alert rule for support, warranties and contracts that are ending. Recommendations and the weekly report list hardware past its end of support."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.2",
    "date": "2026-12-23",
    "id": "c01f51f80d7c",
    "features": [
      "New Overview › Synthetic monitoring page: site connectors check DNS lookups, websites and APIs, SaaS apps such as Microsoft 365 and Zoom, and call quality from inside each site.",
      "See for each check and site whether it works, how fast it is and what went wrong, from a day to a year. Website checks show where the time goes and when the certificate ends.",
      "New alert rule for checks that fail twice in a row, stay slow, or have a certificate about to expire."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.23.1",
    "date": "2026-12-23",
    "id": "bd955087f8aa",
    "features": [
      "New Administration › Device testing page: test Stratum against one of your real devices and see which parts it could read. It only reads.",
      "See and download what the device sent. Addresses, names, serial numbers and passwords are replaced or removed at the site first.",
      "A lab checklist per platform for what a read can't prove, such as a port change, a restart or an alert, with who tried it on which release."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.56",
    "date": "2026-12-22",
    "id": "60559e579703",
    "features": [
      "Stratum has a phone app: open /app on your phone, or scan the QR code under Account, and add it to the Home Screen. It shows what is down and finds devices and ports.",
      "Alerts can arrive as notifications on phones. Tick \"Phones (Stratum app)\" in an alert rule; each phone chooses every alert or only devices and connectors that go down.",
      "Acknowledge an alert from the notification or the app, so others see who is on it.",
      "Bounce a port or mute a device for 1 or 4 hours from the phone. Uplinks, port channels and links to other switches are refused."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.55",
    "date": "2026-12-22",
    "id": "c8d357690e8b",
    "features": [
      "The DHCP/DNS agent and the site connector can run on the same Windows computer. Needs Windows installer 0.10.0.",
      "The Windows tray icon shows the status of both, and the agent can be removed without uninstalling the connector."
    ],
    "fixes": [
      "Setting up the DHCP/DNS agent on a computer that runs the site connector no longer stops the connector."
    ]
  },
  {
    "version": "2026.12.22.54",
    "date": "2026-12-22",
    "id": "c30b05ec2a5a",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.53",
    "date": "2026-12-22",
    "id": "c557c1950fed",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.52",
    "date": "2026-12-22",
    "id": "fecb2d043ef4",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.51",
    "date": "2026-12-22",
    "id": "9895c2738ed1",
    "features": [
      "The DHCP/DNS agent and the site connector can run on the same Windows computer. Needs Windows installer 0.10.0.",
      "The Windows tray icon shows the status of both, and the agent can be removed without uninstalling the connector."
    ],
    "fixes": [
      "Setting up the DHCP/DNS agent on a computer that runs the site connector no longer stops the connector."
    ]
  },
  {
    "version": "2026.12.22.50",
    "date": "2026-12-22",
    "id": "894b424f0030",
    "features": [
      "Alerts can go to Microsoft Teams, Slack, PagerDuty and your own signed webhook. Add them on the Alerts page for all sites or one site, send a test, and pick them in each rule.",
      "PagerDuty incidents open when something goes down and resolve by themselves when it recovers.",
      "Maintenance windows mute alerts for sites or single devices, right now, once, weekly or monthly. Anything still down afterwards raises its alert then.",
      "Delivery history shows why a delivery failed and which alerts a maintenance window muted."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.49",
    "date": "2026-12-22",
    "id": "b2c324ce4a1e",
    "features": [
      "New Overview › Flow analysis page: top talkers, applications and conversations on each interface, from an hour to 90 days, with the traffic over time. Click a client or application to see only its traffic.",
      "Site connectors can receive NetFlow v5 and v9, IPFIX and sFlow. Turn it on per site on the page, which also shows the commands for Cisco, Arista, Aruba CX, Juniper, FortiGate and MikroTik."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.48",
    "date": "2026-12-22",
    "id": "ae05ba6ac77a",
    "features": [
      "New Network › IP addresses page: every subnet at a site with its VLAN, gateway, how full it is and the next free static address.",
      "See how full each Windows DHCP scope is, now and over the last week, month or year, with exclusions, reservations and lease time.",
      "Stratum finds IP address conflicts: two devices with one address, a lease used by another device, addresses the DHCP server marked bad, and static addresses inside a DHCP range.",
      "Note what an address is for, add subnets of your own and download a subnet's addresses as CSV.",
      "Two new alert rules: DHCP scope almost full and IP address conflict."
    ],
    "fixes": [
      "The DHCP/DNS agent's PowerShell scripts now end with an empty line. Without it PowerShell could run nothing and the agent reported no leases."
    ]
  },
  {
    "version": "2026.12.22.47",
    "date": "2026-12-22",
    "id": "ccf79ad08f8d",
    "features": [
      "Overview › Reports makes a PDF for each organization every week, with uptime, capacity and risks compared with the week before. Choose the day, the hour, the time zone and who gets it by email.",
      "Make a report now, download earlier reports, and email one again from the same page. Settings › History sets how long reports are kept."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.46",
    "date": "2026-12-22",
    "id": "6523e5bfcc5c",
    "features": [
      "Firmware › New rollout upgrades the Catalyst 9000 switches of a site in waves: a pilot first, then the edge, then the switches that carry others. The image is copied ahead of the maintenance window.",
      "After each reload Stratum checks that the switch has its links back before it keeps the new release. A switch that lost its uplink goes back to the old release, and the rollout pauses.",
      "Pause, resume, leave out or retry a switch, and roll a whole rollout back to the release the switches ran before.",
      "A CVE patching plan has Upgrade these switches, which opens a rollout with them chosen. The dialog shows how many CVEs an uploaded release clears."
    ],
    "fixes": [
      "Copying a software image to one switch no longer delays the commit of another switch that is waiting on its automatic rollback timer."
    ]
  },
  {
    "version": "2026.12.22.45",
    "date": "2026-12-22",
    "id": "00e00eb2ea50",
    "features": [
      "Change log is now Audit log. Search it, filter by person, kind of activity, site and time, and open an entry to see the values before and after.",
      "Every audit entry now records the address it came from and a reference that also finds it in the System log.",
      "Download the audit entries you filtered as a CSV file.",
      "Sign-ins show their method, and single sign-on refusals show the reason.",
      "When someone's Okta, Microsoft or other identity provider groups change their access, the audit log shows it before and after. Changes to group mappings are listed too.",
      "Organization administrators can see the sign-ins of the people in their organization.",
      "Settings › History sets how long the audit log is kept, from 1 to 10 years. Entries older than 5 years are now deleted unless you change it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.44",
    "date": "2026-12-22",
    "id": "5559c3d140e2",
    "features": [
      "Configuration › Approvals: port changes, FortiGate VLANs, ChangeGuard and vPC deployments and configure-mode consoles can wait until a second administrator approves them. Off until you turn it on for an organization.",
      "Approvers see who asked, why, what changes and the configuration lines. Nobody can approve their own change, and turning approvals off needs a second administrator too."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.43",
    "date": "2026-12-22",
    "id": "b9368d2fdaf5",
    "features": [
      "Compliance now works with baselines: say which NTP, syslog and DNS servers, access rules, banner and SNMP settings devices should have, for all sites or some, and see every device that differs.",
      "Drift is flagged when a configuration change breaks a baseline, with the time of the change, and a new alert rule tells you.",
      "Add your own lines that must or must not be in a configuration, also under every matching interface.",
      "Start a baseline from the security basics or from a device you trust.",
      "A device's page shows what was found and, for most checks on Cisco, Arista and Aruba switches, the lines that fix it, for you to review and paste. Accept an exception with a reason, or download the list as CSV."
    ],
    "fixes": [
      "SNMPv3 passwords in Aruba AOS-CX configurations are removed from backups, including those already stored whenever they are shown or used.",
      "NTP servers that use a key number are kept in backups."
    ]
  },
  {
    "version": "2026.12.22.42",
    "date": "2026-12-22",
    "id": "f9a46c0b614c",
    "features": [],
    "fixes": [
      "Upgrading from the command line no longer stops at the end to ask about management networks or other optional settings.",
      "Restarting a stopped connector hub keeps its extra addresses."
    ]
  },
  {
    "version": "2026.12.22.41",
    "date": "2026-12-22",
    "id": "4c0fa451e087",
    "features": [
      "Config backups now opens with every device at the site: which ones are backed up, which are failing and why, and what changed in the last 7 days.",
      "Set one backup schedule for a whole site or all sites. Devices you add later follow it.",
      "What changed shows each configuration change with the unchanged parts folded. Versions can be searched, downloaded, given a note and kept for good.",
      "Go back to this writes the lines that return a Cisco NX-OS, IOS or Business, Arista or Aruba switch to an earlier version, for you to review and paste.",
      "FortiGate configurations can be backed up, including the FortiSwitches and FortiAPs they manage. The API token needs read and write access to System.",
      "A device that reports a configuration change over syslog or SNMP traps is backed up about a minute later.",
      "A new alert rule tells you when a device's backups keep failing and when they work again."
    ],
    "fixes": [
      "A failed backup is tried again after 5 minutes instead of waiting for the next scheduled time, which could be a week.",
      "Backups at sites with a connector no longer fail or get lost when they become due while the device is being polled.",
      "Recommendations no longer call a backup old because the configuration has not changed, and now notice backups that fail.",
      "SNMP communities in snmp-server host lines and logins inside URLs are removed from backups, including those already stored whenever they are shown or used.",
      "Large switch stacks no longer exceed the backup size and time limits."
    ]
  },
  {
    "version": "2026.12.22.40",
    "date": "2026-12-22",
    "id": "f4fbd3bccd1b",
    "features": [
      "Your picture and name are now at the top left, under the logo, with Account and Log out buttons.",
      "New Your account page: profile picture, display name, color theme, two-step sign-in, password and sessions in one place."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.39",
    "date": "2026-12-22",
    "id": "9aadc2650885",
    "features": [
      "Site connectors keep their private key where it cannot be copied: in the computer's TPM on Windows, Linux and Docker, or in Windows key storage with export blocked when there is no TPM. Sites → Connectors shows where each connector keeps its key.",
      "Connectors you already paired move their key into protected storage by themselves within minutes of updating. Nobody has to pair a site again.",
      "After the weekly certificate rotation, the previous certificate keeps working for 24 hours, so a connector restored from a snapshot reconnects and rotates again. After that it is refused, and Stratum warns on the connector and on Health if anyone presents an old certificate."
    ],
    "fixes": [
      "A connector that loses power right after rotating its certificate no longer risks losing the new key: it is written to disk before it is used."
    ]
  },
  {
    "version": "2026.12.22.38",
    "date": "2026-12-22",
    "id": "3d7f83c485fd",
    "features": [
      "Overview › History shows the busiest ports, how every device did and the clients with the most traffic at a site, over 24 hours to 5 years or any such period in the past. Click a port, device or client for its chart, and save what you see as CSV.",
      "Traffic, processor, memory, clients and availability are now kept per 5 minutes, hour and day, for up to 10 years. Polls still stored from before the update are added once.",
      "Settings › History sets how long each of 12 kinds of history is kept and shows the oldest record and the size on PostgreSQL. With an external PostgreSQL server the default times are longer.",
      "A selected port on a device page has a traffic chart for up to a year. Polling activity, WAN links, Internet, virtual machines, issues, top talkers, connector traffic, firewall logs, syslog and Wi-Fi signal offer longer periods."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.37",
    "date": "2026-12-22",
    "id": "f16fd6bd7a86",
    "features": [
      "Microsoft Hyper-V hosts are supported, on Windows Server 2016 or later. See each host's external, internal and private virtual switches, the VLANs and virtual machines on them, and the physical adapters they leave by.",
      "See the traffic out of and into every network adapter of each Hyper-V virtual machine, now and over 1 hour, 24 hours or 7 days. The machines also appear in Clients and the network diagram.",
      "Add Hyper-V hosts with Add device › Virtualization host › Microsoft. Nothing is installed on the host, and a guide has the PowerShell commands that prepare it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.36",
    "date": "2026-12-22",
    "id": "e1f1411be0e0",
    "features": [
      "Proxmox VE hosts are supported. See each host's Linux and Open vSwitch bridges, VLANs and SDN zones, the virtual machines and containers on them, and the physical adapters they leave by.",
      "See the traffic out of and into every network adapter of each Proxmox virtual machine and container, now and over 1 hour, 24 hours or 7 days.",
      "Add Proxmox hosts with Add device › Virtualization host. An API token with the PVEAuditor role is enough.",
      "Infrastructure › VMware ESXi is now called Virtual hosts, and shows ESXi and Proxmox hosts together."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.35",
    "date": "2026-12-22",
    "id": "8d1347bf5c1a",
    "features": [
      "Network › Clients lists running virtual machines with their own Virtual icon, showing the host, virtual switch, port group and VLAN each one uses.",
      "The network diagram draws the virtual switches of each virtual host and the machines on them, with live traffic. Turn it on or off with Virtual above the diagram."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.34",
    "date": "2026-12-22",
    "id": "d8a2b9b0db6e",
    "features": [
      "Overview › Getting started walks a new administrator through setup: management networks, sites, site connectors, the first device, alerts, configuration backups, device logs, the team and two-step sign-in. It ticks off each step when it is really done, shows how many are left, and opens by itself after sign-in until the first device is added.",
      "Steps you do not need can be marked as not needed, and the guide can be hidden from the menu. Search the console for \"Getting started\" to open it again."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.33",
    "date": "2026-12-22",
    "id": "5713cc749762",
    "features": [
      "FortiSwitches managed by a FortiGate are supported. Give the FortiGate a REST API token (Edit on its page) and each FortiSwitch appears as its own device with ports, VLANs, PoE, traffic, clients and cabling.",
      "Configure FortiSwitch ports like any other switch: description, on or off, access or trunk, VLANs, PoE, edge port, BPDU guard, speed and duplex, one port or several at once. The new VLANs button on a FortiSwitch lists its VLANs and creates new ones.",
      "FortiAPs managed by a FortiGate appear on the Wireless pages with their radios, SSIDs and clients."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.32",
    "date": "2026-12-22",
    "id": "e9cb1b908f62",
    "features": [
      "Cisco Business 250 and 350 switches (CBS250, CBS350): add them under Add device, Cisco. Stratum shows their ports on a matching switch face, VLANs, neighbors and connected devices, backs up the configuration, saves to startup and configures ports.",
      "Cisco Business 220 switches (CBS220) can be added over SNMP, read only, with their own switch face."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.31",
    "date": "2026-12-22",
    "id": "2a7a285cf8dc",
    "features": [
      "The syslog port can be chosen in Add firewall. It is saved for the site connector, which moves to it without a restart, and the firewall commands use it once the connector is ready.",
      "Syslog and traps and Sites › Connectors can change a connector's syslog and SNMP trap ports, and name the devices that still send to the old one.",
      "Switch setup, NTP and syslog, removal commands and the example configuration use the site connector's own ports."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.30",
    "date": "2026-12-22",
    "id": "adffe8ac67a8",
    "features": [
      "The site connector's syslog and SNMP trap ports can be changed when another program holds UDP 514 or 162. Windows setup names that program and offers a free port.",
      "Syslog and traps shows the port devices must send to and which program holds a taken port."
    ],
    "fixes": [
      "A listener whose port was taken comes back by itself when the port is free. On Linux, a port that was busy during installation is no longer shown as listening, and the next run opens it."
    ]
  },
  {
    "version": "2026.12.22.29",
    "date": "2026-12-22",
    "id": "fc00afe7336d",
    "features": [
      "Infrastructure › VMware ESXi shows each host's virtual switches: port groups with their VLAN, the virtual machines on them, and the physical uplinks with link, speed and the switch port they connect to.",
      "See every virtual machine on each ESXi host, and the traffic going out of and into each of its network adapters, now and over 1 hour, 24 hours or 7 days.",
      "Add ESXi hosts with Add device › VMware host. A Read-only account on the host is enough. An uplink that loses its link opens an issue."
    ],
    "fixes": [
      "Messages at the top of the Add device window are readable again. They were green text on the same green."
    ]
  },
  {
    "version": "2026.12.22.28",
    "date": "2026-12-22",
    "id": "ffe4fa38b82f",
    "features": [
      "Set your own profile picture: click your initials at the bottom of the sidebar, choose a picture, then drag and zoom to place it. It shows next to your name and on the Administrators page."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.27",
    "date": "2026-12-22",
    "id": "577a9826c2ca",
    "features": [
      "Network › Internet shows each internet provider's real logo next to its name."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.26",
    "date": "2026-12-22",
    "id": "e88ac28e95c2",
    "features": [
      "Network › Interfaces: tick several ports (shift-click selects the whole range, like `interface range`) and choose Configure selected to set the same description, on/off state, access or trunk type, VLANs, voice VLAN, PoE, edge port or BPDU guard on all of them at once. Only what you set changes; each port shows its own result."
    ],
    "fixes": [
      "A poll that was already running when a port change finished no longer puts the old values back in the port list."
    ]
  },
  {
    "version": "2026.12.22.25",
    "date": "2026-12-22",
    "id": "5386608b9f08",
    "features": [],
    "fixes": [
      "Opening a port to configure it and applying a change take a second or two. They used to wait for the switch's next full poll to start and finish, which could take a minute or more on a large switch or a busy site.",
      "A port change shows in the port list as soon as the switch confirms it."
    ]
  },
  {
    "version": "2026.12.22.24",
    "date": "2026-12-22",
    "id": "25cbd4c1baec",
    "features": [
      "The network diagram has a Clients switch: it shows who is connected to each switch and access point, on which port, with their download and upload, busiest first. Select a client for its details.",
      "Wireless clients on a Catalyst 9800 show how much traffic they use, in the diagram and in the client details."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.23",
    "date": "2026-12-22",
    "id": "c67ff55271b2",
    "features": [
      "One pasted command now does the whole site connector install on a new Ubuntu or Debian machine, even one without curl or sudo: it installs what is missing, downloads, pairs, starts the connector and says when it is connected. Find it under Sites › Connectors or Wizards › Connector setup, with the site's setup code filled in.",
      "When the server has both a public name and a LAN address, the Linux command can use either."
    ],
    "fixes": [
      "The Linux installer waits for a new machine's background updates, adds Docker Compose when only Docker is there, and uses the distribution's Docker packages when Docker's site is unreachable.",
      "The Linux installer keeps its copy in `/opt/stratum-site/install.sh`, so rebuilding a site connector later works as documented."
    ]
  },
  {
    "version": "2026.12.22.22",
    "date": "2026-12-22",
    "id": "a8e9d07a1e46",
    "features": [],
    "fixes": [
      "The speed test no longer fails with a certificate error on Windows servers that lack a public root certificate. The connector brings the public roots itself.",
      "When a certificate is refused, the speed test page now names who issued it, so a firewall that inspects TLS can be told apart from a missing root certificate."
    ]
  },
  {
    "version": "2026.12.22.21",
    "date": "2026-12-22",
    "id": "ef59377d929f",
    "features": [
      "Maintenance update · Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.20",
    "date": "2026-12-22",
    "id": "1d081cc5d6db",
    "features": [
      "Alerts › Email delivery: connect the sending mailbox with one click, Sign in with Google or Sign in with Microsoft. Stratum sends a first email to confirm it works.",
      "Add and remove alert recipients right on the card; the first mailbox you connect receives alerts until you add others.",
      "More ways to connect now includes an SMTP server with a user name and password, for the organization or a single site."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.19",
    "date": "2026-12-22",
    "id": "a3dc7923ef05",
    "features": [],
    "fixes": [
      "The remote console opens about a second sooner for switches at connector sites: the connector logs in to the switch while its connection back to Stratum is still being set up."
    ]
  },
  {
    "version": "2026.12.22.18",
    "date": "2026-12-22",
    "id": "a1dd659931de",
    "features": [
      "New Troubleshooting section with a speed test: measure a site's download, upload, latency and latency while busy from its site connector, with live progress and earlier results."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.17",
    "date": "2026-12-22",
    "id": "fb8e9a0d2da1",
    "features": [
      "Network › Internet measures each site's connection with a ping every second: uptime, exact outages, latency, jitter, packet loss and call quality, from 15 minutes to 90 days back.",
      "Network › Internet names each line's internet provider with its network, address block, status page and your other sites on the same provider.",
      "Overview › Outages shows power, internet and severe weather trouble around each site's place on the map, and outages of your own sites nearby."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.16",
    "date": "2026-12-22",
    "id": "93df5416813b",
    "features": [
      "On Network-wide the site map is now a small panel on the left. The internet connection sits beside it and the device status below it."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.15",
    "date": "2026-12-22",
    "id": "c94fd85cd56c",
    "features": [
      "The site map has a cleaner look: a quiet dotted map without frames, glowing dots for sites with offline ones pulsing, fewer place names, and simpler controls and site details."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.14",
    "date": "2026-12-22",
    "id": "9f0f45c26b9d",
    "features": [],
    "fixes": [
      "After an upgrade in a terminal, setup no longer starts the direct connector hub on TCP 443 when sites connect through your own Cloudflare Tunnel."
    ]
  },
  {
    "version": "2026.12.22.13",
    "date": "2026-12-22",
    "id": "c17352e8a1d4",
    "features": [],
    "fixes": [
      "`./stratumctl upgrade` and `doctor` no longer stop with \"TCP 8000 is in use by another program\" on a running installation where Docker lists ports 8000 and 8001 as one range."
    ]
  },
  {
    "version": "2026.12.22.12",
    "date": "2026-12-22",
    "id": "f0f0e9dfa0e2",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.11",
    "date": "2026-12-22",
    "id": "11c563f58d0d",
    "features": [],
    "fixes": [
      "The remote console opens in configure mode without changing any setting first. A platform administrator can still turn it off in Settings › Device writes."
    ]
  },
  {
    "version": "2026.12.22.10",
    "date": "2026-12-22",
    "id": "441d77dc2793",
    "features": [],
    "fixes": [
      "When configure mode is off, the device terminal now says what blocks you and how to fix it: signing in through an address set up for an organization, which carries no Global administrator rights, or an organization administrator account. Before, it showed only a general note."
    ]
  },
  {
    "version": "2026.12.22.9",
    "date": "2026-12-22",
    "id": "0882b2c56d69",
    "features": [
      "The Linux site installer allows syslog (UDP 514) from the site's management networks when ufw or firewalld is active, and can take its own rules back."
    ],
    "fixes": [
      "The Windows connector's firewall rules accept private networks and the site's own networks instead of any address. Saving the settings puts a missing rule back."
    ]
  },
  {
    "version": "2026.12.22.8",
    "date": "2026-12-22",
    "id": "43dd576cd601",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.7",
    "date": "2026-12-22",
    "id": "9307159d13c9",
    "features": [
      "A separate Stratum DHCP/DNS Agent installer (Stratum-DHCP-DNS-Agent-x64.msi) next to the Site Connector one. It opens straight on the agent setup and opens no ports on the server.",
      "Sites has a DHCP/DNS agents button on each site's row, in Site settings and in the site's Connectors. Add agent copies the setup code and offers the installer download in one step.",
      "On a Windows DHCP or DNS server, or when an agent setup code is on the clipboard, setup opens on the agent with the code filled in."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.6",
    "date": "2026-12-22",
    "id": "7cf33144552e",
    "features": [
      "Network-wide has a site map: every site as a pin with its health, circles for sites close together, and the site's devices and internet address when you click it. The map is built in, so site locations never leave your server.",
      "Creating a site asks for its address, or its latitude and longitude, and puts it on the map. Existing sites use the location they already have, and administrators can move any pin.",
      "Network-wide shows each site's internet connection from its firewall: the WAN address, primary and backup links, availability, drops, latency, jitter and packet loss over 24 hours, 7 days or 30 days."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.5",
    "date": "2026-12-22",
    "id": "e87f5eb8d45f",
    "features": [
      "Six new color themes: Evergreen, Slate, Espresso, High contrast, Lavender and Blush. The Appearance menu now lists dark themes first, then light."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.4",
    "date": "2026-12-22",
    "id": "16e90ae0af93",
    "features": [
      "The network diagram has a cleaner layout and shows traffic moving along each link, in both directions, with the rate from the last poll.",
      "Administrators can correct the network diagram: move devices, reconnect, add or hide links and set ports. The result is saved for everyone at the site.",
      "Select a link in the diagram to see its ports, speed and use, and who reported it. Check lists links that the neighbor reports do not fully confirm."
    ],
    "fixes": [
      "A cable reported differently by its two ends is drawn once in the network diagram."
    ]
  },
  {
    "version": "2026.12.22.3",
    "date": "2026-12-22",
    "id": "4bb96f6a8bfe",
    "features": [
      "Configuring a port is one screen: change the settings, see what will change, press Apply. The result shows in place."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.22.2",
    "date": "2026-12-22",
    "id": "89c557826124",
    "features": [
      "Configure a switch port from its panel or from Network › Interfaces: access or trunk, access, native, allowed and voice VLANs, description, shut down, edge port, BPDU guard, speed, duplex, PoE and storm control. Cisco IOS, IOS XE and NX-OS, Arista EOS and HPE Aruba CX.",
      "Every port change is read from the switch first, shown for review with the equivalent commands, read back afterwards and undone if the switch did not take it. Risky changes to trunks and uplinks ask for confirmation.",
      "Port changes are on by default. A platform administrator can turn them off in Settings › Device writes."
    ],
    "fixes": [
      "The sign-in page and the site diagram no longer say \"Monitoring only\"."
    ]
  },
  {
    "version": "2026.12.22.1",
    "date": "2026-12-22",
    "id": "0fb10a6560e6",
    "features": [],
    "fixes": [
      "With cloudflared on another machine and `STRATUM_TRUSTED_PROXIES` left at its default, every request could wait seconds for a DNS lookup and pages took 20 seconds or more to load. The lookup now happens at startup and then in the background."
    ]
  },
  {
    "version": "2026.12.21.8",
    "date": "2026-12-21",
    "id": "911bc2282940",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.21.7",
    "date": "2026-12-21",
    "id": "00b9fd5aa77b",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.21.6",
    "date": "2026-12-21",
    "id": "59dfc291f994",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.21.5",
    "date": "2026-12-21",
    "id": "dc350a3990cb",
    "features": [
      "The first install asks where to keep the data: on this server (Enter), or on an external PostgreSQL server. For an external one it asks for the connection, tests it before Stratum starts and creates the tables. If the test fails you can test again, correct it, or keep the data on this server for now.",
      "Moving to an external PostgreSQL server later no longer stops Stratum from the command line: `./stratumctl move-database` asks the same questions and runs the same live move as Settings › Database."
    ],
    "fixes": [
      "Moving from one external database to another could leave out the history collected during the copy, and used the old server as the fallback. The history is now sent and the onboard copy stays the fallback.",
      "Testing a database with another CA certificate no longer replaces the certificate the current database uses."
    ]
  },
  {
    "version": "2026.12.21.4",
    "date": "2026-12-21",
    "id": "dcbf719fef34",
    "features": [
      "The dashboard and site connectors have their own ports, 8000 and 8001, so two Cloudflare hostnames can point at one server. Port 8001 answers only site connectors.",
      "`./stratumctl set-tunnel APP --connector HOST` (and `--connector-host` in the installer) gives remote sites their own hostname. Sites still connect over https on 443, and sites paired under the earlier hostname keep working."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.21.3",
    "date": "2026-12-21",
    "id": "37213a170b04",
    "features": [],
    "fixes": [
      "The device terminal opens at any HTTPS address Stratum is served from. With a second hostname it stopped at \"Connection unavailable\" while the rest of the console worked."
    ]
  },
  {
    "version": "2026.12.21.2",
    "date": "2026-12-21",
    "id": "58ca417d4270",
    "features": [],
    "fixes": [
      "The high availability cluster from release 2026.12.20.17 is removed: the join codes, the installer choice, the separate connector port and the cluster upgrade turns are gone. Stratum runs as one app on one database again."
    ]
  },
  {
    "version": "2026.12.21.1",
    "date": "2026-12-21",
    "id": "906ef2ac7c53",
    "features": [
      "Maintenance update · Console, Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.18",
    "date": "2026-12-20",
    "id": "e93ce1782b29",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.17",
    "date": "2026-12-20",
    "id": "ec45e6f0726f",
    "features": [
      "High availability cluster: run 3 to 5 Stratum instances in tandem behind a load balancer, all on one external PostgreSQL database, so every instance shows the same data at the same moment.",
      "The installer asks whether this host is a standalone installation, the first instance of a cluster, or an instance that joins one with a one-time join code from Settings › Cluster.",
      "Dashboard and site connectors listen on separate ports with their own health checks (`/ready/console`, `/ready/connectors` on 8090), for two Cloudflare hostnames and FortiGate health monitors.",
      "`./stratumctl upgrade` on a cluster instance waits its turn, so instances update one at a time."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.16",
    "date": "2026-12-20",
    "id": "c1d0dc965755",
    "features": [
      "All data on an external PostgreSQL (Patroni cluster behind a FortiGate virtual server whose health check asks Patroni's `/primary`). Stratum connects with TLS, keepalives and `target_session_attrs=read-write`, drops broken connections after a failover and answers 503 with Retry-After for the few seconds it takes.",
      "Settings › Database: status (serving node, replication, failovers, onboard copy age), Connect the external database with Test, and Prepare and switch: schema by migrations, live copy, a few seconds' pause to copy the last changes and verify row counts, switch. Every cluster node follows within seconds.",
      "Onboard fallback: settings mirrored to `state/fallback.db` every 5 minutes; after 45 s without the database Stratum runs on it (monitoring on, changes paused, banner), and after 30 s of recovery switches back and replays the outage history exactly once.",
      "`install-database.sh` on the Patroni leader: role and database (SCRAM, pg_monitor), TLS, sync replication, pg_hba and `/primary` checks, prints the pg_hba lines, FortiGate ldb-monitor and VIP commands and the settings for Stratum."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.15",
    "date": "2026-12-20",
    "id": "492febb70176",
    "features": [
      "Alerts › Email delivery: each organization sends alert and automation email from its own Google Workspace, Gmail or Microsoft 365 mailbox, signed in with OAuth. Stratum keeps no mailbox password.",
      "Four ways to connect: a Google service account with domain-wide delegation, a Microsoft 365 app registration with Mail.Send (Stratum creates the certificate to upload), or signing in to the mailbox with Google or Microsoft.",
      "Organization administrators choose the organization mailbox and alert recipients; a site can use its own mailbox, its own recipients or both. Send test shows the provider's reason when something is wrong."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.14",
    "date": "2026-12-20",
    "id": "47a8f7d7b9c3",
    "features": [
      "Infrastructure › UPS power: a new sidebar section that shows every UPS at the site with whether it runs on mains, battery or bypass, its charge, runtime left, load, input and output power, battery temperature, last self-test and alarms.",
      "Add device › UPS for APC, Eaton, CyberPower, Vertiv, Tripp Lite and any network card that speaks the standard UPS-MIB, read over SNMP. Stratum only reads; it never switches a UPS or its outlets.",
      "Monitoring raises UPS on battery, UPS battery problem, UPS not protecting its load and UPS load high, and automations can now start when a UPS runs on battery or reports a battery problem."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.13",
    "date": "2026-12-20",
    "id": "3685de13851a",
    "features": [
      "Network › Clients: site administrators can give a client a nickname from its details panel, like a UniFi client alias. The list shows the nickname above the name the network reports, sorts by it and finds it in the search."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.12",
    "date": "2026-12-20",
    "id": "03de54c2bcf5",
    "features": [
      "Operations › Automations: workflows that run on their own when a device goes offline or comes back, reboots, runs hot on CPU or memory, raises a hardware alarm, changes configuration or fails a backup, an interface goes down, flaps, is err-disabled or runs above a utilization threshold, a BGP or OSPF neighbour drops, a site connector goes offline or a whole site is down, or on a daily, weekly, monthly, one-time or cron schedule in each site's time zone.",
      "A guided builder (WHEN, IF, THEN, OTHERWISE, FINALLY, ON RECOVERY) with a plain-English summary before anything is enabled. New automations start disabled; Simulate runs one against current data and sends nothing.",
      "Actions in this phase only read, report and notify: Microsoft Teams, email and signed webhooks; incidents that open and resolve themselves; poll now, connector, site, upstream, interface, trend and event checks; configuration backups and their verification; a health report. Device changes are not available to automations yet.",
      "Five templates: device offline investigation, site outage correlation (one incident instead of one per device), high bandwidth utilization, nightly configuration backups and a daily network health report.",
      "Execution history with a step-by-step timeline, retry of failed steps and cancel; scheduled automations also appear on Scheduled tasks. Organization stop and a platform emergency stop."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.11",
    "date": "2026-12-20",
    "id": "14d680e70540",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.10",
    "date": "2026-12-20",
    "id": "e861ff943b46",
    "features": [],
    "fixes": [
      "API tokens of a suspended or archived organization no longer read anything until it is reactivated.",
      "Connection checks started from a customer's own sign-in address stay inside that customer's organization, and disabled accounts can no longer run them or pending guarded changes."
    ]
  },
  {
    "version": "2026.12.20.9",
    "date": "2026-12-20",
    "id": "d244b2d90f0f",
    "features": [
      "Add organization now opens a six-step New customer wizard (organization, sign-in address, first administrator, sites, connector, review) that saves a draft after every step.",
      "Unfinished customers are listed under Onboarding drafts on the Organizations page, where any Global administrator can continue or discard them; a draft stays closed to its own people until it is opened.",
      "The sign-in step shows the Entra and Cloudflare values to set by hand and never asks for Cloudflare credentials; the AUD tag can be added later."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.8",
    "date": "2026-12-20",
    "id": "07ec1aa98549",
    "features": [
      "The organization and site switcher stays in place under the STRATUM logo. Each organization and site now has a star:"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.7",
    "date": "2026-12-20",
    "id": "4d96a50a93b3",
    "features": [],
    "fixes": [
      "The server image builds again: the new sign-in setup script was missing from the files the build is allowed to copy, so the upgrade to this version stopped and rolled back by itself."
    ]
  },
  {
    "version": "2026.12.20.6",
    "date": "2026-12-20",
    "id": "08a9335ff44e",
    "features": [
      "Settings › Authentication › Cloudflare Access: one record per public hostname. There is an internal management address for Global administrators and one address per customer organization, each with its own Access application (AUD), Microsoft 365 tenant ID, status and test result. People are bound per address by invite, then a verified sign-in, then approval. Email never links an account.",
      "Sign-in has three modes: Off (default, unchanged), Access addresses (no second Stratum sign-in, and no password form on those addresses) and Enforced (every address needs Access). Enforced requires an operational internal address, a bound Global administrator, a session through it and typing ENFORCE. It is not switched on anywhere.",
      "The sign-in page signs people in automatically on an Access address, and explains when they are waiting for approval, unbound or refused. Signing out also ends the Cloudflare Access session."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.5",
    "date": "2026-12-20",
    "id": "4514889888b9",
    "features": [
      "Scheduled tasks has a Schedule a task button. Choose Restart or Software update, search and pick the device (it says which devices already have a task, are offline, restart only by hand or cannot be restarted), then set the time in the same dialog a device page opens. Choose another device goes back to the list.",
      "Upcoming tasks show how long until they run and can be cancelled from the list. The page refreshes by itself (every 5 seconds while a task runs, otherwise every minute) and right after the dialog closes. Deleting a software image now asks first."
    ],
    "fixes": [
      "An upcoming restart or update no longer drops off Scheduled tasks once 50 newer tasks exist at the site.",
      "Choosing a time that daylight saving skips or repeats no longer fails on a Windows-hosted server (`%-d` date format)."
    ]
  },
  {
    "version": "2026.12.20.4",
    "date": "2026-12-20",
    "id": "cec1de02508f",
    "features": [
      "Global administrators can grant or remove Global administrator for another account, disable or re-enable an account (its sessions end at once) and sign an account out everywhere. Nobody changes their own Global role or disables themselves, and the last active Global administrator stays.",
      "Organizations can be suspended, archived and reactivated by Global administrators after typing the name. Suspended and archived organizations close to their own people at the next request; monitoring keeps running.",
      "Organizations keep a display name, customer identifier (unique), time zone and primary contact."
    ],
    "fixes": [
      "Single sign-on no longer overwrites access an administrator assigned by hand: organizations with a direct grant and a directly granted Global administrator are kept at every sign-in, and such an account still signs in when no group maps."
    ]
  },
  {
    "version": "2026.12.20.3",
    "date": "2026-12-20",
    "id": "edc1b9c1f580",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.20.2",
    "date": "2026-12-20",
    "id": "210ab6a35e24",
    "features": [],
    "fixes": [
      "The Organizations and Sites items are gone from the sidebar. Both pages open from the switcher at the top: choose the organization or site name, then the directory link."
    ]
  },
  {
    "version": "2026.12.20.1",
    "date": "2026-12-20",
    "id": "b2a5240de222",
    "features": [
      "Health tells platform administrators when the in-app updater is running with control of Docker, when the trusted proxy setting matches nothing, and when security events stay only on the server. Settings › Updates offers the operator upgrade first.",
      "`./stratumctl set-listen ADDRESS` publishes the console on one private address of the server, for a tunnel or proxy on another machine, and `./stratumctl doctor` warns about broad listeners, the updater, proxy trust, off-server logs, stale or untested backups and a pending restart.",
      "The organization and site switcher sits at the top of the sidebar again, under the Stratum logo, as in Meraki. It is an accent card with ORGANIZATION and SITE labels so the current scope stands out. The desktop header now holds only the menu button, search and the page tools."
    ],
    "fixes": [
      "Console access set up on a switch's page now expires after 7, 30 or 90 days. When it runs out, an administrator renews it on the device page; existing console access runs out 30 days after it was set up.",
      "Every Stratum container keeps its logs to 50 MB, and the polling worker and connector hub report unhealthy when they stop."
    ]
  },
  {
    "version": "2026.12.19.76",
    "date": "2026-12-19",
    "id": "e53180f46826",
    "features": [
      "The Windows app can now be a DHCP/DNS agent: on a Windows DHCP or DNS server choose Set up the DHCP/DNS agent instead, paste the setup code from Stratum, and it reports leases and names through the site connector (Windows connector 0.7.0).",
      "Sites › Connectors has an Add DHCP/DNS agent button, and the agent's setup code comes with a download link for the installer."
    ],
    "fixes": [
      "The Windows connector opens TCP 6516 in Windows Firewall so DHCP/DNS agents can reach it."
    ]
  },
  {
    "version": "2026.12.19.75",
    "date": "2026-12-19",
    "id": "c8da0d4f77e7",
    "features": [
      "The CVEs page checks SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense and MikroTik firewall releases too.",
      "Add device shows each vendor's logo on its tile, and firewalls can now be SonicWall, Sophos, Check Point, Juniper SRX, pfSense, OPNsense, MikroTik or Barracuda, read over SNMP with their logs. Cisco Meraki MX and UniFi gateways are listed under Firewall with clear names."
    ],
    "fixes": [
      "Catalyst switches and 9800 controllers report their full running release (17.9.4a, 26.2.1) instead of the train from the configuration, so their CVEs are checked.",
      "Cisco's public security advisories download again; the Cisco site refused Stratum's requests.",
      "Long vendor names such as Palo Alto Networks no longer spill out of their tile."
    ]
  },
  {
    "version": "2026.12.19.74",
    "date": "2026-12-19",
    "id": "d83ea8832cdf",
    "features": [
      "Site connectors now listen for DHCP/DNS agents on TCP 6516 (TLS) and relay their pairing, leases and DNS names to Stratum. Connectors get this with their next automatic update."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.73",
    "date": "2026-12-19",
    "id": "abf34ae4b4c7",
    "features": [
      "The DHCP/DNS agent is now a role of the Stratum Site Connector installer: on a Windows DHCP or DNS server it sends leases, client classes and DNS names to the site connector on the same network, which passes them to Stratum. The DHCP server needs no internet access.",
      "DHCP/DNS agents are added with a one-time setup code that works for 24 hours; a new code stops the old agent at once."
    ],
    "fixes": [
      "A relayed DHCP packet no longer replaces the DHCP server shown as a client's source in the drill-down."
    ]
  },
  {
    "version": "2026.12.19.72",
    "date": "2026-12-19",
    "id": "9ee06dcd7b35",
    "features": [
      "The CVEs page checks Cisco's public security advisories (CSAF) for IOS XE, Catalyst 9800, IOS, NX-OS, ASA and FTD, and Palo Alto's public advisories for PAN-OS, with no account or key. The NVD key and Cisco openVuln client moved into a collapsed optional section."
    ],
    "fixes": [
      "Switches and firewalls on releases newer than NVD's product list showed no CVEs because NVD answered nothing for them. Stratum now asks again by version range, and the device says how it was matched, so a zero means no published CVE affects that release."
    ]
  },
  {
    "version": "2026.12.19.71",
    "date": "2026-12-19",
    "id": "7e8afc7f8078",
    "features": [
      "A FortiGate can take a read-only REST API token under Devices, Edit. With it, Network › Routing shows the full routing table with BGP and OSPF neighbors; without it Stratum keeps reading what the firewall publishes over SNMP."
    ],
    "fixes": [
      "Firewall device panels no longer show the Port security box or port-security filters, and say firewall where they said switch."
    ]
  },
  {
    "version": "2026.12.19.70",
    "date": "2026-12-19",
    "id": "2a642bae2461",
    "features": [],
    "fixes": [
      "The switch terminal no longer stops at \"Read SSH key\". When Configure-mode console is off, a platform administrator gets one Turn on configure mode button in the terminal and the console opens right after.",
      "Apply to switch now works on a switch whose console was set up as read-only: it moves to configure access by itself and keeps the pinned SSH key."
    ]
  },
  {
    "version": "2026.12.19.69",
    "date": "2026-12-19",
    "id": "97edf4c09399",
    "features": [
      "Add device › Cisco Meraki adds a Meraki organization with a Dashboard API key. Every MS switch and MX security appliance in it appears on Devices with its status, firmware, switch ports (state, speed, PoE, VLAN, name and Meraki's port warnings) or MX uplinks and warm spare, and wired clients on Clients. Devices go to the site named like their Meraki network.",
      "Open Meraki dashboard alerts become issues on the switch, appliance or organization they name, and close when Meraki resolves them.",
      "Meraki syslog is understood: port up and down, spanning tree, blocked DHCP servers, 802.1X failures, Auto VPN peers, uplink failover, VRRP and power supplies. An MX inside its site's networks is registered for Firewall logs.",
      "Network › Routing shows firewalls' routing tables and their BGP and OSPF neighbors, read over SNMP during the normal poll. A table the firewall does not publish shows as Unavailable.",
      "Network › Interfaces has a Traffic column with receive and transmit rates, and firewall interfaces show their IP addresses under Network."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.68",
    "date": "2026-12-19",
    "id": "c3956e796fee",
    "features": [
      "The switch console keeps your session when the browser's connection drops. It reconnects by itself within a second, continues the same session on the switch and shows everything the switch sent in the meantime.",
      "Lock a port from its details: choose Lock or Sticky lock, how many devices are allowed and what happens when another one connects, review the exact lines, then apply them from the console. Turn off removes the lock."
    ],
    "fixes": [
      "Console sessions now close after 15 minutes without input or four hours in total, instead of 5 and 30 minutes. Opening the console again from the same sign-in takes it over instead of answering that the switch is in use.",
      "The console notices a switch that stopped answering within a minute (SSH keepalives) and says why a session ended."
    ]
  },
  {
    "version": "2026.12.19.67",
    "date": "2026-12-19",
    "id": "7d212a973cf4",
    "features": [],
    "fixes": [
      "VPN tunnels from a FortiGate or Palo Alto firewall show how long they have been up, counted from the poll that saw them come up. A tunnel that was already up when Stratum first polled it shows \"up at least\"."
    ]
  },
  {
    "version": "2026.12.19.66",
    "date": "2026-12-19",
    "id": "519f4b26b95a",
    "features": [
      "Settings › Device writes has a Configure-mode console switch, off by default. While it is off, the switch console opens only in Observe mode with its own read-only login."
    ],
    "fixes": [
      "The switch console no longer gives a configure-mode shell with the monitoring login while device writes are off, and Observe no longer uses the monitoring login."
    ]
  },
  {
    "version": "2026.12.19.65",
    "date": "2026-12-19",
    "id": "bad107e9601a",
    "features": [
      "Click any client on Network › Clients to open its drill-down: where it is connected, its addresses and names, what kind of device it likely is and why, suspicious-client findings, and its firewall traffic and DNS lookups for the last 24 hours.",
      "Add your Windows DHCP and DNS servers under Network › Clients › DHCP and DNS servers. A small read-only agent reports leases and DNS names over HTTPS or through the site connector, so Clients shows IP addresses, host names and likely device types, and lists clients only the DHCP server knows."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.64",
    "date": "2026-12-19",
    "id": "46e7d0b033b9",
    "features": [
      "Add device → Firewall now offers Cisco Secure Firewall ASA, Cisco Secure Firewall Threat Defense (Firepower), Palo Alto Networks and WatchGuard Firebox next to FortiGate. Stratum reads each over SNMP through the site connector: software version, serial, CPU, memory, connections, failover or HA state, remote VPN users and interfaces. Stratum only reads.",
      "New Network → VPN tunnels page lists every site-to-site VPN tunnel your firewalls report, with its peer, up or down, how long, traffic and phase 2 count. A tunnel that disappears from a firewall that lists only live tunnels shows as down from that moment, with when it was last up.",
      "Firewalls show their vendor's logo on Devices, Firewall logs and VPN tunnels.",
      "Firewall logs read WatchGuard Fireware traffic logs."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.63",
    "date": "2026-12-19",
    "id": "ae706893a424",
    "features": [],
    "fixes": [
      "Security: when a site behind Cloudflare Tunnel is rebuilt, the install files it downloads are now signed by the Stratum server and checked before anything runs. Before, only the public certificate of the tunnel protected a script that runs as root.",
      "Security: pairing a connector directly now also checks that the server's certificate is a server certificate for the address in the setup code, not just any certificate from the same authority (Windows connector 0.6.1).",
      "Security: the server signs a new connector certificate only when a rotation is due or an administrator asked for one, so a copied key cannot rotate itself at will.",
      "A flood of SNMP traps with made-up engine IDs can no longer use up the connector's CPU, and an over-long TCP syslog line no longer logs an error."
    ]
  },
  {
    "version": "2026.12.19.62",
    "date": "2026-12-19",
    "id": "6036283acc2d",
    "features": [
      "Microsoft 365 sign-in can use a certificate instead of a client secret: Stratum creates and keeps the key, you upload the certificate to the app registration, and the next certificate can be added before switching so sign-in never stops."
    ],
    "fixes": [
      "Microsoft 365 and OpenID Connect sign-in now also check the token's issue time, authorized party, type and key size, and the Microsoft tenant when it was entered as a domain name.",
      "AI connections set by organization administrators and status webhooks can no longer reach the server's own loopback services or cloud metadata addresses.",
      "Monitor-only accounts no longer see client addresses, DNS lookups or DHCP leases on the Firewall page, and viewers see masked MAC addresses.",
      "Moving a device to another site cancels its scheduled restarts and software updates, queued save and console login.",
      "A save to startup queued before the setting was turned off is no longer sent, and a recovery code can no longer be used twice at the same moment.",
      "Console setup and firmware image uploads need an organization administrator."
    ]
  },
  {
    "version": "2026.12.19.61",
    "date": "2026-12-19",
    "id": "2692c552c022",
    "features": [
      "A site connector can listen for client DHCP requests copied to it by a second `ip helper-address`, so Stratum can learn client hostnames and device fingerprints without access to the DHCP server. It never answers, and it is off until `dhcp` is added to the connector's `CONNECTOR_INTAKE`. See docs/connectors.md."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.60",
    "date": "2026-12-19",
    "id": "ac88d89b1f0a",
    "features": [
      "Suspicious clients checks firewall traffic and DNS lookups from the last 7 days against open threat feeds: Spamhaus DROP and DROPv6, abuse.ch Feodo Tracker, Emerging Threats compromised hosts, and with a free abuse.ch key URLhaus and ThreatFox. Clients that reach a listed address or domain, listed addresses that connect in, and managed switches or firewalls that talk to one are flagged, with the list, what it lists and a VirusTotal link. Optional VirusTotal lookups of the most-reached destinations.",
      "The CVEs page also checks firewall firmware (FortiOS, PAN-OS, Cisco ASA and FTD, WatchGuard Fireware) and, with a free Cisco openVuln API client, Cisco's own advisories with first fixed releases for IOS XE, IOS, NX-OS, ASA and FTD."
    ],
    "fixes": [
      "Refreshing the shared CVE data now needs a platform administrator; any organization's administrator could start it before."
    ]
  },
  {
    "version": "2026.12.19.59",
    "date": "2026-12-19",
    "id": "067a213da074",
    "features": [
      "Microsoft 365, Teams, Outlook, OneDrive, Azure, Gmail, Google Search, Netflix, YouTube, Private Internet Access and about 40 other applications now show their full-colour logo in Internet traffic and firewall views. CDK Global is recognised by its hosts and app names.",
      "New Administration → Connector traffic page: ranks every site and connector by data sent, log lines, SNMP traps, firewall logs and device results over the last hour to 7 days, names the loudest site and what makes it loud, and charts it per 10 minutes."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.58",
    "date": "2026-12-19",
    "id": "1bbeb780734e",
    "features": [
      "Any switch can be added over SNMP: Add device offers an SNMP entry under Cisco, Arista, Dell, HPE Aruba and Juniper next to the API one, and Other → Any switch for every other vendor. Stratum reads its name, model, serial, software version, ports with link state, speed, traffic and access VLAN, trunks, LLDP neighbors and learned MACs from standard MIBs, with SNMPv3 (authentication and AES privacy) or SNMPv2c. It only reads. See docs/snmp-switches.md.",
      "The site-wide VLAN wizard lets you choose the switches: all start included, clear any to leave them out (or Clear all, then tick the ones you want). Left-out switches get no lines, cannot own the gateway and are named in the review.",
      "Add organization takes an optional first administrator (new account with a password, or an existing account), created in the same step. The Organizations list shows each organization's administrators and has **Add administrator** on every row for platform administrators, without switching organization."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.57",
    "date": "2026-12-19",
    "id": "04d2955a6bc5",
    "features": [
      "New page in the documentation: how site connectors authenticate to the server, every protocol and port they use, their dependencies, and the result of a security review of the Windows connector."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.56",
    "date": "2026-12-19",
    "id": "7675564ecf05",
    "features": [
      "Windows site connector 0.6.0. Windows now restarts the connector service by itself if it ever stops unexpectedly, and the service restarts its own work after an internal failure instead of staying down until someone signs in.",
      "Uninstalling a connector from Stratum now finishes cleanly on the Windows computer: the service deletes its key, the tray icon says the connector was removed and offers **Remove from this computer**, and removing the app also removes the site's pairing, keys and downloaded updates.",
      "Organization administrators can use **Sites → Download connector**, not only platform administrators. The downloads hold no pairing code or key."
    ],
    "fixes": [
      "The tray icon kept running the previous version after an upgrade, so it could show an outdated status until the next sign-in. The installer now closes it before replacing files and shows it again when it finishes.",
      "Connector setup explains a failed connection in a plain sentence (name not found, no answer on TCP 443, connection refused, HTTPS inspection or a wrong clock, a used or expired setup code, Cloudflare blocking the path) instead of \"Pairing failed (ConnectionRefusedError)\"."
    ]
  },
  {
    "version": "2026.12.19.55",
    "date": "2026-12-19",
    "id": "0e8892719c93",
    "features": [],
    "fixes": [
      "Changing a firewall's management address no longer moves where Stratum expects its logs from. A FortiGate answers SNMP only on the interface the request arrives on, which is often not the address it sends syslog from; the Devices card still pairs the two."
    ]
  },
  {
    "version": "2026.12.19.54",
    "date": "2026-12-19",
    "id": "23294a3135c3",
    "features": [
      "Every device has an Edit button: change its name, management address, username or password (SNMP user, protocol and passwords for a firewall) without deleting and adding it again. Fields left empty keep what is stored, and Stratum polls again as soon as you save."
    ],
    "fixes": [
      "Firewalls polled over SNMP failed with \"Check credentials, platform and API support\" on site connectors installed before SNMP polling existed. The SNMP reader now ships with the part of the connector that always updates itself."
    ]
  },
  {
    "version": "2026.12.19.53",
    "date": "2026-12-19",
    "id": "aa8f21fc9262",
    "features": [
      "Applications and destinations in the Internet traffic panel show the product's real logo for about 200 products (OpenVPN, YouTube, Google, Claude, Plex, Discord, Cloudflare and more), bundled with Stratum. Products whose owners do not allow their logo in open logo sets (Microsoft, Amazon, OpenAI, Slack, Adobe and a few others) keep a coloured tile with initials."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.52",
    "date": "2026-12-19",
    "id": "e801ccb12c4a",
    "features": [
      "The wireless client panel follows the layout sam sent: a picture in the header, on each fact (hostname, IP address, MAC address, connected AP, SSID, current signal), on the Signal strength and Roaming history headings, and beside each access point in the signal readout and roaming list."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.51",
    "date": "2026-12-19",
    "id": "d0006a761cb0",
    "features": [
      "The Internet traffic panel on Network-wide shows a picture beside every application, destination and talker. About 90 known products (Claude, ChatGPT, Plex, OpenVPN, ScreenConnect, Microsoft 365 and more) get a tile in their own colour; protocols such as HTTPS, QUIC and DNS and anything unknown get a picture for their category. The icons are built in, so nothing about your traffic is sent anywhere to look one up."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.50",
    "date": "2026-12-19",
    "id": "d446b9cb0ac1",
    "features": [
      "Firewalls are devices now. Add device offers Firewall (Fortinet FortiGate, or any other firewall) and reads it over SNMP through the site connector: name, model, serial, software version, uptime, CPU, memory, disk, sessions, new sessions per second, VPN tunnels up, high-availability mode and every interface with its link state and traffic rate. SNMPv3 with authentication and AES privacy is the default; SNMPv2c is available. Stratum only reads.",
      "Devices shows a card for every firewall at the site with its status: online from SNMP, or receiving logs when it only sends syslog. A card opens the firewall, and a firewall that only sends logs offers Add SNMP polling with its name and address filled in. A firewall added on Devices is registered for its logs in the same step."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.49",
    "date": "2026-12-19",
    "id": "ae9bdcec1d6d",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.48",
    "date": "2026-12-19",
    "id": "424a74e342a1",
    "features": [
      "Network-wide shows an Internet traffic panel from the firewall logs: top talkers, top destinations and top applications over the last 24 hours, by volume. It appears once a firewall at the site has sent traffic logs."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.47",
    "date": "2026-12-19",
    "id": "1d1ac41e942f",
    "features": [
      "The Wireless overview shows a picture on each summary card, trend card, section heading, access point and SSID row, following the layout sam sent."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.46",
    "date": "2026-12-19",
    "id": "4e76dfad85bf",
    "features": [
      "Platform administrators can delete an organization from the Organizations page. The Delete button unlocks after a 10-second countdown, and Stratum refuses while the organization still has devices, connectors or offboarded archives."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.45",
    "date": "2026-12-19",
    "id": "031bb962ed10",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.44",
    "date": "2026-12-19",
    "id": "602bd06bb91d",
    "features": [
      "Wireless has its own sidebar section: Overview, Controllers, Access points, SSIDs, RF and channels, Nearby networks, and Events and sign-ins. For a Catalyst 9800 it shows access point health and uptime, clients per band and per SSID, a channel map from the radio scans, channel use, interference, noise and retries per radio, nearby and rogue networks (including ones that reuse your SSID names), why clients failed to sign in, and a week of wireless events."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.43",
    "date": "2026-12-19",
    "id": "9927b4499773",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.42",
    "date": "2026-12-19",
    "id": "1d0d7a2b836b",
    "features": [
      "Wireless has its own sidebar section: Overview, Controllers, Access points, SSIDs, RF and channels, Nearby networks, and Events and sign-ins. For a Catalyst 9800 it shows access point health and uptime, clients per band and per SSID, a channel map from the radio scans, channel use, interference, noise and retries per radio, nearby and rogue networks (including ones that reuse your SSID names), why clients failed to sign in, and a week of wireless events."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.41",
    "date": "2026-12-19",
    "id": "c56e87aa8067",
    "features": [],
    "fixes": [
      "Wireless clients of a Catalyst 9800 on IOS XE 17.15 or later show again on Clients and on each access point. Those releases name a client's AP by its Ethernet MAC, and Stratum only matched the radio MAC, so every AP showed no clients."
    ]
  },
  {
    "version": "2026.12.19.40",
    "date": "2026-12-19",
    "id": "c094fc9c619b",
    "features": [],
    "fixes": [
      "A Catalyst 9800 or IOS XE switch that returns no RESTCONF data now says why: RESTCONF is not enabled (the web server answers HTTP 404), the account is refused (HTTP 403), or the login is wrong (HTTP 401), each with what to change."
    ]
  },
  {
    "version": "2026.12.19.39",
    "date": "2026-12-19",
    "id": "b471a60bcdbd",
    "features": [
      "Add switch is now Add device: choose Switch or Wireless controller, then the vendor, the platform, the connection and a review. Wireless controllers (Catalyst 9800, Aruba Mobility, UniFi) follow the same three steps as switches.",
      "Devices is the one place to add a device. The Wireless pages no longer have an add button; an empty Wireless page links to Devices."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.38",
    "date": "2026-12-19",
    "id": "40df4a8b7e7f",
    "features": [
      "Wizards now apply their change on Cisco switches ChangeGuard does not drive (for example a Catalyst 9200). The review has Apply to switch, which opens the remote console with the reviewed lines; after one confirmation Stratum runs them line by line, stops at the first line the switch refuses, saves the configuration and polls the switch.",
      "The VLAN, port profile, port description, discovery and LACP wizards give the exact lines on every Cisco IOS, IOS XE and NX-OS switch, not only the site-wide VLAN."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.37",
    "date": "2026-12-19",
    "id": "da133e929a16",
    "features": [
      "Management networks in Edit site and Edit organization are a list with an Add network dropdown: type any address in the network, choose its size, see the range it covers, and add it. Overlaps with a network already in the list are refused before saving."
    ],
    "fixes": [
      "Entering an address inside a network (10.42.10.10/24) no longer fails with \"Invalid field: networks\". It is saved as the network (10.42.10.0/24), and an entry that is wrong is named in the error."
    ]
  },
  {
    "version": "2026.12.19.36",
    "date": "2026-12-19",
    "id": "f1572e39963b",
    "features": [],
    "fixes": [
      "A remote console session that is cut off (a server or connector restart, a network drop) no longer freezes. The terminal says the connection was lost and opens the session again by itself, up to three times, keeping what was on screen."
    ]
  },
  {
    "version": "2026.12.19.35",
    "date": "2026-12-19",
    "id": "df35e25b0575",
    "features": [
      "The remote console opens on older Cisco IOS and Nexus software that offers only SHA-1 era SSH, and on switches whose login is a keyboard-interactive prompt (TACACS+ or RADIUS logins, Arista, Junos). The terminal says when a session runs on the older algorithms."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.34",
    "date": "2026-12-19",
    "id": "6755517ff298",
    "features": [
      "Clients and VLANs fill in IP addresses and names from the site firewall's DHCP log when the switch does not route and so has no ARP entry for its clients.",
      "On VLANs, a VLAN's clients unfold right under its row with an animated dropdown instead of a panel at the bottom of the page.",
      "The Schedule dialog lists every time zone, grouped by region with its current offset and a search box, and offers the NTP commands in the remote console when the device clock is off."
    ],
    "fixes": [
      "The remote console and SSH polling work from a Windows site connector. Sessions were refused before they started (\"The SSH session could not be opened\") because Stratum asked for an SSH algorithm the connector's PC did not have."
    ]
  },
  {
    "version": "2026.12.19.33",
    "date": "2026-12-19",
    "id": "d638cffd60eb",
    "features": [
      "The remote console opens as soon as you open Terminal on a switch: no Read SSH key, no form and no Connect click. Stratum pins the SSH key the switch presents the first time (a later change is still refused) and uses the monitoring login. `STRATUM_CONSOLE_AUTO=off` keeps the confirmed setup."
    ],
    "fixes": [
      "A console session from a Windows site connector no longer prepares Kerberos for the service account before the password login, and a session that cannot open is logged with its reason (event 1620 `console.refused`)."
    ]
  },
  {
    "version": "2026.12.19.32",
    "date": "2026-12-19",
    "id": "9ab0f69fd080",
    "features": [
      "Wizards → Connector setup walks through putting a connector at a site: choose the site, choose where it runs (Windows app, Linux or Raspberry Pi, Windows with Docker), get the installer and the one-time code or command, and watch it connect."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.31",
    "date": "2026-12-19",
    "id": "ca78d972ed02",
    "features": [
      "Security is now five separate pages in the sidebar: Port security, ACLs, CVEs, Suspicious clients and Firewall logs. Each has its own title and icon, and the tab bar across the top is gone.",
      "The ACLs page opens the newest saved configuration by itself, and says where to capture one when a switch has none."
    ],
    "fixes": [
      "Sites → Download connector now gives the current Windows installer (0.5.0, which pairs through Cloudflare Tunnel) and shows its version. It was still handing out 0.4.0.",
      "A switch with a long RSA SSH key (3072 or 4096 bits) behind a site connector is polled again. Before, the site appeared connected but its switches stopped updating.",
      "One poll result a site sends in an older format no longer stops everything else from that site, including the connector's own update.",
      "When a remote console session cannot open, the terminal says why: wrong SSH login, changed SSH key, switch unreachable or connector problem."
    ]
  },
  {
    "version": "2026.12.19.30",
    "date": "2026-12-19",
    "id": "2e6bf7e9b468",
    "features": [
      "Site connectors now swap their key and certificate every 7 days on their own, so a copied key stops working within days. Nothing to re-pair and no restart.",
      "Each Stratum update ships a matching connector version, named after the Stratum release, that connectors install by themselves without a reboot.",
      "Monitor › Firewall shows traffic, blocked connections, DNS lookups, DHCP leases and VPN and threat events from your firewall's syslog (pfSense, OPNsense, UniFi, FortiGate, Palo Alto, Cisco ASA, SonicWall, Sophos, Meraki, MikroTik, Linux)."
    ],
    "fixes": [
      "Connectors through Cloudflare Tunnel handle large messages, explain Cloudflare refusals and keep the hub certificate renewed without a restart.",
      "The Windows app no longer shows the unused routing checkbox; routing follows the server."
    ]
  },
  {
    "version": "2026.12.19.29",
    "date": "2026-12-19",
    "id": "222c1bb84944",
    "features": [
      "Security → Suspicious clients flags access ports and wired clients that behave oddly: repeated unplugging, many MAC addresses on one port, one MAC on two ports, one IP answered by two MACs, MAC flapping, and port security, DHCP snooping, ARP inspection or 802.1X violations.",
      "Administrators can ask the organization's own AI server to review a site's suspicious clients, and mark findings as expected."
    ],
    "fixes": [
      "The offline demo's Add switch › Test connection works again (enroll.js no longer reads a username field the demo hides)."
    ]
  },
  {
    "version": "2026.12.19.28",
    "date": "2026-12-19",
    "id": "b23a9bafe0c6",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.27",
    "date": "2026-12-19",
    "id": "8a5aa2d74a96",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.26",
    "date": "2026-12-19",
    "id": "e8eda2609269",
    "features": [
      "The NOC dashboard shows the clients using the most bandwidth right now or over the past hour or day, along with a status summary, active issues, devices that need attention, upcoming restarts and updates, and CVE exposure. Each panel can be hidden in Customize."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.25",
    "date": "2026-12-19",
    "id": "d947d2534967",
    "features": [
      "Security → CVEs matches switch releases against NVD, CISA known-exploited vulnerabilities and EPSS, and gives next steps and a patching plan with remediation steps for each release."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.24",
    "date": "2026-12-19",
    "id": "c12e23ffbcb9",
    "features": [
      "Administrators can schedule a device restart at the site's local time. Stratum checks the device clock and NTP first and refuses if the time is off.",
      "Catalyst 9000 switches can be updated on a schedule: upload a Cisco image, Stratum copies and checks it on the switch ahead of time, activates it at the chosen time and rolls back on its own if the switch does not come back.",
      "Operations › Scheduled tasks lists upcoming and finished restarts and software updates, and the uploaded software images."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.23",
    "date": "2026-12-19",
    "id": "07f538ef4491",
    "features": [
      "Device pages show each switch's uptime and when it last restarted, for Cisco, Arista, Juniper, Aruba CX, SONiC and UniFi devices.",
      "Stratum logs \"Device restarted\" when a switch's uptime resets between polls."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.22",
    "date": "2026-12-19",
    "id": "4c4462cdb7e3",
    "features": [
      "Save to startup works for switches at connector sites, and a platform administrator turns it on in Settings › Device writes."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.21",
    "date": "2026-12-19",
    "id": "5e662d167dca",
    "features": [
      "The Dashboard tab is now called Network-wide."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.20",
    "date": "2026-12-19",
    "id": "4bc2c7446ef2",
    "features": [],
    "fixes": [
      "The site-wide VLAN wizard now finds the trunk ports on Catalyst IOS XE switches and, on switches Stratum does not configure directly, shows the exact lines to paste."
    ]
  },
  {
    "version": "2026.12.19.19",
    "date": "2026-12-19",
    "id": "6b3f7949b6ae",
    "features": [
      "Switch pages have a Save to startup button that copies the running configuration to the startup configuration on Cisco, Arista and HPE Aruba switches, once an administrator turns it on."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.18",
    "date": "2026-12-19",
    "id": "eb349bfd852c",
    "features": [
      "Maintenance update · Console, Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.17",
    "date": "2026-12-19",
    "id": "4e7b19166e92",
    "features": [
      "Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste."
    ],
    "fixes": [
      "Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses."
    ]
  },
  {
    "version": "2026.12.19.16",
    "date": "2026-12-19",
    "id": "62e7b848c140",
    "features": [
      "Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste."
    ],
    "fixes": [
      "Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses.",
      "Network › Clients no longer tells an administrator they need an administrator account when no switch has reported a MAC table yet."
    ]
  },
  {
    "version": "2026.12.19.15",
    "date": "2026-12-19",
    "id": "f1661513a976",
    "features": [
      "Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste."
    ],
    "fixes": [
      "Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses.",
      "Network › Clients no longer tells an administrator they need an administrator account when no switch has reported a MAC table yet."
    ]
  },
  {
    "version": "2026.12.19.14",
    "date": "2026-12-19",
    "id": "1f91ca2cc15f",
    "features": [
      "Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste."
    ],
    "fixes": [
      "Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses."
    ]
  },
  {
    "version": "2026.12.19.13",
    "date": "2026-12-19",
    "id": "01d7366c7191",
    "features": [
      "Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste."
    ],
    "fixes": [
      "Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses."
    ]
  },
  {
    "version": "2026.12.19.12",
    "date": "2026-12-19",
    "id": "cf422b74e2ff",
    "features": [
      "Settings › Updates is now one simple card that says whether Stratum is up to date and offers the one button to press, with the last update and rollback folded away."
    ],
    "fixes": [
      "Updates no longer report the updater as stopped during a long build, keep monitoring running while the new version builds, and explain GitHub token problems in plain words.",
      "A failed update is offered again instead of showing \"up to date\", and the updater restarts on its own new code after an update that changes it."
    ]
  },
  {
    "version": "2026.12.19.11",
    "date": "2026-12-19",
    "id": "ee5106588e93",
    "features": [
      "Settings › Updates is now one simple card that says whether Stratum is up to date and offers the one button to press, with the last update and rollback folded away."
    ],
    "fixes": [
      "Updates no longer report the updater as stopped during a long build, keep monitoring running while the new version builds, and explain GitHub token problems in plain words.",
      "A failed update is offered again instead of showing \"up to date\", and the updater restarts on its own new code after an update that changes it."
    ]
  },
  {
    "version": "2026.12.19.10",
    "date": "2026-12-19",
    "id": "7546d11872fd",
    "features": [
      "Device pages have a Delete button that removes a device and its history after a 10-second countdown."
    ],
    "fixes": [
      "Catalyst and Catalyst 9800 polls that get no RESTCONF data now say to enable restconf and use a privilege 15 account."
    ]
  },
  {
    "version": "2026.12.19.9",
    "date": "2026-12-19",
    "id": "4cd6add5bc59",
    "features": [],
    "fixes": [
      "Switches and wireless controllers with a self-signed HTTPS certificate, such as the built-in one on Cisco Catalyst and Catalyst 9800, can be trusted by their SHA-256 fingerprint from the device page or while adding them.",
      "A switch that refuses the connection now says which port was refused instead of \"Connection or TLS failure\"."
    ]
  },
  {
    "version": "2026.12.19.8",
    "date": "2026-12-19",
    "id": "8b9e95bfc024",
    "features": [
      "The Windows site connector pairs and runs through Cloudflare Tunnel: paste the setup code that starts with https://.",
      "`./stratumctl set-tunnel HOST --own-cloudflared` switches connectors to the tunnel when your own cloudflared already publishes Stratum."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.7",
    "date": "2026-12-19",
    "id": "cf5ddd723a5b",
    "features": [
      "Connectors can reach the hub at a public name and at the server's LAN address, and the Windows app tab shows the right setup code for each."
    ],
    "fixes": [
      "The Connectors dialog no longer shows the bare one-time code next to the Windows app setup code."
    ]
  },
  {
    "version": "2026.12.19.6",
    "date": "2026-12-19",
    "id": "2dc3d7de6356",
    "features": [
      "Add a site's management network in Stratum without editing the server; it is allowed on the server as you save it.",
      "The site Connectors dialog says when the connector hub is not running and only offers a setup code the Windows app accepts."
    ],
    "fixes": [
      "Upgrades from a private repository ask once for a read-only token instead of failing on a username prompt."
    ]
  },
  {
    "version": "2026.12.19.5",
    "date": "2026-12-19",
    "id": "366b267aedf4",
    "features": [
      "Site connectors list what pairing still needs and let you set the site's network right in the dialog, then create the setup code for the Windows app.",
      "Turn on the in-app Update now button for a private repository with one server command, and finish missing setup at the end of an upgrade."
    ],
    "fixes": [
      "Saving a network the server does not allow now says so in plain words, with the networks it allows and the command to allow it, instead of \"Network outside MANAGEMENT_CIDRS\"."
    ]
  },
  {
    "version": "2026.12.19.4",
    "date": "2026-12-19",
    "id": "6499fe934b7d",
    "features": [
      "Site connectors list what pairing still needs and let you set the site's network right in the dialog, then create the setup code for the Windows app.",
      "Turn on the in-app Update now button for a private repository with one server command, and finish missing setup at the end of an upgrade."
    ],
    "fixes": [
      "\"Network outside MANAGEMENT_CIDRS\" now says which network is outside, which are allowed and the command to allow it."
    ]
  },
  {
    "version": "2026.12.19.3",
    "date": "2026-12-19",
    "id": "25512af02f84",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.2",
    "date": "2026-12-19",
    "id": "c1dc5f76a705",
    "features": [
      "Download the Windows service installer or Docker connector package from Sites and verify its checksum before pairing."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.19.1",
    "date": "2026-12-19",
    "id": "03f61aec6063",
    "features": [
      "Allow network access to an installed console after an upgrade and switch back to localhost without reinstalling."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.9",
    "date": "2026-12-18",
    "id": "ba880fb135f1",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.8",
    "date": "2026-12-18",
    "id": "7acee24a2823",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.7",
    "date": "2026-12-18",
    "id": "3ae9e82a91e3",
    "features": [
      "Install a 4 GB Ubuntu lab from one command with PostgreSQL, two polling slots, memory limits and rotated logs."
    ],
    "fixes": [
      "SSH access hints now use the original sudo user."
    ]
  },
  {
    "version": "2026.12.18.6",
    "date": "2026-12-18",
    "id": "1995dbebd642",
    "features": [
      "Maintenance update · Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.5",
    "date": "2026-12-18",
    "id": "8caec9b973de",
    "features": [],
    "fixes": [
      "Protect new settings and profile edits when the install directory grants broad access by default."
    ]
  },
  {
    "version": "2026.12.18.4",
    "date": "2026-12-18",
    "id": "d78765be6d6e",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.3",
    "date": "2026-12-18",
    "id": "0c29b40d6492",
    "features": [
      "Paste a single command on Ubuntu Server to install Git, download Stratum and start setup. Enter your read-only token at the hidden GitHub prompt."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.18.2",
    "date": "2026-12-18",
    "id": "c4afbd5c6f51",
    "features": [],
    "fixes": [
      "When automatic updates require elevated privileges, show the current Docker Compose version and the minimum for standalone or HA setup."
    ]
  },
  {
    "version": "2026.12.18.1",
    "date": "2026-12-18",
    "id": "afb663186194",
    "features": [
      "Install Stratum from one Linux release file without GitHub access on the host, including Docker, Git, Compose and Buildx.",
      "Use the same installer for a standalone server or a routed HA host with its assigned bundle."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.33",
    "date": "2026-12-17",
    "id": "8487c4eec3bd",
    "features": [],
    "fixes": [
      "`./stratumctl upgrade` works after a `git pull` and on installs from before it existed: it upgrades from the release the database runs and rolls back there.",
      "A failed upgrade restores the previous images instead of rebuilding them on hosts with Docker's containerd image store.",
      "The first backup on a new install reports its name correctly, and upgrades no longer stop on it.",
      "The installer stops with clear steps when volumes from an earlier installation would reject its new password and key.",
      "Doctor checks ports on minimal Linux hosts without ss or netstat."
    ]
  },
  {
    "version": "2026.12.17.32",
    "date": "2026-12-17",
    "id": "eb4ee0b79c67",
    "features": [
      "Set up high availability across routed networks with two Docker hosts and a small voting VM. No floating address is required."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.31",
    "date": "2026-12-17",
    "id": "f109dc1a49d5",
    "features": [
      "Open Settings → HA setup to validate the three hosts, review roles and copy setup commands."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.30",
    "date": "2026-12-17",
    "id": "71471d6d302a",
    "features": [
      "Set up redundant PostgreSQL and a floating console and connector address across three Docker hosts."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.29",
    "date": "2026-12-17",
    "id": "35672e4fa2ce",
    "features": [
      "Maintenance update · Service, Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.28",
    "date": "2026-12-17",
    "id": "0b2516777bef",
    "features": [],
    "fixes": [
      "Backup and restore tools follow the configured PostgreSQL host list and writer preference.",
      "HA admin and status commands use the node service. A failed standby upgrade keeps incompatible code stopped on a newer shared schema.",
      "A restore stops before replacing a shared database while a failover node holds its lease."
    ]
  },
  {
    "version": "2026.12.17.27",
    "date": "2026-12-17",
    "id": "a3346643486d",
    "features": [],
    "fixes": [
      "Restoring the latest backup keeps your selection when the safety copy is created. Damaged backups and mismatched installation keys are checked before shutdown.",
      "PostgreSQL backup verification refuses a populated target instead of clearing it."
    ]
  },
  {
    "version": "2026.12.17.26",
    "date": "2026-12-17",
    "id": "a3d8b20398f8",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.25",
    "date": "2026-12-17",
    "id": "8bee404f840d",
    "features": [
      "Maintenance update · Documentation"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.24",
    "date": "2026-12-17",
    "id": "fcba4b96bfbd",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.23",
    "date": "2026-12-17",
    "id": "b5005c1f2ed2",
    "features": [],
    "fixes": [
      "Restoring a backup can no longer remove files outside the connector identity folders.",
      "A restore refuses a mismatched encryption key for older backups too.",
      "A rollback that no worker can confirm is shown as needing attention instead of staying in progress forever.",
      "Out-of-range paging values are rejected cleanly."
    ]
  },
  {
    "version": "2026.12.17.22",
    "date": "2026-12-17",
    "id": "20a22bc42ba3",
    "features": [
      "Settings has a Cluster page with active and standby roles, database and replication health, polling backlog, site connector health and host resources.",
      "Failover, replication problems and degraded service are recorded as System log events that can be forwarded to monitoring."
    ],
    "fixes": [
      "A failover node refuses to start on a read-only database replica."
    ]
  },
  {
    "version": "2026.12.17.21",
    "date": "2026-12-17",
    "id": "501276c642ee",
    "features": [
      "Large device lists can be loaded a page at a time with search and filters.",
      "Activity charts, top talkers, the audit log and the organization overview load much faster on large fleets.",
      "Poll history retention is configurable and old history is removed in small batches.",
      "One command installs or upgrades Stratum, checks prerequisites first and rolls back automatically if the upgrade fails.",
      "Scheduled backups of the database, key and connector identity, with restore verification in a throwaway database.",
      "Guided setup for a two-host failover pair."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.20",
    "date": "2026-12-17",
    "id": "e7e09c6d07ee",
    "features": [],
    "fixes": [
      "A standby with a mismatched key or connector hostname reports unhealthy before a takeover."
    ]
  },
  {
    "version": "2026.12.17.19",
    "date": "2026-12-17",
    "id": "3881f90309bb",
    "features": [
      "Two Docker hosts can take turns serving the same console and remote connectors automatically after a host outage."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.18",
    "date": "2026-12-17",
    "id": "f20f978a500f",
    "features": [
      "Large inventory refreshes use less bandwidth on connections that support compression."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.17",
    "date": "2026-12-17",
    "id": "c446a6373a96",
    "features": [
      "The connector lab can generate identities for up to 128 sites."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.16",
    "date": "2026-12-17",
    "id": "b876cd0d6026",
    "features": [
      "Outbound connectors can monitor several devices concurrently while keeping the same outbound connection. A Docker Compose preset provisions PostgreSQL for larger deployments."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.15",
    "date": "2026-12-17",
    "id": "45a2b90c040e",
    "features": [],
    "fixes": [
      "The connector rejects incomplete enrollment requests. The AI connection test reports malformed model lists.",
      "Backups made in the same second now sort by creation time so rollback and retention select the correct snapshot."
    ]
  },
  {
    "version": "2026.12.17.14",
    "date": "2026-12-17",
    "id": "95012fb5aeb1",
    "features": [
      "Kubernetes installations can configure log forwarding and use the console address for remote connectors."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.13",
    "date": "2026-12-17",
    "id": "441443e0554c",
    "features": [],
    "fixes": [
      "Scheduled UniFi backups use the selected console port and certificate pin and skip unsupported ACL and firewall reads."
    ]
  },
  {
    "version": "2026.12.17.12",
    "date": "2026-12-17",
    "id": "dc1736887988",
    "features": [],
    "fixes": [
      "Release checks now verify that packaged console assets are available."
    ]
  },
  {
    "version": "2026.12.17.11",
    "date": "2026-12-17",
    "id": "acff66178821",
    "features": [
      "Windows connectors can receive syslog and SNMPv3 traps. The installer now explains how to remove the connector."
    ],
    "fixes": [
      "Fresh installs avoid a database startup error. Failed updater startup and tunnel setup now report their actual state, and disabling the tunnel restores direct access."
    ]
  },
  {
    "version": "2026.12.17.10",
    "date": "2026-12-17",
    "id": "28c22cba233c",
    "features": [
      "Platform administrators can set up Duo SAML and Microsoft Entra ID sign-in, map groups or roles to scoped access, and retain local recovery accounts."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.9",
    "date": "2026-12-17",
    "id": "97e88f027cf2",
    "features": [
      "Maintenance update · Stratum"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.8",
    "date": "2026-12-17",
    "id": "7a61a7fa9d9b",
    "features": [
      "The sidebar menu is denser, with smaller rows, text and icons, so every section fits on screen without scrolling."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.7",
    "date": "2026-12-17",
    "id": "50fdd0ac82ad",
    "features": [
      "Add UniFi consoles with an API key, confirm the console certificate once, and use port 11443 for UniFi OS Server.",
      "See UniFi WAN links, ISP, latency and speed test results on the console report.",
      "Administrators can send approved UniFi restart and PoE power-cycle plans to the console when device changes are enabled.",
      "Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x.",
      "Read access lists from saved configurations on Cisco, Arista, Juniper, Dell, SONiC, HPE Aruba and UniFi in one rule format, with the interfaces each list is attached to.",
      "Create or edit an ACL once in the Access control list wizard and get each switch's own configuration, or UniFi API requests, to apply in a maintenance window.",
      "The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.",
      "Step through ports with the previous and next buttons beside the port search.",
      "Port states use the same socket picture on every page.",
      "New organization, site, alert and wizard artwork."
    ],
    "fixes": [
      "UniFi clients now show their switch port and VLAN, and gateways are recognized on every console model.",
      "Clearer messages when a UniFi key is rejected, the console is too old, or the app is a standalone install without API keys.",
      "Nexus switches now show LLDP neighbors and learned client addresses.",
      "Arista switches now show learned client addresses with their IP addresses.",
      "Juniper EX and QFX switches now show learned client addresses.",
      "Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.",
      "Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts.",
      "UniFi restart and PoE actions no longer fail to complete on PostgreSQL (`unifi_actions.finish` casts the optional owner parameter)."
    ]
  },
  {
    "version": "2026.12.17.6",
    "date": "2026-12-17",
    "id": "77e09beb5aae",
    "features": [
      "Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x."
    ],
    "fixes": [
      "Nexus switches now show LLDP neighbors and learned client addresses.",
      "Arista switches now show learned client addresses with their IP addresses.",
      "Juniper EX and QFX switches now show learned client addresses.",
      "Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.",
      "Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts."
    ]
  },
  {
    "version": "2026.12.17.5",
    "date": "2026-12-17",
    "id": "a5a7f335b6bc",
    "features": [
      "Open Security to inspect port locks and secure MACs across switches at your site.",
      "Review access lists from saved configurations in the ACLs tab."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.4",
    "date": "2026-12-17",
    "id": "06ddb1241f1e",
    "features": [
      "New illustrated navigation icons help distinguish network, operations and administration tools."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.3",
    "date": "2026-12-17",
    "id": "1a4665b69585",
    "features": [
      "Filter Interfaces by switch and port state, inspect learned MAC counts and open configuration directly from a port.",
      "Set an untagged access VLAN or a native trunk VLAN and add tagged VLANs separately.",
      "Map a port VLAN to a VXLAN segment on an existing Nexus EVPN fabric."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.2",
    "date": "2026-12-17",
    "id": "26d0ee8092af",
    "features": [
      "Open Wireless → SSIDs to review configured networks on Cisco Catalyst 9800, Ubiquiti UniFi and Aruba Mobility controllers."
    ],
    "fixes": [
      "Networks with no connected clients can appear in the configuration list."
    ]
  },
  {
    "version": "2026.12.17.1",
    "date": "2026-12-17",
    "id": "2ac9c80b4d12",
    "features": [
      "Select a port in Interfaces or Devices to see its secure MACs, VLANs and address types on supported Cisco switches. Address details require administrator access.",
      "Open a locked port from the dashboard. The affected socket pulses red, or stays red when reduced motion is on.",
      "Edit an interface description without changing its VLAN or link settings. ChangeGuard reverts unconfirmed changes after 60 seconds.",
      "Review features and fixes after an update. Open What's new in the sidebar to browse previous versions."
    ],
    "fixes": [
      "Catalyst interfaces disabled by a port-security violation now show as locked instead of an ordinary down link.",
      "The site connector ZIP now includes the event, site receiver and SNMP trap modules required to build its container."
    ]
  },
  {
    "version": "2026.12.16.1",
    "date": "2026-12-16",
    "id": "a9f43f61b4d7",
    "features": [
      "Choose from seven themes or follow your system appearance.",
      "Switch organizations and sites from the header and collapse sidebar sections."
    ],
    "fixes": [
      "Organization and site names no longer overflow the compact sidebar."
    ]
  }
];
