# Security: decrypted traffic

**Security → Decrypted traffic** shows what a firewall sees inside HTTPS: which sites each client uses, how much they move, and what needs a look. The firewall decrypts the traffic and sends a readable copy out of one of its ports. A Stratum Sensor reads that copy on a network card of its own. It is for administrators only and off until one turns it on per site.

> Part of the plugin [Stratum Intake](intake.md). Turn that on for the site first. Sites that already used this when the plugin came keep it.

![Decrypted traffic](decrypted-traffic.png)

FortiGate calls this *decrypted traffic mirror*, Palo Alto *decryption port mirroring*. Stratum does not change the firewall: an administrator does the steps below.

Not yet run against a real FortiGate or Palo Alto. The reader was tested with simulated decrypted traffic.

## Before you start

- You need the right to inspect this traffic, and the people who use the network must know. Ask a lawyer where you are not sure. Leave banking and health sites out of decryption.
- The copy leaves the firewall **readable, with passwords and messages in it**. Nothing else may be on that cable or VLAN.
- The firewall must already decrypt: full (deep) SSL inspection with a certificate that the clients trust. Certificate inspection alone shows nothing.
- The site needs a Stratum Sensor on Linux. A Stratum Sensor on Windows cannot read network cards.

## 1. A network card for the copy

Give the Stratum Sensor's computer a second network card without an IP address, connected to a free port of the firewall by its own cable or its own VLAN.

For a virtual machine: add a second adapter in its own port group or bridge, connected only to the physical port that the cable from the firewall goes to. Do not use the port group of the first adapter. In Linux, bring the card up and give it no address, for example with netplan:

```yaml
network:
  version: 2
  ethernets:
    ens224:
      dhcp4: false
      dhcp6: false
      link-local: []
      optional: true
```

The Stratum Sensor may need the right to read network cards. The page says so and shows the command:

```sh
sudo STRATUM_CAPTURE=1 sh /opt/stratum-site/install.sh
```

It is the same right as for [packet capture](packet-capture.md#turn-on-captures-on-a-stratum-sensors-host). If it was given before this page existed, the page may ask to run it once more on Docker, because an update cannot change containers.

## 2. Turn it on in Stratum

Security → Decrypted traffic → **Turn on**, choose the card, confirm and save. Do this before the firewall's side, so that the page can say what arrives.

## 3. The firewall

### FortiGate

1. Pick a free port that belongs to no switch, zone or aggregate. On small models, first remove it from the built-in switch.
2. In the policy that clients use to reach the internet, set SSL inspection to a full inspection profile and keep at least one security profile on. In flow mode the mirror needs one.
3. Turn on **Decrypted traffic mirror**, accept the terms, press **+**, and choose the port. Leave the MAC address at `ff:ff:ff:ff:ff:ff` and the traffic source at client.

```
config firewall decrypted-traffic-mirror
    edit "Stratum"
        set dstmac ff:ff:ff:ff:ff:ff
        set traffic-type ssl
        set traffic-source client
        set interface "<free-port>"
    next
end
config firewall policy
    edit <policy-id>
        set ssl-ssh-profile "<full-inspection-profile>"
        set decrypted-traffic-mirror "Stratum"
    next
end
```

To stop: `unset decrypted-traffic-mirror` in the policy. The mirror is not available in NGFW policy-based mode.

Keep the broadcast address. A virtual switch delivers it without promiscuous mode, and Linux never routes a broadcast frame onward.

### Palo Alto

1. Get the free **Decryption Port Mirror** license in the support portal, retrieve it under Device › Licenses, and restart the firewall.
2. Device › Setup › Content-ID: **Allow forwarding of decrypted content** (per virtual system if there are several).
3. Set a free Ethernet port to the type **Decrypt Mirror**.
4. Choose it in a decryption profile under Decryption Mirroring. **Forwarded Only** leaves out what a security rule blocks.
5. Use the profile in a decryption rule whose action is Decrypt, and commit.

## Findings

| Finding | Level | What it means |
|---|---|---|
| Site on a threat list | High | A [threat feed](threat-intel.md) lists the site. Only with threat feeds on. |
| Password or key in a web address | High | The name of the field is shown, never its value. |
| Program downloaded | Medium | A program or installer, by its name, type or first bytes. |
| Large upload | Medium | More than 100 MB from one client to one site in the period. |
| DNS inside web traffic | Medium | Name lookups over HTTPS, past a DNS filter. |
| Password sent with every request | Low | Basic sign-in. |
| Script or command line tool | Low | The request came from a tool, not a browser. |
| Site opened by IP address | Low | No site name. |

Findings are only shown here. They do not send alerts or quarantine anyone.

## What is kept

The Stratum Sensor adds the copy up in memory and sends sums: client address, site name, port, requests, errors, bytes each way, and findings. It never stores or sends page addresses, passwords, cookies, messages or files. No packet is written to disk.

The server keeps the sums for 7 days, or 30 with the roomy setting; change it in Settings › History (1 to 90 days). **Delete stored data** removes a site's data at once. Turning the feature on and off and deleting data are in the audit log.

## What it cannot see

- QUIC (HTTP/3). Block UDP 443 to the internet, and browsers use HTTPS instead.
- Sites that the firewall does not decrypt. The page counts connections that are *still encrypted*.
- Protocols other than HTTP/1 and HTTP/2 count as bytes per port.
- A busy computer misses packets; the page says how many. The parser reads roughly 100,000 packets a second on one core.
- One Stratum Sensor per site reads.

## When nothing arrives

| The page says | Look at |
|---|---|
| Waiting for traffic | The cable or port group, the mirror in the right policy, a full inspection profile, a client that uses that policy |
| Still encrypted | The policy uses certificate inspection, or the card sees ordinary traffic instead of the mirror |
| Not reading | The card's name, and whether it is up |
| Many gaps | Turn off receive offloading on the card (`ethtool -K ens224 gro off lro off`). One FortiGate user also had to turn off offloading on the firewall's side |

`python packet_probe.py observe ens224` as root prints the sums on the Stratum Sensor's computer without a server.

## How it works

`packet_probe.py` holds the reader (`Observer`: TCP reassembly, HTTP/1, HTTP/2 with header compression) and `Mirror`, which runs it as its own process or through the capture service. `connector.py` sends the sums with its exchange (`decrypted`), and `decrypted.py` stores them (migration 136) and serves `GET /decrypted`, `GET /decrypted/summary`, `POST /decrypted/settings` and `POST /decrypted/clear`. `decrypted.js` is the page. The reader is in `packet_probe.py` so that no installer needs a new signature.

## Sources

- Fortinet: [Decrypted traffic mirror](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/697110), [CLI reference](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/280620), [Mirroring SSL inspected traffic](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Mirroring-SSL-inspected-traffic/ta-p/189451), [forum post about offloading](https://community.fortinet.com/support-forum-92/issue-regarding-decrypted-mirror-traffic-187625)
- Palo Alto: [Configure Decryption Port Mirroring](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/decryption/configure-decryption-port-mirroring)
