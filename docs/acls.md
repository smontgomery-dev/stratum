# Access control lists

Security → **ACLs** shows the access lists in a saved configuration for any supported switch or UniFi console, in one notation for every vendor, with the interfaces each list is attached to. Administrators can open a list in the **Access control list** wizard to edit it, or start a new one, and get the configuration for each selected switch in its own syntax.

Stratum never pushes an ACL. The wizard produces a reviewed plan (Wizards → Recent approvals keeps it) and the operator applies it in a maintenance window, from the console or an out-of-band session. A wrong ACL can cut off management access.

## One model for every vendor

`acl.py` holds the vendor-neutral model: an `AccessList` (name, family `ipv4`/`ipv6`/`mac`, rules, attachments) of `Rule`s (sequence, action, protocol, sources, destinations, port matches, established, count, log, remark). Each dialect has a parser that reads a backup into the model and a renderer that writes the model back out.

| Platform | Backup read | Attachments read | Plan output |
|---|---|---|---|
| NX-OS 10.3 | `ip`/`ipv6`/`mac access-list` from `show running-config` | `ip port access-group`, `ip access-group`, `ipv6 traffic-filter`, `mac port access-group` | CLI. Port ACLs are inbound only; outbound goes on a VLAN or routed interface |
| IOS XE 17.12 | `Cisco-IOS-XE-native` RESTCONF JSON (standard and extended lists, IPv6 best effort) | `interface/<type>/ip/access-group` | CLI with wildcard masks; IPv6 entries use `sequence` |
| Catalyst IOS 15.2 | Running config, named and numbered lists | `ip access-group`, `access-class` on vty lines | CLI. Running config has no sequence numbers, so an edit removes entries by text and rebuilds |
| EOS 4.30–4.35 | Running config, standard and extended | `ip`/`ipv6`/`mac access-group` | CLI |
| Junos 21–24 | `get-configuration` JSON, `firewall family inet`/`inet6`/`ethernet-switching` filters | `interfaces … unit … family … filter input/output` | `set` commands; an edit deletes and re-creates the filter in one commit (use `commit confirmed`) |
| OS10 10.5 | Running config text, or OpenConfig / IETF ACL JSON when RESTCONF returns them | `ip`/`ipv6`/`mac access-group` | CLI with `seq` |
| SONiC 202405 | OpenConfig `acl-sets` and `sonic-acl` `ACL_TABLE`/`ACL_RULE` (also `config_db.json` style) | Table ports and stage, OpenConfig ingress/egress sets | `config acl add table` plus an acl-loader JSON file applied with `config acl update incremental` |
| AOS-CX 10.08–10.16 | `access-list ip`/`ipv6`/`mac` from the running config | `apply access-list … in/out/routed-in/routed-out` on interfaces and VLANs | CLI (`comment` for remarks) |
| AOS-S 16.08–16.11 | `ip access-list extended "NAME"`, `ipv6 access-list` | `ip access-group "NAME" in` on ports and VLANs | CLI. No MAC lists, no `established`, `log` on deny entries only |
| UniFi Network | `GET /v1/sites/{id}/acl-rules` and `/firewall/policies` (acl-rules from Network 10.0, firewall/policies from 10.1 per Ubiquiti's OpenAPI; 9.x consoles answer 404 and show none), saved with the console's settings snapshot | Enforcing switches | Request bodies for `POST /v1/sites/{siteId}/acl-rules` (`PUT` / `DELETE` for rules from an earlier plan). TCP/UDP or all traffic, single ports, implicit allow at the end |

Anything a parser cannot normalize (object groups, Junos `except`, UniFi network references, firewall policies) is still listed, flagged **check**, with the stored form shown, and the wizard leaves it out of an edit with a warning.

## Rule notation

One rule per line, close to NX-OS and EOS syntax with CIDR prefixes:

```
[seq] permit|deny <protocol> <source> [ports] <destination> [ports] [established] [count] [log]
[seq] remark <text>
```

- Protocol: `ip` (any), `tcp`, `udp`, `icmp`, another name or a number.
- Address: `any`, `host 192.0.2.1`, `192.0.2.0/24`, IPv6 prefixes the same way.
- Ports (TCP and UDP only): `eq 22 443`, `neq 23`, `lt 1024`, `gt 1023`, `range 8000 8080`.
- ICMP type after the destination: `permit icmp any any echo`.
- MAC rules: `permit host 00:11:22:33:44:55 any`, or `00:11:22:00:00:00/24` for a vendor prefix.

Rules without a number get 10, 20, … after the previous one. A rule with several ports becomes several entries on CLIs that take one port per entry, numbered seq, seq+1, …, so leave room after it.

## Editing in place

When the newest backup of a switch already has a list with the same name and family, the plan edits it rather than replacing it: on sequenced CLIs it removes and re-adds only the entries that changed, by sequence number. An entry that only moves to another number is removed before it is added again, because a switch refuses an entry it already holds. A list the switch holds as a standard ACL is not edited: the plan stops and asks for another name. It also lists the existing attachments in the plan's "before". Plans only read backups for administrators, and the read is audited like opening a version in Config backups.

## Syntax references

- Cisco Nexus 9000 NX-OS Security Configuration Guide, release 10.3(x): IP ACLs, MAC ACLs, port ACLs (inbound only).
- Cisco IOS XE 17.12 Security Configuration Guide (Catalyst 9300): IPv4 and IPv6 ACLs, `Cisco-IOS-XE-acl.yang`.
- Cisco IOS 15.2(x)E Security Configuration Guide (Catalyst 2960-X): named and numbered ACLs.
- Arista EOS User Manual 4.30: ACLs and route maps.
- Juniper Junos OS Routing Policies, Firewall Filters and Traffic Policers User Guide; EX Series (ELS) firewall filters for `ethernet-switching`.
- Dell SmartFabric OS10 User Guide 10.5: ACLs.
- SONiC: `acl-loader` and `config acl` (sonic-utilities), OpenConfig `openconfig-acl`, `sonic-acl.yang`.
- HPE Aruba Networking AOS-CX 10.x ACL and Classifier Policies Guide.
- HPE Aruba Networking AOS-S 16.x Access Security Guide: IPv4 and IPv6 ACLs.
- UniFi Network API (Integration API) 10.1: `ACL rule update`, `Firewall policy`.

## Not covered yet

- No live hit counters or "show access-lists" reads: everything comes from saved configurations.
- No automatic apply. ACLs could join Stratum ChangeGuard on NX-OS 10.3 and IOS XE 17.12 after lab validation of the candidate and rollback checks.
- Object groups, time ranges and policy-based ACLs (Cisco PACL/VACL maps, Arista traffic policies, AOS-CX classifier policies) are read as text only.
- UniFi plans need the console's site ID and, for edits, the rule IDs from the saved snapshot. Stratum shows placeholders for both.
