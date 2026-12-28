# Platform drivers and capabilities

Stratum stays vendor neutral by keeping vendor knowledge in three places, and nowhere else:

1. **A monitoring driver** in `drivers.py` that reads the device and returns the normalized sample described below.
2. **A registry entry** in `platforms.py` that says what the platform is (switch, controller or member), how its backups are stored, which release is qualified and which capabilities Stratum has for it.
3. **Per-feature dialects**, one function per vendor for each feature that renders or parses configuration: `acl.PARSERS` / `acl.RENDERERS` for ACLs, `wizard_reference` for the reference wizards, `offboard.undo` for offboarding, `wizard_commands` for Stratum ChangeGuard on qualified releases.

Shared code (API routes, the poll loop, wizards, the console) asks the registry instead of comparing platform ids: `platforms.has(id, capability)`, `platforms.is_controller(id)`, `platforms.with_capability(capability)`. The console reads the same registry from `/platforms.js`, which `python platforms.py --js > platforms.js` generates.

## Adding a vendor

1. Write a `Monitor` (below) and add it to `drivers.DRIVERS`. Use sanitized fixtures and `httpx.MockTransport`; never a production device.
2. Add a `Platform` to `platforms.REGISTRY` with only the capabilities you implemented. Registry order is the order discovery scans try platforms.
3. If backups are supported, add the fixed read to `config_reader.read` and its qualified release to `config_reader.RELEASES` (and to `CLI` if the backup is CLI text). The registry reads release patterns from there, so widening a release is a one-place change.
4. For ACLs, add a parser and a renderer to `acl.py` under the dialect named in the registry, plus a fixture in `tests/fixtures/acl/` and a round-trip test in `test_acl.py`.
5. Regenerate `platforms.js` and the matrix below (`python platforms.py --js > platforms.js`, `python platforms.py --matrix`). `test_registry.py` fails until both are in step.
6. Append a numbered migration if the database's platform lookup table needs the new id (see migration 003).

## The monitoring contract

```python
class Monitor(Protocol):
    async def collect(self, address: str, username: str, password: str) -> dict: ...
```

`drivers.observe` calls `collect` with a 25-second budget and turns transport errors into `{"status": "error", "reason": …}` without vendor text. A result has:

| Key | Meaning |
|---|---|
| `status` | `online`, `partial` (some reads failed, `reason` says which) or `error` |
| `hostname`, `model`, `serial`, `release` | Identity. `None` when the device did not report it |
| `ports` | List of `drivers.port(...)` rows: `port`, `state`, `speed`, `vlan`, `description`, `rx_bps`, `tx_bps`, optional `poe`, `security_locked`, `secure_count`. `None` when the table could not be read |
| `neighbors`, `_learned` | LLDP/CDP neighbors and learned MACs (optional; `None` = unavailable) |
| `_secure`, `_wired`, `_ap_reports`, `_wlans` | Private tables the worker encrypts and never puts in samples |
| `_routing` | Optional routing tables from `RoutingMonitor` |
| `_config` | Set by `config_reader.capture`: sanitized running configuration, or `None` |

Rules: read only, fixed commands or API paths, no arbitrary CLI, no raw device output in logs or samples, unknown values stay `None` rather than guessed. `poll.record` pops each `_` key (encrypting the ones it keeps) before the sample is stored, so a new private table needs a matching `pop` there.

Stratum Relays run `drivers.py`, `config_reader.py`, `routing.py` and `wireless.py` from signed over-the-air releases with a fixed module list (`connector_runtime.MODULES`). Those modules must not import the registry or other new modules; `test_registry.py` checks the copies they keep (controller ids, scan ports, CLI backup list) against the registry instead; release patterns are read by the registry from `config_reader.RELEASES`.

## Capability matrix

Generated from `platforms.REGISTRY`. A ✓ means Stratum has code for it on that platform and tests with sanitized fixtures; it does not mean it was tried on hardware. ACL syntax references are in [ACLs](acls.md).

<!-- capability-matrix:start -->
| Capability | NX-OS | EOS | IOS XE | SONiC | Catalyst IOS | Cisco Business | Junos | OS10 | AOS-CX | AOS-S | Catalyst 9800 | ArubaOS 8 | UniFi | SNMP | FortiOS | FortiSwitch | FortiAP | Meraki Dashboard | ASA | FTD | PAN-OS | Fireware | SonicOS | SFOS | pfSense | OPNsense | Gaia | Junos OS | RouterOS | CloudGen | Firewall | UPS | ESXi | Proxmox VE | Hyper-V | UniFi |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Inventory and port polling | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Routing table, BGP and ARP reads | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| LLDP / CDP neighbors and MAC tables | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Configuration backups | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| ACLs read from backups | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| ACL wizard (create and edit) | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | ✓ |
| Stratum ChangeGuard apply with rollback | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Reference wizards (VXLAN, static, NTP/syslog, setup) | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Offboarding undo lines | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Discovery scans | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Test connection | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | ✓ | ✓ | ✓ | — | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| Wireless APs, SSIDs and clients | — | — | — | — | — | — | — | — | — | — | ✓ | ✓ | ✓ | — | — | — | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Wireless setup wizard | — | — | — | — | — | — | — | — | — | — | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Wired client list from the controller | — | — | — | — | — | — | — | — | — | — | — | — | ✓ | — | — | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Port security | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Save running config to startup | ✓ | ✓ | ✓ | — | ✓ | ✓ | — | — | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Port configuration from the console | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | ✓ |
| VRFs: list and add | ✓ | ✓ | ✓ | — | ✓ | — | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| VLANs, IP interfaces and routes from the console | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| Wi-Fi networks, tags and access points from the console | — | — | — | — | — | — | — | — | — | — | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |

| ACL support | NX-OS | EOS | IOS XE | SONiC | Catalyst IOS | Cisco Business | Junos | OS10 | AOS-CX | AOS-S | Catalyst 9800 | ArubaOS 8 | UniFi | SNMP | FortiOS | FortiSwitch | FortiAP | Meraki Dashboard | ASA | FTD | PAN-OS | Fireware | SonicOS | SFOS | pfSense | OPNsense | Gaia | Junos OS | RouterOS | CloudGen | Firewall | UPS | ESXi | Proxmox VE | Hyper-V | UniFi |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Dialect | nxos | eos | iosxe | sonic | ios | — | junos | os10 | aoscx | aoss | — | — | unifi | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | unifi |
| Families | ipv4, ipv6, mac | ipv4, ipv6, mac | ipv4, ipv6, mac | ipv4, ipv6 | ipv4, ipv6, mac | — | ipv4, ipv6, mac | ipv4, ipv6, mac | ipv4, ipv6, mac | ipv4, ipv6 | — | — | ipv4, mac | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | ipv4, mac |
| Attach to | port, vlan, routed | port, vlan, routed | port, vlan, routed | port | port, vlan, routed | — | port, vlan, routed | port, vlan, routed | port, vlan, routed | port, vlan | — | — | switch | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | switch |
| Apply | CLI by hand | CLI by hand | CLI by hand | config acl and acl-loader by hand | CLI by hand | — | set commands by hand | CLI by hand | CLI by hand | CLI by hand | — | — | Network API request bodies | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | Network API request bodies |
<!-- capability-matrix:end -->
