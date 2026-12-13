# Operating a multi-organization installation

## Upgrade from the original console

Take a database backup and preserve the matching Stratum encryption key. Stop **all** old pollers and API replicas before upgrading. The old poller does not understand collector assignments. Apply the same image to all services before resuming. In Compose, stop the services and rebuild with `docker compose up -d --build`. Never discard the data volume during an upgrade.

On startup migration 002 places every existing switch in **Default organization** with the original site name, switch ID, encrypted credentials, lease state and poll history. Existing administrators become platform administrators with access to all organizations. Review those accounts before adding customers. Existing viewers receive only the default organization. Login events and legacy audit records remain visible to platform administrators in the default organization. Restoring an older version requires the matching pre-upgrade backup.

## Set up a customer

1. Sign in as a platform administrator. Choose **Organizations → Add organization**. Enter the customer name and collector pool. Use `local` for a shared worker with nonoverlapping destinations. A collector name selects a worker pool and cannot be changed after creation.
2. Set management networks to comma-separated IPv4 CIDRs within the API's MANAGEMENT_CIDRS. Networks must not overlap those delegated to other customers on the same pool. Only platform administrators may enroll devices when an organization has no assigned ranges. An empty global allowlist disables all enrollment.
3. Open **Sites → Add site**. Add a location and optional subnets within the organization's assigned networks. Assign disjoint site subnets if site administrators need to enroll devices. With no assigned networks, site administrators can still view devices and request polls.
4. Open **Access → Assign access**. Choose an administrator or viewer role and all sites or one site. For a new account enter a password of at least 14 characters. For a known existing username leave the password blank. Usernames are installation-wide. Check the intended identity before granting access. Each account has one grant per organization. Editing changes that grant. Revoking ends its current sessions across the installation.
5. Use **Add switch**, select the exact platform and set a site. Organization administrators may also create an unscoped site by entering a new site name during enrollment. A site administrator can enroll only at their assigned site. Recheck the active organization before adding a switch.
6. From **Sites**, use **View devices** to filter by site. An organization administrator can change site names and locations, remove empty sites without assignments, or use **Move site** from switch details. A move stays inside the same organization and transfers visibility of the switch and its full sample history. Devices must satisfy destination network rules.

| Permission | Platform admin | Organization admin | Site admin | Viewer |
|---|---|---|---|---|
| Read inventory, interfaces, polling activity and history | Any organization | Assigned organization | Assigned site | Granted scope |
| Read operational audit, request polls | Any organization | Assigned organization | Assigned site | No |
| Enroll with read-only credentials | Allowed networks | Delegated organization ranges | Delegated site ranges | No |
| Edit sites and move switches | Yes | Within organization | No | No |
| Create organizations and manage access | Yes | No | No | No |
| Write switch configuration | No | No | No | No |

## Collector boundaries

A worker claims only rows matching its COLLECTOR environment variable, defaulting to `local`. For overlapping private IPv4 spaces, use separate collector names, workers, trust stores and network routes. An address can be enrolled once within a collector pool. Use identical pool names only for replicas that reach the same physical networks. Device names are unique within an organization.

Each additional pool requires a trusted worker running `python poll.py` with the same PostgreSQL database, STRATUM_KEY and its own COLLECTOR, MANAGEMENT_CIDRS and trust files. The API needs the union of allowed networks. The worker rechecks its own allowlist before connecting. Assigning a name in the console does not provision or verify a worker. With no matching worker, devices remain queued.

Isolation is enforced in the API and by database relationships. The database, encryption key and worker processes belong to one trusted operating environment. There is no database row-level security or untrusted remote collector protocol. Do not give tenants database access, worker control or master keys. Use separate installations where independent infrastructure or cryptographic isolation is required.

## API

Use GET /inventory after login. The response includes user.organizations, user.tenant, the effective role, visible sites and scoped devices. Send the selected ID as the X-Stratum-Organization request header for **every** call to the selected organization. Without it, Stratum uses the default organization if permitted, otherwise the first assigned organization by name. Unknown or unassigned organizations return 403. Continue sending X-Stratum with value 1 for POST requests. See /openapi.json for input types.

- POST /organizations and /organizations/current create and update the active customer.
- POST /sites creates a site. Supply the original name in the original query parameter to edit one. POST /sites/remove accepts a name.
- POST /devices/{uid}/site moves a switch within its current organization.
- GET /members and POST /members list and assign scoped access. POST /members/revoke accepts a username query parameter.

## Platform profiles

All hardware and firmware combinations require lab validation. The platform selector is explicit. The worker never tries another protocol or automatically weakens certificate or SSH policy. A dash means that a field was unavailable.

| Profile | Read-only collection | Current limitations |
|---|---|---|
| Cisco Nexus / nxos | NX-API HTTPS, show version and show interface status | Structured JSON only |
| Arista EOS / eos | [eAPI JSON-RPC](https://labguides.testdrive.arista.com/2025.3/automation/eapi/) with show version and [show interfaces status](https://anta.arista.com/v0.8.0/api/tests.interfaces/) | Requires command authorization and JSON support. Hostname is not collected |
| Cisco Catalyst IOS XE / iosxe | RESTCONF [native hostname and version](https://developer.cisco.com/codeexchange/github/repo/jillesca/xe_hello_world_restconf/), [device inventory](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-device-hardware-oper.yang), [operational interfaces](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-interfaces-oper.yang) | Reference models from 17.12.1. Multiple chassis do not produce a single serial number. VLAN membership is unavailable |
| Cisco Catalyst classic IOS / ios | SSH exec, [show version](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_3_e/command/reference/cr_2960/cli2.html) and [show interfaces status](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960xr/software/15_2_7_e/command_reference/b_1527e_2960xr_cr/interface_and_hardware_commands.pdf#page=45) | Targets 2960-family IOS 15.2 style output. Requires noninteractive exec and password authentication. No enable mode, interactive terminal, paging or legacy algorithm exceptions |
| SONiC / sonic | RESTCONF [OpenConfig interfaces](https://github.com/sonic-net/sonic-mgmt-framework/blob/master/CLI/actioner/sonic-cli-if.py) and [system hostname](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/OpenConfig_System.md) | Requires a distribution exposing these models over RESTCONF with HTTP Basic authentication. Model, serial, software release and VLAN membership are unavailable. gNMI-only distributions are unsupported |

HTTPS profiles use port 443. Ensure the management IP is in the certificate subject alternative names. For private PKI in Compose, mount the PEM bundle by placing it at trust/devices.pem and setting DEVICE_CA=/trust/devices.pem in .env. For classic IOS, provide a verified OpenSSH known_hosts file in trust/known_hosts. Validate keys independently before granting trust. For other deployments, mount read-only files and set DEVICE_CA and DEVICE_KNOWN_HOSTS to the worker paths. The older NX_CA setting remains the fallback CA bundle. Never commit trust files.

Use a dedicated least-privilege device account. Restrict worker egress to the correct management networks. Sample counts cover reported interfaces, including logical interfaces when returned by a vendor. The UI displays unavailable data and partial polls separately from successful polls. No profile sends configuration changes.
