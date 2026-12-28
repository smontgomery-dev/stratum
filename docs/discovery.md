# Stratum Discover: switch settings and deployment

Stratum discovers devices passively. It reads the LLDP and CDP neighbor tables and the MAC and ARP tables that switches already keep. It sends no probes, scans no subnets and never changes a switch on its own. This page covers what to turn on, how Stratum helps you prepare it, and how to roll it out.

## What Stratum needs from a switch

| Setting | Why | Needed on |
|---|---|---|
| LLDP on, transmit and receive | Links between switches, and unmanaged switches, APs and phones | Every switch and every inter-switch port |
| CDP (optional) | Older Cisco gear and Cisco IP phones that do not speak LLDP | Only where those devices exist |
| Management address in LLDP | Lets Stratum match a neighbor to an enrolled switch, or prefill its address when you add it | Every switch (on by default on Cisco) |
| Read access for the monitoring account | Lets the poller read neighbor, MAC and ARP tables | Every enrolled switch |

Neighbor tables are read from Catalyst IOS XE 17.12 today. Other platforms do not report their own tables to Stratum yet, but turning LLDP on them still matters: their IOS XE neighbors will report them, so links and unmanaged switches still appear.

## Prepare the settings in Stratum

1. Open **Devices → Stratum Discover**. The **Discovery readiness** section lists every switch that adds nothing to discovery and says why: no current report, a platform Stratum does not read yet, neighbor tables unavailable, or no neighbors reported.
2. Choose **Prepare settings** for a switch, or open any switch and choose **Configure → Neighbor discovery**. Pick LLDP, or LLDP and CDP, and apply it to the whole switch or a single interface.
3. Review the plan. It uses fixed commands only:
   - NX-OS 10.3: `feature lldp`, optionally `cdp enable`, and per interface `lldp transmit`, `lldp receive`, `cdp enable`.
   - IOS XE 17.12: `lldp run`, optionally `cdp run`, and per interface `lldp transmit`, `lldp receive`, `cdp enable`.
4. Copy the plan, or open the remote console. The console needs an explicit server-side `configure` grant ([setup](routing.md#enable-an-interactive-session)). **Type next line** enters one line at a time. Nothing is sent without that grant and an operator at the keyboard.
5. After the next poll, the switch leaves the readiness list and its neighbors appear on **Network diagram** and **Discovered**.

Guided plans cover NX-OS 10.3 and IOS XE 17.12, the releases the Configure editor supports. For other platforms, apply the vendor's equivalent (Arista EOS `lldp run`; Junos `set protocols lldp interface all`; Dell OS10 and SONiC run LLDP by default) through your normal change process. Check each command against the vendor configuration guide for your exact release before use. These plans have been checked in simulation only.

## Deployment recommendations

**Scope what advertises.** LLDP and CDP announce the switch name, model, software release, port and management address to whatever is plugged in. Leave them on for infrastructure ports and access ports where you want phones and APs mapped. Turn them off on ports facing the internet, carriers, customers, guest networks or any other untrusted segment (`no lldp transmit` and `no lldp receive`, plus `no cdp enable` on the interface).

**Prefer LLDP.** It is a standard and every supported vendor speaks it. Add CDP only where Cisco phones, older Cisco switches or power negotiation need it. Where both run on a port that negotiates PoE, follow Cisco's guidance for that platform.

**Use a read-only monitoring account.** The poller needs only to read neighbor, interface, MAC and ARP data. Keep it separate from any account in a console grant. Restrict it with device-side command authorization and AAA accounting.

**Roll out in stages.**
1. Lab or a single closet: enable LLDP on one IOS XE access switch and its uplink partner. Confirm both ends report the link (a solid line on the diagram, not dashed).
2. Core and distribution: enable on every inter-switch port. Dashed lines on the diagram show links only one end reports; fix those first.
3. Access layer: enable on access switches, then review **Discovered** for unmanaged switches hidden under desks or in closets.
4. Enroll or retire what you find. Items marked **Needs review** share a name with an enrolled device, advertise more than one address or appear at another site; confirm the identity before adding.

**Keep sites and networks tidy.** Discovery only matches neighbors at the same site and never across organizations. Give each site its management subnet so prefilled addresses fall inside the delegated range, and keep hostnames unique within an organization.

**Use a maintenance window for the first change on each platform.** Enabling LLDP is low risk, but a typo in global configuration is not. Keep an out-of-band path, save the running configuration only after you have checked the result, and record the change in your own change system. Stratum keeps an audit entry for console sessions, not keystrokes.

**Expect gaps.** Quiet hosts age out of MAC tables, some devices never advertise, and a stale or failing poll removes a switch's evidence until it recovers. The Discovered page and Trace MAC say where evidence ends rather than guessing.
