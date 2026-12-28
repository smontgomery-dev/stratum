# Safe undo

If a change cuts Stratum off from a switch, the switch puts its previous settings back by itself. Stratum sets the undo on the switch first, sends the change, checks that it still reaches the switch over a new connection, and only then calls the undo off. Nobody has to travel to the switch, and it also works when the site loses its internet link.

## Which switches it covers

| Switch | Port changes, bulk changes and bounces | Apply to switch (whole plans) | What holds the undo |
|---|---|---|---|
| Cisco IOS XE (Catalyst 9000 and others) | Yes, from release 17.6 | Yes | Embedded Event Manager applet with a countdown |
| Cisco IOS 15.0 and later | Yes | Yes | The same applet |
| Cisco Nexus (NX-OS) | Yes | Yes | A one-time job of the switch's scheduler |
| Arista EOS | Yes | Not offered | `commit timer` of a configuration session |
| HPE Aruba CX | Yes | Not offered | Automatic checkpoint. It puts the **whole** configuration back, so a change somebody else makes in those 3 minutes is undone too |
| Cisco Business 250/350 | No | Not offered | Nothing on the switch |
| FortiSwitch through its FortiGate | No | Not offered | Nothing on the switch |

On the last two, nothing puts the settings back when a change cuts the switch or its site off from Stratum. The Stratum Relay used to do that, but it no longer has the switch's password ([why](connectors.md#passwords-stay-on-the-server)). You then need another way in, and the page says so before you confirm. The same goes for a change to a [FortiGate](firewall-config.md) or through a [UniFi controller](unifi.md#changing-unifi-from-stratum): Stratum puts the old settings back as long as it still reaches the site, or reaches it again within a short time. Switches whose ports Stratum cannot configure (Junos, ArubaOS-Switch, Dell OS10, SONiC, UniFi, Meraki, SNMP) are not covered. Catalyst 9300 17.12 and Nexus 9000 10.3 wizards deployed with [Stratum ChangeGuard](changeguard.md) keep the timed rollback they had.

## Port changes

- **Trunks, uplinks and ports with a neighbouring switch or access point** always need the undo. If the switch cannot hold one, nothing is sent and Stratum offers **Apply without automatic undo**.
- **Other ports** use it when the switch can hold it, and are changed without it otherwise. The audit log records which (`undo_on_switch`).
- **A change that cuts nothing off**, such as a description, PoE or voice VLAN, sets no undo.

When contact is lost, the port shows that the switch is putting the settings back. The undo runs after about 3 minutes (up to 3½ on NX-OS). Stratum then reads the port again, for up to 20 minutes, and reports what it found: put back, changed after all, or still out of reach. Other changes to that switch wait until then, and so does Save to startup.

Change approvals, bulk changes and port quarantine use the same path.

## Apply to switch

**Apply all lines** first keeps a copy of the running configuration on the switch and sets a timer of at least 5 minutes, longer for long plans. After the last line it waits 8 seconds, checks that the switch still answers, calls the undo off, removes the copy and only then saves to startup.

- **Contact is lost:** the page says until when the switch puts its earlier configuration back. Nothing is saved.
- **The switch refuses a line:** the undo is called off. The lines before it stay, as before, and nothing is saved.
- **The switch cannot hold an undo:** no line of the plan is sent. You can choose **Apply without automatic undo**.

The copy is `flash:stratum-plan.cfg` on IOS and IOS XE and the checkpoint `STRATUM-PLAN` on NX-OS. It stays on the switch and is deleted afterwards. **Type next line** sets no undo.

## What the login needs

- **IOS and IOS XE:** privilege 15. With command authorization, the server must allow `event manager`, and for plans `copy`, `configure replace` and `delete`.
- **NX-OS:** network-admin. The scheduler may refuse accounts that exist only on a RADIUS or TACACS+ server; those get the "cannot hold an undo" answer. Stratum turns on `feature scheduler` for the change and off again when nothing else uses it.

## Limits

- **Not validated on hardware.** Tested against simulated switches (`test_safe_undo.py`, `test_port_config.py`, `tests/safe_undo.cjs`). Try each model once on a spare port: shut the port Stratum's own path uses in a lab and watch it come back. The least certain parts are the output of `show scheduler config` on NX-OS, `show event manager policy registered` on IOS, and the AOS-CX automatic checkpoint on 10.08.
- A restart of the switch while the undo is set loses the undo, but nothing was saved to startup by then, so the switch starts with its previous configuration.
- For plans, the check at the end uses the open console session. A change that only keeps out **new** logins, such as a wrong AAA setting, is not noticed. Port changes are checked over a new connection.
- After an undone plan on NX-OS, the finished scheduler job and the checkpoint stay until the next plan is applied. Remove them with `no scheduler schedule name STRATUM-PLAN`, `no scheduler job name STRATUM-PLAN` and `no checkpoint STRATUM-PLAN`.

Code: "Safe undo" in `drivers.py`, `site_jobs.in_contact`, `port_config.py`, `consoleUndo` in `switch.js`. No migration. A Stratum Relay older than this release changes ports the way it did before, without the undo.

Vendor references: [IOS event manager](https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/eem/command/eem-cr-book.pdf), [configure replace](https://www.cisco.com/en/US/docs/ios/fundamentals/command/reference/cf_c1.html), [NX-OS checkpoint and rollback](https://developer.cisco.com/docs/cisco-nexus-3000-and-9000-series-nx-api-rest-sdk-user-guide-and-api-reference/latest/configuring-checkpoints-and-rollback).
