# Replace a failed switch

Open the dead switch and choose **Replace**. Stratum moves its record to the new unit, puts the VLANs and port settings back from the last backup, and checks that every link the old switch had is up again. Administrators only.

![What Stratum will put back](replace-switch.png)

## Before you start

- **A backup of the old switch.** Set a schedule in [Config backups](config-backups.md) now; after a switch fails it is too late. Without a backup only the link check runs.
- **The new switch answers.** Give it a management address and a login by hand, and cable it. Stratum cannot reach a switch that has neither.
- **Port changes are on** in **Settings › Device writes** (they are by default).

## Steps

1. **Replace**: enter the new unit's address and login, or pick a switch that is already added at the site. The name, site, backups and issue history stay. The old unit's model and serial number are kept under **Operations › Offboarded switches**.
2. Wait for the new unit's first poll, up to two minutes.
3. Check the plan. Ports are matched by name, then by number (`GigabitEthernet1/0/5` and `TenGigabitEthernet1/0/5`). Choose a port for the ones without a match, or leave them out. **Configuration lines** shows what is about to be sent.
4. Start. Missing VLANs are created first, then each port is read, changed where it differs, read back, and restored if the switch did not take it. You can close the window; the device page shows where it stands and opens it again.
5. Move the cables. **Links** lists every link that is missing, slower than before or has a different neighbor, and updates with each poll.
6. **The rest of the configuration** lists what is still different from the old backup, for you to paste. It needs the same platform as before.
7. **Finish** closes the check.

![The link check](replace-switch-check.png)

## What is sent

| New switch | Ports and VLANs | Link check |
|---|---|---|
| Cisco IOS XE, IOS and NX-OS, Arista EOS, Aruba AOS-CX, Cisco Business 250 and 350 | Yes, also from another platform in this row | Yes |
| Every other switch | No. Description lines to paste where Stratum knows the syntax | Yes |

Per port: the settings of [Configure port](port-config.md#what-you-can-set) that the platform has. Never sent: addresses, routing, port-channel membership, users, passwords and everything outside ports and VLANs. A backup holds no passwords.

- **Ports Stratum may be reaching the switch through** (trunks to other switches, for example) are left alone until you tick the box, and are set last.
- A VLAN name with characters Stratum does not send, such as a space, is listed to set by hand.
- An IOS XE backup from before this release does not say which ports were edge ports or trunks in every case. Stratum fills in what the last poll of the old unit showed and says what to check. A new backup has it all.
- The restore pauses, and says why, when the switch stops answering or refuses the login. Start it again to carry on where it stopped.
- With [change approvals](approvals.md), the whole restore is one request. It starts by itself once approved.
- With [save to startup](save-config.md) off, save the configuration on the switch yourself.

## API

`GET /devices/{id}/replacement` (state, ports, links), `GET .../replacement/rest`, `POST .../replacement/start` (`map` old port to new port, `links` to include the ports Stratum may be reaching the switch through, `reason`), `POST .../replacement/pause`, `POST .../replacement/finish`. Code: `replacement.py`, `replacement.js`, migration 126, `test_replacement.py`.

Tested with simulated switches only.
