# Save running config to startup

A switch's device page has **Save to startup** for administrators. It copies the running configuration to the startup configuration, the same as `copy running-config startup-config` or `write memory`, so changes made in the Remote console or by hand survive a reload.

![Save to startup on a Catalyst device page](save-config.png)

## Turn it on

It is a device write, so it is off by default. A platform administrator turns it on in **Settings › Device writes › Save to startup**. The change applies at once, for every organization and site, and is recorded in the audit log. Installations that run ChangeGuard (`STRATUM_CHANGEGUARD=1`) already have device writes on, so the setting shows as on there. Until it is on, the button says where to turn it on.

![Settings › Device writes](save-config-settings.png)

## How it works

1. An administrator chooses **Save to startup**. Stratum queues one save and polls the switch now.
2. Whoever polls the switch sends the save on that poll, right after the switch answers: the Stratum server for switches it polls itself, or the Stratum Sensor for switches at a Stratum Sensor site. It sends one fixed save call with the switch's stored login. Nothing else is sent and no configuration text is involved.
3. The page shows **Saved to startup** with the time and who asked, or **Save to startup failed** with the reason. Every request and outcome is in the audit log.

A save that no poll picks up within 15 minutes expires and is never sent later. If the poll itself fails, nothing is sent and the page says the switch could not be reached.

A Stratum Sensor reports only an outcome code (saved, refused, not confirmed, unreachable). The server writes the sentence you see, so no switch or Stratum Sensor text is stored. Stratum Sensors update themselves to the server's version; until one has, a save at its site fails with "The Stratum Sensor is too old to save" and nothing is sent.

The login Stratum polls with needs write access for this one call. Read-only accounts get a clear "refused" message that names the access needed.

## What each platform sends

| Platform | Call | Account needs |
|---|---|---|
| Cisco NX-OS | NX-API CLI `copy running-config startup-config` | network-admin |
| Arista EOS | eAPI `enable`, then `copy running-config startup-config` | privilege 15 or a role that allows copy |
| Catalyst IOS XE, Catalyst 9800 | RESTCONF `POST /restconf/operations/cisco-ia:save-config` | privilege 15 |
| Catalyst IOS | `write memory` over SSH (pinned host key) | privilege 15 |
| Cisco Business 250, 350 | `write memory` over SSH (confirmed key), answering its overwrite question | privilege 15 |
| HPE Aruba AOS-CX | REST `PUT /rest/v10.08/fullconfigs/startup-config?from=/rest/v10.08/fullconfigs/running-config` | administrators group and `https-server rest access-mode read-write` |
| HPE Aruba AOS-S | REST v7 `/cli` with `write memory` | manager account |
| Juniper Junos | Nothing: committed changes already persist | — |
| UniFi | Nothing: UniFi saves on its own | — |
| Dell OS10, SONiC, ArubaOS 8 | Not sent. The button shows the command to run in the Remote console (`write memory`, or `sudo config save -y` on SONiC) | — |

Calls follow the vendor references listed in `config_save.py`. They have been tested against simulated replies, not real hardware yet (see [compatibility-matrix.md](compatibility-matrix.md)).

## Limits

- UniFi switches and gateways read through a console don't show the button.
- Only one save per switch can be on its way at a time.
