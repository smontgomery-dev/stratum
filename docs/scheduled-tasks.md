# Scheduled restarts and software updates

A device page has **Schedule** for administrators. It opens a dialog with two tabs:

- **Restart** restarts the device at a time you choose, in the site's own time zone.
- **Software update** appears on Cisco Catalyst 9000 switches. It updates the switch to an IOS XE image you upload. Stratum copies the image to the switch ahead of time, so the maintenance window only activates it.

Every task, upcoming or finished, is listed on **Operations › Scheduled tasks**. That page also holds the uploaded software images.

![Scheduling a restart](scheduled-restart.png)

## Turn it on

Both are device writes, so they are off by default. A platform administrator turns them on in **Settings › Device writes**, with **Scheduled restarts** and **Scheduled software updates**. The change is recorded in the audit log. If a write is turned off, scheduled tasks of that kind do not start, and they show as missed.

## Site time and the device clock

Each site has a time zone (an IANA name such as `America/Chicago`), which you set in the dialog the first time. Times you enter are the site's wall-clock time. Stratum handles daylight saving: it refuses a time that is skipped when clocks go forward, and a time that happens twice when clocks go back. Pick a time outside that hour.

Before you can schedule anything, Stratum checks the device clock on the next poll:

- The clock must be within 2 minutes of Stratum's clock.
- If NTP is configured, it must be synchronized. A device with no NTP is allowed when its clock is right.
- The check reads the device's own time (IOS XE RESTCONF `current-time` and NTP associations, the HTTP `Date` header elsewhere). At Stratum Sensor sites, the server's time travels with the job, so a Stratum Sensor host with a wrong clock is not blamed on the switch.

If the clock is off, the dialog says by how much and does not let you schedule. Stratum checks the clock again right before it acts. If the clock is off at that point, it does nothing and marks the task as failed, with the reason.

## Restarts

1. Choose a date, time and reason. **Save the running configuration first** is on by default.
2. At that time, the poller (the Stratum server, through the Stratum Sensor at Stratum Sensor sites) checks the clock again, saves the configuration and sends one fixed restart call.
3. The device goes quiet and then answers again. Where the device reports uptime, Stratum uses it to confirm the restart: **Restarted and back online**, or **failed** if the uptime shows the device never restarted.

A restart is sent only within 15 minutes after its time. If the device can't be reached by then, the restart shows as **missed** and is never sent later. A device that has not answered within 45 minutes after the restart is flagged **not back**.

| Platform | Call |
|---|---|
| Catalyst IOS XE | RESTCONF RPC `Cisco-IOS-XE-rpc:reload` |
| Cisco NX-OS | NX-API `terminal dont-ask ; reload` |
| Arista EOS | eAPI `reload now` |
| HPE Aruba AOS-CX | REST `POST /boot` with the running image |
| Juniper Junos | REST RPC `request-reboot` |
| Catalyst IOS, AOS-S, Dell OS10, SONiC, ArubaOS 8 | Not sent. The dialog shows the command to run in the Remote console |
| UniFi | Use the UniFi restart wizard |

## Software updates (Catalyst 9000)

![A software update staged and waiting for its window](scheduled-update.png)

The update follows the Cisco install workflow, in four steps:

1. **Stage, as soon as you schedule.** Stratum copies the image to `flash:` over SCP, checks its MD5 on the switch (`verify /md5`), and runs `install add`. This step does not touch the running switch. It runs well ahead of the window, so a slow site link is not a problem. At Stratum Sensor sites, the server copies it through the site's Stratum Sensor, so the image crosses the site's internet link once per switch.
2. **Wait for the window.** The card shows **Ready** with the time.
3. **Activate at the scheduled time.** Stratum checks the clock again, checks that no other install is running and that the image is still on flash, saves the configuration, and runs `install activate` with the switch's **auto-abort timer**. The switch reloads.
4. **Commit.** Stratum polls every 30 seconds while the switch reloads. Once the switch answers twice on the new release, Stratum runs `install commit`.

If Stratum can't reach the switch after the reload, for example because the upgrade broke the uplink or the path to Stratum, nothing gets committed. The switch then rolls itself back to the old release when the auto-abort timer runs out (60 minutes by default, 30 to 240 minutes). No help from Stratum is needed for that. If the switch comes back on the old release, the task shows **Rolled back**.

To upgrade several switches of a site together, use a [site rollout](firmware-rollouts.md).

### Images

Upload images on the Software update tab or on the Scheduled tasks page. Keep Cisco's original file name: `cat9k_lite_iosxe.<release>.SPA.bin` for the Catalyst 9200, or `cat9k_iosxe.<release>.SPA.bin` for the 9300, 9350, 9400, 9500 and 9600. Uploads go in 16 MB pieces and resume after an interruption, which also keeps them under proxy and Cloudflare Tunnel size limits. Stratum computes MD5, SHA-256 and SHA-512. If you paste Cisco's published MD5 or SHA-512, Stratum refuses a file that does not match. Images are kept on the Stratum server (`/state/software`) for the whole organization. An image a task still needs can't be deleted.

### What the switch needs

- **Install mode.** The switch must boot `flash:packages.conf`. Switches in bundle mode are refused, with that reason.
- **Privilege 15** for the account Stratum polls with (RESTCONF and SSH).
- **SCP server on:** `ip scp server enable`.
- **A confirmed SSH host key**, from the device's Terminal setup or the Routing page. The copy uses the pinned key only.
- **Free flash:** about 1.2 times the image size plus 100 MB, plus the image itself if it isn't on flash yet. If space is short, the task says how much is free and how much is needed. Clean up with `install remove inactive`.
- No restart scheduled on the same switch, and an image for a different release than the one running.

![Scheduled tasks page](scheduled-tasks.png)

## Limits

- Software updates cover Catalyst 9000 switches, whether the server or a Stratum Sensor polls them. Catalyst 9800 controllers, classic IOS and other vendors are not covered yet. Stacks have not been tried yet.
- Each switch can have one restart or one update open at a time.
- With two Stratum servers (HA), images are kept in `/state/software` on the node where they were uploaded. Share `/state` between the nodes, or upload on the node that runs the worker.
- Tested against simulated switch replies, a simulated Stratum Sensor, and in headless Chrome. Not yet run on real hardware (see [compatibility-matrix.md](compatibility-matrix.md)).
