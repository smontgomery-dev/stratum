# Firmware rollouts by site

A rollout upgrades the Catalyst 9000 switches of a site in waves. One pilot switch goes first. The next wave starts only when the switches before it are updated, have their links back and stayed healthy for a while. If anything goes wrong, the rollout pauses and waits for you.

Start one from **Firmware › New rollout**, or from a patching plan on **Security › CVEs** with **Upgrade these switches**.

![A paused rollout: one switch lost its uplink and went back](firmware-rollout.png)

## Turn it on

Rollouts use the same device write as single updates: **Settings › Device writes › Scheduled software updates**, off by default. Only administrators can plan, pause or roll back. What each switch needs (install mode, privilege 15, SCP server, a confirmed SSH host key, free flash) is listed in [scheduled-tasks.md](scheduled-tasks.md#what-the-switch-needs).

## Plan

1. **Release.** Pick an uploaded image, or upload one. The dialog shows how many switches it fits and how many CVEs it clears.
2. **Switches and waves.** Stratum suggests a pilot and waves: edge switches first, the switches that carry others last. Change any wave; a wave holds up to 8 switches. A switch that can't be upgraded yet is left out and shows why.
3. **Maintenance window.** The start is in site time. No new wave starts after the window ends.
4. **Watch each wave for** sets how long Stratum watches the updated switches before the next wave.
5. **Switch rolls back by itself after** is the auto-abort timer that runs on the switch.

**Back up each configuration first** is on by default.

When the organization requires [change approvals](approvals.md), **Schedule** sends the rollout to **Configuration › Approvals** instead. Nothing is scheduled and no image is copied until a second administrator approves it. Pausing, cancelling and rolling back never wait.

## What happens

1. The image is copied to every switch ahead of the window, checked and added. Nothing reloads.
2. Before each wave, Stratum checks that every switch in it answers, still runs the release you planned from and was polled in the last minutes. It stores which ports are up.
3. The switches of the wave activate the release and reload.
4. Once a switch is back on the new release, its links are compared with the stored list. Links to other switches, routers and access points must be up again. Of the other ports, up to two, or a fifth, may be down.
5. With the links back, the release is committed. If they stay down for 10 minutes, Stratum sends `install abort` and the switch reloads into its old release.
6. A switch Stratum can't reach at all goes back on its own when its auto-abort timer ends.

## When it pauses

A rollout pauses when a switch fails, goes back, stops answering or loses links after its update, and when the window ends. Later waves wait.

- **Resume now**, or **Resume in another maintenance window**. Switches that failed before their reload are tried again. The ones that failed after it stay as they are.
- **Try again** or **Leave out** on one switch.
- **Cancel rollout**. Updated switches keep the new release; one that is reloading finishes on its own.

## Roll back

**Roll back** on a paused, finished or cancelled rollout returns every updated switch to the release it ran before, in the same waves. It is a new install of the old release, so the image of that release must be uploaded. It starts as soon as the images are copied, without waiting for a window, and each switch reloads.

## Limits

- Catalyst 9000 switches in install mode only. Stacks have not been tried.
- One step runs at a time per Stratum Sensor. The Stratum server copies images and reloads switches in two separate lanes.
- A Stratum Sensor must be updated before it can send `install abort`. Until then, the switch's own timer brings it back.
- Tested against simulated switches only. Try it on a spare switch first.

`firmware_rollouts.py` holds the plan and the waves; `software_updates.py` runs the steps on each switch; `rollouts.js` is the screen. Data is in `firmware_rollouts` and `firmware_jobs` (migration 100).
