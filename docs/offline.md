# Marking devices as offline

For a device that is switched off on purpose: in storage, out of season, waiting for power. An administrator opens the device, chooses **Mark offline** and can add a reason. Stratum then ignores it until someone chooses **Back in use**.

| | Maintenance window | Mark offline | Offboard |
|---|---|---|---|
| For | Planned work | Equipment that is off for now | Equipment that is gone |
| Ends | By itself | When someone turns it back on | Never |
| Polled | Yes | No | Removed |
| Issues | Raised | None | Removed |
| Alerts | Held until the end | None | None |

## What it does

- No polls, from the server or a Stratum Relay. A poll that is running is dropped.
- Its open issues are closed. Polls, syslog and traps raise no new ones.
- No alerts. Whoever was already told that it is down gets one last message, "marked offline in Stratum, not watched", which also ends a PagerDuty incident.
- It is left out of health counts ("Devices up"), site and organization status, recommendations, capacity forecasts, cable findings, internet links and automations.
- It stays in the device list as **Marked offline**, with who did it, when, why and its last readings. History, configuration backups and the stored sign-in are kept. CVEs, firmware and lifecycle dates still list it, because the equipment still exists.
- Nothing is changed on the device itself.

**Back in use** starts it like a new device: the next poll is not compared with the old readings, so what changed in between raises no issue. Replacing its hardware also puts it back in use.

A UniFi console, FortiGate or Meraki organization takes the devices read through it along, and brings them back. One of those devices can also be marked alone, whatever its console says about it.

It is refused while a Stratum ChangeGuard or vPC change or a software update runs on the device. A restart scheduled for a marked device is not sent.

## For developers

`POST /devices/{id}/offline` with `{"offline": true, "note": ""}`, administrators of the device's site. Code: `offline.py`; tests: `test_offline.py`. Migration 142 adds `offline_at`, `offline_by` and `offline_note` to `devices`. The stored sample gets `"status": "ignored"`, so code that judges a device by its last sample sees neither an answer nor a failure. Queries that count or judge devices filter on `offline_at IS NULL`; in the browser, use `inUse(d)`.
