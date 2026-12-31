# Alert channels and maintenance windows

**Configuration › Alerts** decides where alerts go and when they stay quiet. Email is set
up on the same page, see [email-alerts.md](email-alerts.md).

## Channels

Add as many as you need, then tick them in a notification rule. **Send test** sends one
message right away and shows why if it fails.

| Channel | What you need | What arrives |
|---|---|---|
| Microsoft Teams | A Workflows webhook address: channel menu › Workflows › the template that posts when a webhook request is received | An Adaptive Card with the message, organization, site and time |
| Slack | An incoming webhook address (`hooks.slack.com`) from an app in your workspace | A message with the same facts. A device name can never mention anyone |
| PagerDuty | The integration key of an **Events API V2** integration, and the region (US or EU) | An outage opens an incident and its recovery resolves it. A configuration change is a change event and pages nobody |
| Webhook | Any `https://` address | Signed JSON, see below |

Office 365 Stratum Relays in Teams were [retired in May 2026](https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/), so use a Workflows webhook.

Rules can also send to phones: tick **Phones (Stratum app)**, see [mobile-app.md](mobile-app.md).

- Organization administrators add channels for all sites or for one site. Site
  administrators add channels for their site, and can use the organization's in rules.
- Webhook addresses, keys and signing secrets are encrypted and never shown again. The
  page shows the host name, or the last four characters of a PagerDuty key.
- Removing a channel takes it out of every rule and drops what it had queued.
- The PagerDuty test opens an incident and resolves it at once, so it may notify whoever
  is on call.

PagerDuty severity is critical for a device or Stratum Relay that is down and warning for
ports, backups, baselines and expiring Stratum Relay certificates.

### Signed webhook

```json
{"id":"…","event":"alert","stamp":1797975000,"organization":"default","site":"Headquarters",
 "rule":"device","state":"down","severity":"critical","ref":"device/4f…","text":"core-sw-01 · down"}
```

`state` is `down`, `up` or `info`. `ref` is the same for an outage and its recovery.
`event` is `alert.test` for a test. The headers are `X-Stratum-Delivery` (use it to drop
duplicates), `X-Stratum-Timestamp` and `X-Stratum-Signature`: `sha256=` and the
HMAC-SHA256 of `<timestamp>.<body>` with the signing secret, which is shown once.

### Device down

**Device down for 5 minutes** sends its alert when a device has not answered for 5 minutes
without a break, and a second message as soon as it answers again. A device that comes
back sooner sends nothing, so one missed poll (`INTERVAL`, every 2 minutes by default) is
not an alert. The console still shows it as down at once. After a pause of Stratum itself,
such as an upgrade, the 5 minutes start again. The time is `DEVICE_DOWN_SECONDS` in
`alerts.py`. The other rules, automations and status webhooks do not wait for it.

### Delivery

A failed delivery is tried up to five times with growing pauses. A refusal that will not
change (a deleted webhook, a wrong key) is not repeated. The reason is on the channel and
in Delivery history. If the platform administrator keeps an approved destination list
(Automations › Settings), it applies to channels too, including PagerDuty
(`events.pagerduty.com`, `events.eu.pagerduty.com`). Loopback, link-local and metadata
addresses are refused.

Destinations in the worker's `STRATUM_ALERT_ROUTES` keep working. The rule dialog offers
them where a rule already uses them.

## Maintenance windows

For planned work with an end time. For a device that stays switched off, use [Mark offline](offline.md) on its page instead.

A window mutes every notification rule for whole sites or for chosen devices. It starts
now, once at a set time, weekly on chosen days, or monthly (for example the second
Tuesday). Times are in the time zone you pick and follow daylight saving. A one-time
window lasts up to 30 days and a repeating one up to 24 hours.

| What happens | What you get |
|---|---|
| Goes down and comes back during the window | Nothing |
| Goes down and is still down afterwards | The alert, once the window is over and it was down for 5 minutes |
| Was down before and recovers during the window | The recovery, once the window is over |
| A configuration changes during the window | Nothing |
| A configuration drifts from its baseline during the window | An alert afterwards, unless it was fixed by then |
| Backups fail during the window | An alert if they still fail afterwards |

Alerts resume one poll after the end (`INTERVAL` plus a minute, about 3 minutes by
default), so a switch that has only just come back does not raise a false alert. What was
muted is listed in Delivery history. **End now** stops the current period; a repeating
window runs again next time.

- Stratum Relay alerts are muted by a window for the site, not by one for single devices.
- Site administrators plan windows for their site. A window that covers several sites is
  changed by an organization administrator.
- Automation notifications and status webhooks (Settings › API access) are not muted.
- Polling, history and issues carry on as usual.

## API and data

`GET /alerts` returns `rules`, `events`, `channels` and `maintenance`. `POST
/alerts/channels`, `/alerts/channels/{id}/test` and `/remove`; `POST /alerts/maintenance`,
`/alerts/maintenance/{id}/end` and `/remove`. A rule names a channel as `ch:<id>`.
Migration 104: `alert_channels`, `maintenance_windows`, `maintenance_targets`, and `ref`,
`state` and `problem` on `alert_events`. Code: `alert_channels.py`, `maintenance.py`,
`alerts.py`, `alerts.js`.
