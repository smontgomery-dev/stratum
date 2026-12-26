# Automations

Operations › Automations runs event-driven and scheduled workflows against Stratum's own monitoring data. Phase 1 ships read-only checks, incidents, reports, configuration backups and notifications. Nothing in an automation sends configuration to a device, and nothing runs a shell command or a user-supplied script.

## Using it

- **Overview** — enabled automations, successes and failures in the last 30 days, pending approvals, scheduled automations, estimated time saved, recent executions and open automation incidents, then the full table.
- **My automations** — the table filtered to the automations you own. Every row has Enable, Disable, Run now, Simulate, Edit, Duplicate, View history and Archive. Filter by text, site, category, platform, status and owner.
- **Template library** — five working templates (below). Each opens in the builder, disabled, with its purpose, prerequisites, platforms, risk, approval and recovery behaviour shown first.
- **Execution history** — every run with its trigger, organization, site, kind, result and duration. A run opens a timeline: trigger event, conditions evaluated with the value each one saw, every step with its result, the message that was (or would be) sent, approval, rollback, retry of failed steps and cancel.
- **Scheduled jobs** — the next slot of every enabled scheduled automation per site, in the site's time zone. The same slots appear on Operations › Scheduled tasks.
- **Pending approvals** — empty in Phase 1, because no available action needs one.
- **Settings** — notification destinations for the organization, the organization stop, and for Global administrators the platform emergency stop, limits, approved webhook hosts and the SMTP server.

The builder lays a workflow out as connected blocks: **WHEN** (one trigger), **IF** (all or any of a list of conditions), **THEN**, **OTHERWISE**, **FINALLY** and, for triggers that clear, **ON RECOVERY**. Steps move up and down and each has a *Run* choice (always, only if still failing, only if recovered). The server's plain-English summary updates while you edit and is shown again before anything is enabled. New and duplicated automations start disabled; changing the sites or the trigger of an enabled automation disables it for review.

## Architecture

| Piece | File | Role |
|---|---|---|
| Catalog | `automation_catalog.py` | Every trigger, condition, operator, action and template, with parameters, risk and the reason anything is unavailable. The builder reads `GET /automations/catalog`; the server validates every saved key against it. |
| Engine | `automations.py` | Validation, CRUD with versions, detection, scheduling, the durable run queue, step execution, notification delivery and the API functions. |
| Worker | `poll.py` → `automations.worker()` | Runs beside the poller: detect events, plan schedules, claim and execute runs, deliver the outbox, prune. Detection and scheduling every 15 seconds; queued runs and deliveries as soon as they are due. |
| Page | `automations.js`, `automations.css` | Operations › Automations; `schedules.js` adds the slots to Scheduled tasks. |
| Data | `074.sql` | `automations`, `automation_versions`, `automation_state`, `automation_runs`, `automation_steps`, `automation_destinations`, `automation_outbox`, `automation_incidents`, `automation_locks`, `automation_settings`. |

**Durability.** A trigger inserts one `automation_runs` row keyed `(automation, event_key)`, so the same event never runs twice even with two workers. A worker claims a run with a lease (2 minutes, renewed while it runs) and checkpoints every step in `automation_steps`; a crashed worker's run is reclaimed when its lease expires and resumes at the first unfinished step. Failed steps retry with backoff up to their limit. Before each step the engine re-checks the emergency stops, the automation's status and the owner's authority. Notifications go through `automation_outbox` with an idempotent id per step, so a retry never sends twice.

**Detection.** Event triggers read the issues table (device down, link down, port flap, err-disabled, BGP and OSPF neighbours, hardware), `devices.latest` (CPU, memory, interface rates, uptime), backup jobs, config versions and Stratum Sensors. `automation_state` remembers each subject so a duration ("for at least 3 minutes"), hysteresis (separate recovery threshold), cooldowns and the recovery run work. Missing or stale data never satisfies a condition, and data from a disconnected Stratum Sensor never counts as an outage.

**Scheduling.** Daily, weekly, monthly, one-time and five-field cron schedules run in each site's IANA time zone (or one named zone). A time that a daylight-saving change skips runs right after the gap; a repeated time runs once. A slot missed by more than an hour (for example while the server was down) is recorded as skipped, not run late. Events older than 15 minutes when first seen are history, not triggers.

## Triggers, conditions and actions available in Phase 1

- **Triggers** — device offline, back online, rebooted, CPU and memory thresholds, hardware alarm, configuration changed, backup failed, interface down, flapping, err-disabled, utilization above a threshold, BGP or OSPF neighbour down, Stratum Sensor offline and restored, site outage, run manually, and the five schedule kinds. Triggers listed as *not yet available* in the builder name what they need (environmental sensors in Phase 3, inbound webhooks in Phase 5, and so on).
- **Conditions** — site, site tag, device, device type, vendor, platform, model, release, interface, description, VLAN, severity, device health, duration, occurrences, metric value, time of day, day of week and site outage in progress.
- **Actions** — email, Microsoft Teams and signed webhook notifications; open and resolve incidents; poll a device now; check the Stratum Sensor, the rest of the site, upstream devices from topology, interfaces, a metric trend and recent events; run and verify configuration backups; health report; wait and wait for recovery. Configuration changes, port shutdowns and similar write actions are listed as unavailable and cannot be saved.

## Templates

| # | Template | What it does |
|---|---|---|
| 01 | Device offline investigation | After 3 minutes unreachable: poll again, check the Stratum Sensor, the site and upstream devices, collect events, open one incident and notify. Resolves and notifies on recovery. Skips devices already part of a site outage. |
| 20 | Site outage correlation | When at least a set number and share of a site's devices are unreachable together, opens one critical site incident and attaches the device incidents to it, so per-device notifications can be suppressed. |
| 04 | High bandwidth utilization | Interface above 80 % for 10 minutes, cleared below 70 %: trend, interface details and a notification. |
| 09 | Nightly configuration backups | 01:30 site time: back up every device in scope (staggered), verify, report failures. |
| 18 | Daily network health report | 07:00 on weekdays: devices down, Stratum Sensors, backups, open issues and incidents per site. |

## Security model

- **Tenancy.** Every row carries its organization. Every query is scoped to the caller's organization and visible sites; another organization's automation, run, destination or incident is answered as not found. Destinations are chosen only from the automation's own organization.
- **Who can do what.** Global administrators and organization administrators manage every automation in their organization; site administrators manage automations whose sites are all theirs; read-only and monitor roles see automations and sanitized runs (no device lists, step lines or message previews). Destinations, the organization stop and delivery logs need an organization administrator; platform settings need a Global administrator.
- **Execution identity.** An enabled automation runs as its owner (whoever enabled it last). No session token or JWT is stored. Before every run and step the owner's account and role are rebuilt from the database; if the owner was disabled, removed or lost the sites, the run stops as *blocked* and the automation is suspended until someone with access enables it again.
- **Secrets.** Teams and webhook URLs, email recipients, webhook signing secrets and the SMTP password are encrypted with the Stratum vault and never returned; only a host or address hint is shown. A webhook's signing secret is shown once at creation. Webhooks are signed with HMAC-SHA256 (`X-Stratum-Signature: sha256=…` over `timestamp.body`, with `X-Stratum-Timestamp` and `X-Stratum-Delivery`). Teams addresses must be on Microsoft's webhook hosts; Global administrators can restrict all destinations to an approved host list. Delivery refuses private and internal addresses.
- **Safety limits.** Platform emergency stop, organization stop, concurrent runs per organization, event runs per site and per automation per hour, cooldowns, per-device locks and a 30-step limit per section. Suspended and archived organizations do not run.
- **Audit and logs.** Create, update, enable, disable, archive, run, cancel, retry, destination and settings changes are in the audit log. Events 1510–1513 (`alert.automation.*`) go to the System log and log destinations.

## Deployment

No new service or setting. The worker runs inside the existing poller; migration 074 runs at start-up. Email needs the SMTP server in Automations › Settings (Global administrators). Teams needs a *Post to a channel when a webhook request is received* workflow (or a classic incoming webhook) in the target channel. Outbound HTTPS from the poller to those hosts is required.

## Limitations

- No device configuration actions, approvals, change windows or rollbacks yet; the Pending approvals tab stays empty.
- Time saved is an estimate from fixed per-step minutes, not a measurement.
- Simulation evaluates conditions against current data for the first matching subject (or the first device in scope) and sends nothing; it does not replay past events.
- Detection runs every 15 seconds, so a trigger fires within about one poll interval plus 15 seconds.
- Email uses one platform SMTP server; organizations cannot bring their own yet.
- Not yet run against real Teams, SMTP or webhook endpoints; delivery was tested against stubs.

## Tests

`test_automations.py` (24 tests, SQLite and PostgreSQL): catalog consistency; validation refusals; offline fires once, honours duration and cooldown and recovers; stale data never passes a condition; a crashed worker resumes from the checkpoint; simulation sends nothing; site outage opens one incident with suppressed children; utilization hysteresis; nightly backups and the health report; Teams, signed webhook and email delivery; tenant isolation and roles; owner revoked → blocked and suspended; emergency stop; disable cancels waiting runs; retry from the failed step; daylight-saving and cron schedules in America/Chicago; per-site time zones; cross-organization run access. `test_tenant_isolation.py` sweeps the new routes.

## Remaining work

Approvals and change windows for write actions (Phase 2), configuration actions through ChangeGuard with pre/post checks and rollback, environmental and wireless triggers (Phase 3), ticketing integrations, inbound webhooks (Phase 5), per-organization SMTP, and a run replay for simulation.
