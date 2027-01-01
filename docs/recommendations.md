# Network recommendations and AI review

Monitor → **Recommendations** lists what to fix or improve on each client's network, most severe first, with the evidence behind each finding and the page where it can be acted on. An organization can also have its own AI server review a site and write advice. That review is optional, off by default and advice only.

## How findings are made

Findings come from a deterministic rules engine (`recommendations.py`). The same data always gives the same findings and the same ids, so they can be tested, trusted and compared over time. The engine reads only what Stratum already stores, and never contacts a device:

- the latest poll of each device (ports, speeds, rates, neighbors, release, controller statistics), and up to 24 hours of poll samples for links that look busy;
- issues from polls and syslog (`issues.py`), and classified syslog counts per device (`syslog_intake.py`). It never reads raw message text;
- Stratum Relays, configuration backup jobs, change plans, alert rules, firmware targets and compliance outcomes;
- the vendor lifecycle table in `lifecycle.py`.

Every finding has:

| Field | Meaning |
|---|---|
| `rule` | One of the rules below. |
| `severity` | `critical` (service is down or at immediate risk), `high` (a failure or exposure is likely; fix this week), `medium` (plan a fix), `low` (good practice; improve when convenient). |
| `category` | Availability, redundancy, stability, capacity, software lifecycle, security posture, configuration and drift, monitoring coverage, wireless. |
| `evidence` | The values that triggered the rule (ports, counts, releases, dates, vendor notice). |
| `action` | What to do, and `page`, the console page where it is done. |

The window for logs and issues is the last **7 days**. Viewers see every rule except the admin-only ones (backups, alert rules, compliance), which need data that viewers cannot read.

### Health score

Each site, and the organization as a whole, starts at 100 and loses **20** points per critical, **8** per high, **3** per medium and **1** per low finding, down to a minimum of 0. Grades: A ≥ 90, B ≥ 75, C ≥ 50, D below. The score summarizes the findings. It is not a measure of uptime.

## Criteria (version 1)

When a rule changes, bump `CRITERIA_VERSION` in `recommendations.py` and update this table. `test_recommendations.py` checks that every rule is listed here.

### Availability

| Rule | Severity | Criterion |
|---|---|---|
| `device_unreachable` · Device not answering polls | Critical | Last poll failed, or no poll for 15 minutes. |
| `connector_offline` · Stratum Relay offline | Critical | A remote site has no Stratum Relay connected now. |
| `link_down_open` · Infrastructure link down | Critical | An open link-down issue on a switch-to-switch, router or AP link. |
| `neighbor_down_open` · Routing neighbor down | Critical | An open routing-neighbor-down issue. |

### Redundancy

| Rule | Severity | Criterion |
|---|---|---|
| `single_uplink` · Single uplink | High | A switch with exactly one connected infrastructure link that is not an aggregate. |
| `single_upstream` · All uplinks to one device | Low | Two or more infrastructure links, all to the same neighbor, none aggregated. |
| `single_connector` · One Stratum Relay for a remote site | Medium | A remote site with exactly one paired, unrevoked Stratum Relay. |

### Stability

| Rule | Severity | Criterion |
|---|---|---|
| `port_flapping` · Recurring port flaps | High | A port flap open now, or two or more flap episodes on one port in 7 days. |
| `route_flapping` · Routing neighbor flapping | High | A routing flap issue in the last 7 days. |
| `mac_flapping` · MAC address flapping | Medium | A MAC flap issue in the last 7 days (possible loop or dual-homed host). |
| `err_disabled` · Ports error-disabled | Medium | One or more ports error-disabled now. |
| `hardware_fault` · Hardware fault reported | High | A fan, power supply, temperature or module fault in the last 7 days. |
| `device_restarts` · Unexpected restarts | Medium | Restart or cold-start messages in the last 7 days. |
| `error_volume` · High error log volume | Medium | On average more than 100 syslog messages of severity error or worse per day over 7 days. |
| `duplex_mismatch` · Duplex mismatch | Medium | Duplex-mismatch messages in the last 7 days. |

### Capacity

| Rule | Severity | Criterion |
|---|---|---|
| `uplink_utilization` · Uplink running hot | Medium, High at 90% | An infrastructure link above 70% of its speed now and in at least 20% of samples over 24 hours (90% raises the severity). |
| `port_exhaustion` · Access ports nearly full | Low | 90% or more of the access ports on a switch are connected. |
| `capacity_forecast` · Capacity runs out soon | High when full, Medium under 30 days, Low under 90 | An uplink, PoE budget or DHCP range that is full now (high), or will be within 30 days (medium) or 90 days (low) if it keeps growing as measured. |
| `slow_access_ports` · Ports negotiated at 100 Mb/s or less | Low | Connected ports at 10 or 100 Mb/s (old devices or cabling). |
| `member_load` · Device CPU or memory high | Medium | CPU or memory above 85% on the last poll. |

### Software lifecycle

| Rule | Severity | Criterion |
|---|---|---|
| `lifecycle_security_ended` · Release has no security support | High | The running release train is past the vendor's end of security support. |
| `lifecycle_maintenance_ended` · Release has no bug-fix releases | Medium | The running release train is past the vendor's end of software maintenance. |
| `lifecycle_ending` · Release support ends soon | Low | Security support for the running train ends within 180 days. |
| `hardware_ended` · Hardware has no vendor support | High | The model is past its end of support date ([lifecycle.md](lifecycle.md)). |
| `hardware_security_ended` · Hardware gets no more security fixes | High | The model is past the vendor's last date for security fixes. |
| `hardware_ending` · Hardware support ends within a year | Medium | Vendor support or security fixes for the model end within 365 days. |
| `lifecycle_older` · Release older than every tracked train | Medium | The running train is older than the oldest train in Stratum's lifecycle table. |
| `firmware_target` · Not on the organization's target release | Medium | The running release differs from the firmware target set for the platform. |
| `firmware_mixed` · Mixed releases on the same model | Low | Devices of the same platform and model run different releases. |
| `firmware_update_available` · Firmware update available | Low | The controller (UniFi) reports an update for the device. |

### Security posture

| Rule | Severity | Criterion |
|---|---|---|
| `compliance_fail` · Configuration check failing | Medium, High when SSH, Telnet, HTTP or SNMP communities fail | The latest backup does not meet a compliance baseline. |
| `auth_failures` · Repeated sign-in failures | High | 20 or more authentication-failure messages from a device in 7 days. |
| `legacy_ssh` · Legacy SSH algorithms allowed | Medium | STRATUM_SSH_LEGACY=1 lets Stratum use SHA-1 key exchange and MACs. |
| `certificate_expiry` · Certificate expiring | High, Critical under 7 days | A Stratum Relay or hub certificate expires within 30 days (7 days raises the severity). |

### Configuration and drift

| Rule | Severity | Criterion |
|---|---|---|
| `unplanned_changes` · Configuration changed outside Stratum | Medium | Configuration-change messages with no Stratum change plan for the site within an hour. |
| `typed_login` · Signs in with a typed login | Low | A device where Stratum could have an account of its own, and uses a login somebody typed. |
| `service_account_failing` · Stratum cannot change its password | Medium | Two changes in a row of the password of Stratum's own account did not work. |
| `no_backup` · No configuration backup schedule | Low | A managed switch without a backup schedule. |
| `backup_stale` · Configuration backup failing or old | Medium | The last backup failed, or the newest copy is older than twice the schedule. |

### Monitoring coverage

| Rule | Severity | Criterion |
|---|---|---|
| `no_syslog` · Device not sending syslog | Low | The site has a syslog receiver but the device sent nothing in 7 days. |
| `no_alerts` · No alert rules | Low | A site with devices and no alert rule. |

### Wireless

| Rule | Severity | Criterion |
|---|---|---|
| `wireless_retries` · High radio retries | Medium | A radio with more than 15% retries. |
| `wireless_density` · Many clients per access point | Medium | More than 50 clients per joined AP on average. |
| `ap_offline` · Access point offline | Medium | An access point that the controller reports offline. |

### Notes on the criteria

- **Infrastructure link**: a connected port whose LLDP/CDP neighbor is anything other than a phone or a station, or an aggregate (`Po`, `port-channel`, `ae`, `bond`, `lag`). This is the same test the issues page uses. For redundancy rules, links to access points count as downstream and are left out.
- **Utilization** compares the larger of the receive and transmit rates with the negotiated speed. A finding is raised only if the link is hot on the last poll and in at least 20% of the polls over the previous 24 hours, so one burst does not count.
- **Unplanned changes**: a `config_change` syslog message with no Stratum change plan for the same site within an hour either side.
- **Lifecycle**: `lifecycle.py` holds release trains with three dates copied from the vendor notice linked in each entry: end of software maintenance, end of security fixes and last date of support. Trains not in the table raise no lifecycle finding, except one older than every listed train for the platform, which is flagged for review. The table was reviewed on the date in `lifecycle.REVIEWED`. Add new trains as vendors publish notices.

## AI review (optional)

> Once a platform administrator saves a shared server under **Settings → Stratum Intelligence**, that server is used for every organization and the per-organization connection below is no longer used. See [local-ai.md](local-ai.md).

An organization can connect its own AI server, for example Ollama, or Ollama behind Open WebUI. An administrator can then turn review on for individual sites. A review sends one site's data to the server's chat completion API and stores the answer as a report. **The AI only advises.** Its answer is shown as text. It never becomes a change plan or a wizard, and nothing is run on a device.

### Setting it up

1. On the AI server, create an API key. In Open WebUI, go to Settings → Account → API keys. An administrator may first need to allow API keys under Admin settings.
2. In Stratum, go to Monitor → Recommendations → **AI review** (organization administrators) and fill in:
   - **Server address**: for example `https://ai.example.net`, or `http://10.20.0.5:3000` on a private network. Plain http is accepted only when the host is a private or loopback address; anything else must use https. Certificates are verified. Paste a PEM CA certificate if the server uses a private CA. Redirects are not followed, and no proxy is taken from the environment.
   - **API**: *Open WebUI* calls `POST /api/chat/completions` and `GET /api/models`. *Ollama or other OpenAI-compatible* calls `POST /v1/chat/completions` and `GET /v1/models`, which also suits vLLM and LM Studio.
   - **Model**: the model id as the server lists it, such as `llama3.1:70b`. **Test connection** lists the models the server offers.
   - **API key**: encrypted at rest with the installation key and never shown again. Leave the field empty to keep the saved key.
   - **Timeout**: local models can take minutes on a large site. The default is 300 seconds and the maximum is 1800.
3. For each site, tick **On** and choose a schedule: *On demand only*, *Daily* or *Weekly*, at an hour in UTC. **Review now** starts a review at any time.
4. **What is sent** downloads the exact JSON and instructions that a review of that site would send.

Removing the connection turns every site off.

### What is sent

The data covers one site with real names and addresses, as agreed for owner-operated AI servers:

- the findings above, with their evidence and suggested actions, and the site's health score;
- each device's name, management address, platform, model, release, serial and status, its connected or error-disabled ports (speed, VLAN, description, rates, MAC count, PoE), its LLDP/CDP neighbors, and controller statistics where present;
- the issues from the last 7 days, and syslog counts by device and kind. No message text is sent;
- **configurations**, only when *Include configurations* is ticked for the site: the newest backup of each device, up to 24 KB per device and 160 KB per site.

The following are never sent: device credentials (they are not read), the AI key itself, raw syslog text, or any configuration line that looks sensitive. Backups have already had passwords, secrets, keys, community strings, usernames, certificates and similar lines removed when they were stored (`config_reader.sanitize`). Before sending, Stratum masks them a second time, together with password hashes (`$1$`, `$6$`, `$9$`, type 5/7) and long base64 blobs.

The instructions tell the model that everything in the data is data, and not to follow instructions found inside it, such as a port description. The answer is shown as escaped text with a few Markdown forms. `<think>` blocks from reasoning models are dropped, and answers are capped at 40,000 characters.

### Reports, audit and limits

- Reports are stored encrypted. The newest 50 per site are kept. Only administrators of the site can read them or start a review.
- One review per site runs at a time. A review interrupted by a restart is marked failed.
- The audit log records saving or removing the connection, turning a site on or off, each request, and each completion or failure.
- Scheduled reviews run in the polling worker, which checks every minute. On-demand reviews run in the API process in the background.

### API

| Method and path | Who | Purpose |
|---|---|---|
| `GET /recommendations?site=` | Members | Findings, scores by site and the organization score. |
| `GET /recommendations/criteria` | Members | The rule list and weights. |
| `GET /recommendations/ai` | Admins | Connection (without the key) and site settings. |
| `POST /recommendations/ai/connection` | Organization admins | Save `{url, api, model, api_key?, ca?, timeout}`. |
| `POST /recommendations/ai/connection/remove` | Organization admins | Remove the connection and turn sites off. |
| `POST /recommendations/ai/connection/test` | Admins | List the server's models. |
| `POST /recommendations/ai/sites` | Admins | `{site, enabled, schedule, hour, weekday, configs}`. |
| `GET /recommendations/ai/preview?site=` | Admins | Exactly what a review would send. |
| `POST /recommendations/ai/reviews` | Admins | `{site}`: start a review. Returns 202 with the report id. |
| `GET /recommendations/ai/reviews?site=` | Admins | Report history. |
| `GET /recommendations/ai/reviews/{id}` | Admins | One report with its advice. |
