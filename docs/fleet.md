# Docker fleet deployment

For a **new single-host installation** with a local checkout of the private repository, use Docker Compose v2.40 or later. Run this line in the checkout on the host. Replace the DNS name and management ranges with your own.

```sh
CONNECTOR_HOST=stratum.mydomain.com MANAGEMENT_CIDRS=10.40.0.0/16 docker compose -f compose.fleet.yaml --profile connectors up -d --build --wait
```

Use a clean checkout without another installation's .env. Keep these two environment settings for later commands. For convenience, save them in the checkout's private .env together with `COMPOSE_FILE=compose.fleet.yaml` and `COMPOSE_PROFILES=connectors`. With those four values saved, the start and update command is `docker compose up -d --build --wait`.

Before the first start and before each upgrade, run `./stratumctl doctor` with the same settings. It fails on Compose older than 2.40, a missing CONNECTOR_HOST or MANAGEMENT_CIDRS, a port already in use, a world-readable .env, too little disk or memory, and warns when the Stratum Sensor name does not resolve or the clock is not synchronized. After saving .env, upgrade with `./stratumctl upgrade`. It backs up and verifies first and rolls back to the backup and the previous images if migrations or the health check fail.

For initial account setup without saving .env, use `docker exec -it stratum-fleet-api-1 python db.py admin admin` with the default project name.

The stack generates its database password and vault key on first boot. It publishes the Stratum Sensor hub on TCP 443 and binds the administration UI to 127.0.0.1:8000. PostgreSQL stays on the internal network. Create the first administrator interactively with `docker compose exec api python db.py admin admin` after saving the settings above. Use an SSH tunnel or HTTPS proxy for the UI on a separate listener. Under Sites, set the site's management ranges and issue an outbound Stratum Sensor installation code. Only the Stratum Sensor initiates the site link. Device writes remain off.

The direct hub owns port 443. For Cloudflare Tunnel or an existing installation, keep the existing deployment and volumes. Upgrade the application and Stratum Sensors together. The standard Compose file accepts the same polling settings below. Use PostgreSQL for this scale. Migrate SQLite separately using the documented database migration procedure. The new preset starts an independent database and does not transfer inventory.

## Sizing and operations

- The initial target is 120 locations with 25 switches each. At a two-minute interval, aim for at least 25 completed observations per second across the fleet. A poll's next due time starts at completion. Slow switches and site outages extend the actual interval.
- The hub polls the devices of a site itself, over the relay link of that site's Stratum Sensor, up to three at a time per Stratum Sensor. Set `STRATUM_SITE_POLLS` from 1 to 4 centrally. Every request of a poll crosses the site's internet link, so a site far away takes longer per device than it did when the Stratum Sensor polled on the spot. The hub now also does the HTTPS and SSH work of all sites: give it more CPU than before and measure it in the pilot. A Stratum Sensor from before the relay gets no polls until it has updated. Only verified leases may update the owning tenant's devices.
- `STRATUM_POLL_CONCURRENCY=12` controls direct polling only. PostgreSQL allows up to 64 slots per worker, SQLite up to four. Keep one worker for scheduled alerts and reviews. Increasing this value cannot fix a disconnected remote site. `INTERVAL=120` sets the poll delay in seconds, minimum 30.
- Run `docker compose exec -T worker python poll.py --capacity` with the saved settings. The output counts remote sites, disconnected sites, independently polled devices, active polls and queued devices across the installation. Oldest overdue time excludes new devices with no scheduled timestamp. Check disconnected sites first. A growing queue and delays above one interval across multiple sweeps indicate insufficient capacity.
- Pilot a few representative sites first. Measure CPU, memory, disk latency and database growth before adding the rest. At 3,000 devices a full seven days of two-minute samples is about 15.1 million rows. Check actual storage with `docker compose exec db psql -U stratum -c "SELECT pg_size_pretty(pg_total_relation_size('samples'))"`. Budget separately for indexes, backups, logs, client observations, free space and PostgreSQL maintenance.
- Trends over months and years are kept apart from the full poll results, see [history.md](history.md); keep the full results short.
- Full poll results are kept for `STRATUM_SAMPLE_DAYS` days (default 7, 1 to 400), unless Settings › History sets another time. Set it on the API, hub and worker containers. Each poll trims the device's newest expired hour. The worker removes the rest every five minutes, oldest first, in batches of ten minutes of history (about 15,000 rows at 3,000 devices, roughly 20 ms each), so a shorter setting never locks or scans the whole table. Growth is about 2,160 rows per device per day. Synthetic 48-port reports took about 650 bytes per row with indexes on PostgreSQL, about 10 GB for seven days at 3,000 devices. Real port descriptions compress less, so budget 15 to 25 GB. Each day of retention adds about one seventh of that.
- Top-talker traffic (IOS XE 17.12 switches with learned addresses) stores up to one row per edge client per poll for 25 hours. 750 switches with 20 clients each reached 11.5 million rows and 5.2 GB. A full fleet with many edge clients can exceed poll history. Measure it during the pilot.
- After upgrading to migration 044 the worker copies each older sample's status into its own column, newest first. 8.6 million rows took about three minutes. The activity chart stays correct meanwhile, only slower. PostgreSQL vacuums the old row versions afterwards.
- Large inventories can use `GET /inventory/devices?limit=100&cursor=…&q=&site=&platform=&status=&sort=name|site|platform|address`. It returns one page of device summaries (counts, no port lists), the filtered `total` and `next_cursor`, with the same organization and site scope as `/inventory`. `/audit` accepts `limit` and `before`, `/wired` accepts `limit` and `after`. Existing calls are unchanged. The console still loads the full inventory because its pages share the port data.
- For a dashboard-heavy installation consider `jit=off` in PostgreSQL. Just-in-time compilation added 0.4 to 0.5 seconds to each large aggregate during profiling without making it faster.
- Back up the database and the data and credentials volumes together. Protect all three. The data volume holds the vault key and Stratum Sensor identity. The credentials volume holds the database password. `./stratumctl backup` saves all of them consistently in one folder under ./backups, and `./stratumctl backup schedule on --keep 14` repeats it daily with retention. Run `./stratumctl backup verify` after the first backup and after upgrades: it restores into a throwaway PostgreSQL on an internal network and checks migrations, row counts and the key. Budget backup space at roughly the database size per kept backup, and copy backups off the host. Keep volumes across upgrades. Losing a key cannot be fixed by generating a replacement. This is a single Docker host with one database and one hub. Host failover requires a separate deployment plan.

## Repeatable load check

On a development machine with the test dependencies and pgserver installed, run `STRATUM_TEST_POSTGRES=1 STRATUM_FLEET_TEST=1 python -m pytest -q -s test_fleet.py`. The release-candidate workflow also boots the Docker stack, exercises a separate fixture database and recreates the containers on their original volumes. The burst test sends 3,000 synthetic 48-port reports through the polling step of the hub's relay worker and the persistence code in synchronized rounds of 120 sites. It verifies every device has a sample and no leases remain. This measures database and application throughput. TLS sessions, WAN delay, device API latency, full history, concurrent UI demand and syslog peaks require a representative sustained pilot.

For a sustained run add `STRATUM_FLEET_SUSTAINED=1` and select `test_fleet.py::test_fleet_sustained`. It seeds 160 sites with 25 switches each and a day of history, then sends three full sweeps of 4,000 48-port reports through the hub while two dashboard sessions request the inventory, activity, issues, overview, history and audit endpoints. `STRATUM_FLEET_SWEEPS` changes the number of sweeps. It prints reports per second and the median and 95th percentile of each endpoint.

## What the tests cover

The optional session exercise runs 120 separate outbound clients against a single loopback hub with mutual TLS and a temporary PostgreSQL database. Each simulated device takes two seconds to report. Run it on a development machine with `STRATUM_TEST_POSTGRES=1 STRATUM_FLEET_TLS_TEST=1 python -m pytest -q -s test_fleet.py::test_fleet_tls`. It checks that every site stays connected at completion and each device is observed exactly once.

Measurements from 2026-12-17 used separate test environments. These are sizing references for a first sweep with fresh databases.

| Exercise | Observed result |
| --- | --- |
| [Compose on a clean Linux runner](https://github.com/smontgomery-dev/stratum/actions/runs/50058998728) | 3,000 reports in 35.71 seconds, 84.0 reports per second. The 95th percentile exchange took 272 ms. All 3,000 records survived container recreation. |
| Windows loopback with 120 TLS connections | 3,000 reports in 43.16 seconds with a simulated two-second device delay. Each device reported once. |
| Sustained, 4,000 devices, two dashboard sessions, one process on four shared cores | 69 to 79 reports per second over three sweeps, 95th percentile exchange 253 ms. Paged device list p50 174 ms, 24-hour activity p50 510 ms, full inventory p50 1.05 s. |

The Docker run exercises the hub's database path without TLS. The loopback run exercises the complete Stratum Sensor channel without a physical WAN. A two-minute refresh target for 3,000 devices needs roughly 25 reports per second. Confirm real switch response times, load from backups and event intake, dashboard queries and storage growth during a staged rollout.
