# Docker fleet deployment

For a **new single-host installation** with a local checkout of the private repository, use Docker Compose v2.40 or later. Run this line in the checkout on the host. Replace the DNS name and management ranges with your own.

```sh
CONNECTOR_HOST=stratum.mydomain.com MANAGEMENT_CIDRS=10.40.0.0/16 docker compose -f compose.fleet.yaml --profile connectors up -d --build --wait
```

Use a clean checkout without another installation's .env. Keep these two environment settings for later commands. For convenience, save them in the checkout's private .env together with `COMPOSE_FILE=compose.fleet.yaml` and `COMPOSE_PROFILES=connectors`. With those four values saved, the start and update command is `docker compose up -d --build --wait`.

The stack generates its database password and vault key on first boot. It publishes the connector hub on TCP 443 and binds the administration UI to 127.0.0.1:8000. PostgreSQL stays on the internal network. Create the first administrator interactively with `docker compose exec api python db.py admin admin` after saving the settings above. Use an SSH tunnel or HTTPS proxy for the UI on a separate listener. Under Sites, set the site's management ranges and issue an outbound connector installation code. Only the connector initiates the site link. Device writes remain off.

The direct hub owns port 443. For Cloudflare Tunnel or an existing installation, keep the existing deployment and volumes. Upgrade the application and connectors together. The standard Compose file accepts the same polling settings below. Use PostgreSQL for this scale. Migrate SQLite separately using the documented database migration procedure. The new preset starts an independent database and does not transfer inventory.

## Sizing and operations

- The initial target is 120 locations with 25 switches each. At a two-minute interval, aim for at least 25 completed observations per second across the fleet. A poll's next due time starts at completion. Slow switches and site outages extend the actual interval.
- Each current connector can overlap up to three reads by default in the fleet preset. Set `STRATUM_SITE_POLLS` from 1 to 4 centrally. Earlier clients keep one slot. Each heartbeat can return one finished poll and claim one more. The connector keeps a single outbound session. Only verified leases may update the owning tenant's devices.
- `STRATUM_POLL_CONCURRENCY=12` controls direct polling only. PostgreSQL allows up to 64 slots per worker, SQLite up to four. Keep one worker for scheduled alerts and reviews. Increasing this value cannot fix a disconnected remote site. `INTERVAL=120` sets the poll delay in seconds, minimum 30.
- Run `docker compose exec -T worker python poll.py --capacity` with the saved settings. The output counts remote sites, disconnected sites, directly scheduled devices, active polls and queued devices across the installation. Oldest overdue time excludes new devices with no scheduled timestamp. Check disconnected sites first. A growing queue and delays above one interval across multiple sweeps indicate insufficient capacity.
- Pilot a few representative sites first. Measure CPU, memory, disk latency and database growth before adding the rest. At 3,000 devices a full seven days of two-minute samples is about 15.1 million rows. Check actual storage with `docker compose exec db psql -U stratum -c "SELECT pg_size_pretty(pg_total_relation_size('samples'))"`. Budget separately for indexes, backups, logs, client observations, free space and PostgreSQL maintenance.
- Back up the database and the data and credentials volumes together. Protect all three. The data volume holds the vault key and connector identity. The credentials volume holds the database password. Keep volumes across upgrades. Losing a key cannot be fixed by generating a replacement. This is a single Docker host with one database and one hub. Host failover requires a separate deployment plan.

## Repeatable load check

On a development machine with the test dependencies and pgserver installed, run `STRATUM_TEST_POSTGRES=1 STRATUM_FLEET_TEST=1 python -m pytest -q -s test_fleet.py`. The release-candidate workflow also boots the Docker stack, exercises a separate fixture database and recreates the containers on their original volumes. The burst test sends 3,000 synthetic 48-port reports through the hub exchange and persistence code in synchronized rounds of 120 sites. It verifies every device has a sample and no leases remain. This measures database and application throughput. TLS sessions, WAN delay, device API latency, full history, concurrent UI demand and syslog peaks require a representative sustained pilot.
