# External database and failover

Stratum keeps all of its data (settings, devices, history, logs, analytics and external feeds) in one PostgreSQL database. For production, that database is a Patroni cluster behind a FortiGate virtual server. Each Stratum server also keeps a small onboard copy, so monitoring continues if the whole database cluster is down.

```
 Stratum servers (1 to 5)                FortiGate                   Patroni cluster
 ┌──────────────┐                  virtual server :5432           ┌──────────────────┐
 │ api, worker  │── TLS 5432 ─────▶ first-alive, health ─────────▶│ pg-a  leader     │
 │ onboard copy │                   check GET :8008/primary ─────▶│ pg-b  replica    │
 └──────────────┘                   (200 only on the leader)      └──────────────────┘
```

- **Patroni** decides which node is the leader and promotes a replica when the leader fails.
- **The FortiGate** asks every node's Patroni REST API for `/primary` every few seconds. Only the leader answers 200, so the virtual server always forwards to the writable node and moves to the new leader within seconds of a promotion. The FortiGate never decides on its own which node may write.
- **Stratum** connects only to the virtual server, with TLS, TCP keepalives and `target_session_attrs=read-write`. A connection that lands on a replica is refused rather than used. After a failover, broken connections are dropped from the pool and the next request reconnects; a request caught mid-failover gets a 503 with Retry-After, and the console retries it.

## 1. Prepare the database cluster

Run one command on the Patroni leader, as root:

    sudo sh install-database.sh --vip pg.example.net --vip-ip 10.10.0.50 --app-networks 10.20.0.0/24

It checks that Patroni has exactly one leader and that this node is it, then creates the `stratum` role with a random password (SCRAM) and the `stratum` database owned by it, with `pg_monitor` so Stratum can show replication. Then it checks TLS, password hashing, synchronous replication, `pg_hba` and every node's `/primary` endpoint. It prints three things:

1. the `pg_hba` lines to add with `patronictl edit-config`;
2. the FortiGate commands for the health check and virtual server;
3. the settings to enter in Stratum, including the password, shown once.

Running it again changes nothing that is already right. `--reset-password` sets a new password. `--help` lists every option. The script creates no tables: Stratum builds and upgrades its own schema.

Requirements:

- **PostgreSQL 13 to 17.** Keep to 17 or earlier while you use the in-app updater, whose `pg_dump` is version 17.
- **TLS on every node, with a certificate that names the virtual server.** Stratum verifies the certificate against the address it connects to (`--vip`), and after a failover a different node answers. Put the virtual server's name (or IP) in the subject alternative names of every node's certificate.
- **Synchronous replication is recommended** (`synchronous_mode: true` in `patronictl edit-config`). With asynchronous replication a failover can lose the last seconds of writes, mostly history samples.
- **Patroni 3 or later** for the `/primary` endpoint name. Earlier versions call it `/master`; use that in `http-get`.

## 2. FortiGate

The script prints these commands with your addresses filled in:

    config firewall ldb-monitor
        edit "stratum-patroni-primary"
            set type http
            set port 8008
            set http-get "/primary"
            set http-match "primary"
            set interval 3
            set timeout 2
            set retry 2
        next
    end
    config firewall vip
        edit "stratum-postgres"
            set type server-load-balance
            set extip 10.10.0.50
            set extintf "port1"
            set server-type tcp
            set ldb-method first-alive
            set extport 5432
            set monitor "stratum-patroni-primary"
            config realservers
                edit 1
                    set ip 10.10.0.11
                    set port 5432
                next
                edit 2
                    set ip 10.10.0.12
                    set port 5432
                next
            end
        next
    end

- The health check must be the Patroni REST API, not a TCP check on 5432: a replica accepts connections too, but cannot write.
- `http-match "primary"` makes the check depend on the body as well as the answer: the leader's answer has `"role": "primary"`, a replica's does not. The install script confirms this on your nodes.
- If Patroni's REST API uses HTTPS (`restapi.certfile`), use `set type https`.
- Add a policy from the Stratum servers to the virtual server on TCP 5432, and allow the FortiGate to reach every node on TCP 8008.
- With `interval 3`, `timeout 2` and `retry 2`, the FortiGate moves within about 10 seconds of Patroni promoting the new leader. Patroni itself takes up to its `ttl` (30 seconds by default) to promote.

## 3. Connect Stratum

In **Settings › Database**, enter the virtual server address, database, user, password and CA certificate, then select **Test**. The test checks the connection, encryption, that the address reaches the leader, the PostgreSQL version, what the database holds and whether a replica is streaming. An empty database, or one that already holds this installation's data, can be used. A database holding another installation's data is refused.

**Prepare and switch** then moves Stratum onto the database while monitoring keeps running:

1. builds the schema with the normal numbered migrations;
2. copies every table, history included, in batches;
3. pauses polling and console changes for a few seconds, copies what changed meanwhile and compares row counts of every table;
4. switches to the new database (every Stratum server follows within seconds) and sends it the history collected during the copy.

If any step fails before the switch, nothing changes: Stratum stays on the database it had, and tables created on an empty target are dropped again. The progress of each step shows on the page. The connection settings are stored encrypted with the installation key (`state/database.json`); the password is never shown again or logged.

`./stratumctl move-database` does the same from the command line. A first install can also start straight on the external server: the installer asks ([install.md](install.md#where-the-data-lives)).

A single PostgreSQL server without Patroni or a FortiGate works the same way: enter its own address and skip steps 1 and 2.

## When the database cluster is down

Stratum copies its settings (sites, devices, users, credentials and the rest, but not history) to the onboard database every 5 minutes. The **Onboard copy** line in Settings › Database shows its age. **Refresh onboard copy** takes one now.

If the virtual server stays unreachable for 45 seconds (`STRATUM_FALLBACK_AFTER`), Stratum switches to the onboard copy:

- Polling, syslog, alerts and the console keep working. New history is kept onboard.
- Changes in the console are paused (they would be lost on the way back). A banner says so.
- The event log records `database.fallback` (2003).

When the database has answered for 30 seconds, Stratum switches back (`database.restored`, 2004) and sends it everything collected onboard. Each batch is marked in `fallback_replays` in the same transaction as its rows, so an interrupted copy resumes without duplicates.

Failovers between Patroni nodes do not use the onboard copy: they are short enough that Stratum reconnects. A failover is recorded as `database.failover` (2000) with the old and new node, and the page lists the last ones. If the virtual server ever forwards to a replica, Stratum refuses to write, logs `database.read_only` (2005) and keeps retrying: check the FortiGate health check.

## Several Stratum servers

Up to five Stratum servers can share the database through the same virtual server. Only one of them may take over on its onboard copy, otherwise two servers would each collect their own history and change their own settings:

- set `STRATUM_FALLBACK=on` in `.env` on exactly one server, the one that runs polling;
- leave the others at the default. With `auto`, the onboard copy is off on a cluster node (`STRATUM_HA_NODE` set) and in fleet mode, and on for a single server.

## Settings

|Variable|Default|Meaning|
|---|---|---|
|`STRATUM_FALLBACK`|`auto`|`on`, `off` or `auto` (on for one server with a network database, off in a cluster)|
|`STRATUM_FALLBACK_URL`|`sqlite:////state/fallback.db`|Where the onboard copy lives|
|`STRATUM_FALLBACK_AFTER`|`45`|Seconds without the database before switching to the onboard copy|
|`STRATUM_RECOVER_AFTER`|`30`|Seconds the database must answer before switching back|
|`STRATUM_MIRROR_SECONDS`|`300`|How often the onboard copy is refreshed|
|`STRATUM_DATABASE_PLAINTEXT`|`0`|`1` allows a connection without TLS (lab only)|

## Events

Category `database`, IDs 2000–2010, are listed in [logging.md](logging.md). None of them contains the password or the full connection string.

## Tested

`test_database_failover.py` covers the connection options, pool reset on failover errors, the onboard copy choice, the connection form and the paused console. With `STRATUM_DB_LAB=1` it also runs PostgreSQL itself: a leader and a streaming replica behind a simulated virtual server that health-checks for the writable node, with a writer inserting history every 100 ms throughout.

- The leader is killed mid-run and the replica promoted. Writes resume, the failover is recorded, and every write confirmed before the failure is on the new leader.
- Both nodes are then down. Stratum switches to the onboard copy, keeps writing and pauses changes. When a node returns, Stratum switches back, the outage history arrives once with no duplicates, and running the replay again changes nothing.
- Moving a populated onboard installation to an empty server while history keeps arriving copies everything, with no duplicates, and keeps the installation's identity.
