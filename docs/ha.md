# Stratum Continuity: high availability with Docker Compose

## Routed networks with two servers and a small witness

Choose **Settings → Stratum Continuity → Routed networks** in the platform organization. The wizard checks addresses and generates a downloadable checklist. Use three independent Linux Docker Engine hosts, Compose 2.40+, persistent local disks, synchronized clocks and trusted private routed links or a VPN. Keep the witness outside the failure domain of either server. No shared subnet, floating IP, BGP or VRRP is needed.

| Machine | Services | Example private address |
|---|---|---|
| A | Stratum, HAProxy, PostgreSQL with Patroni, etcd | 10.71.1.11 |
| B | Same as A, sized for the full workload | 10.71.2.12 |
| C | Small VM with one etcd vote, no SQL data or application key | 10.71.3.13 |

### Install the routed pair

1. Copy the same verified [stratum.run](install.md) to all three fresh hosts. Existing installations need a staged migration with their original database, vault key and Stratum Relay identity. Do not overwrite an existing .env or point an empty deployment at existing sites.
2. Run the generated command **once** on A. The installer prepares Docker and its dependencies on each host.

   ```sh
   sudo sh stratum.run --ha-init --nodes 10.71.1.11,10.71.2.12,10.71.3.13 --host hub.example.net --networks 10.40.0.0/16
   ```

3. Leave `/opt/stratum/ha-secrets/a` on A. Securely transfer `/opt/stratum/ha-secrets/b` to `/secure/b` on B and `c` to `/secure/c` on C. Include the hidden `.env` (mode 0600) and `cluster-ca.pem`. Back up the original bundles encrypted offline. The internal certificates last five years. Schedule a coordinated replacement before expiry. Do not share Compose config output.
4. Start C, then start A and B in parallel. Run one command per machine.

   ```sh
   sudo sh stratum.run --ha-bundle /secure/c                    # C
   sudo sh stratum.run --ha-bundle /opt/stratum/ha-secrets/a    # A
   sudo sh stratum.run --ha-bundle /secure/b                    # B
   ```

5. On A, run `cd /opt/stratum && sudo ./stratumctl admin`. Check **Settings → Cluster** for one active app, one standby and one streaming replica. Verify the witness with `docker compose ps` on C. Test both proxies and a site connection before changing production DNS.

### Two routed endpoints

- Publish **both A and B** as A records for the Stratum Relay hostname. Use the addresses reachable from the sites, with TCP 443 forwarded unchanged. Never publish C. Both proxies forward to whichever app holds the lease. The direct Stratum Relay tries additional resolved addresses on failed connection or transport handshakes. Certificate verification still checks the shared name and fails closed on an invalid certificate. Update existing Stratum Relays to pick up the retry behavior.
- Use a TLS frontend on each console path to private HTTP port 8080. Set the same `STRATUM_PUBLIC_URL` and trusted proxy settings on both application hosts. Use health-checked DNS or an existing redundant frontend for browsers. Probe `/health` on each path and withdraw failed endpoints. Two static records alone cannot guarantee automatic failover for every client. DNS caches and reconnect delays affect recovery.
- Restrict TCP 2379/2380 to A, B and C. Only A and B need TCP 5432, 8008, 8000, 8443 and 8090 between them, including access for their local containers. Restrict 8080 to the console frontend and monitoring. Keep internal services off public networks. Apply rules to Docker forwarding as well as the host firewall.

### Failure behavior

A majority of the three voters controls leadership. Losing C alone leaves both databases available. With A or B offline, the other server and C can elect a writer. [Patroni synchronous mode](https://patroni.readthedocs.io/en/latest/replication_modes.html) waits for the standby when healthy and allows a lone writer to continue after losing its peer. Writes made in this degraded interval have only one copy. Recover the missing member promptly and wait for synchronization before any other maintenance. Never promote a stale copy by hand.

Take and verify off-host backups from A or B. The single-host upgrade and restore commands are disabled. Rehearse restoration and upgrades in an isolated copy first. To test, disconnect one staging host, check the second console path and a fresh Stratum Relay session, then restore the missing host and confirm streaming. Repeat for each server separately. The automated exercise in `tests/routed.sh` uses separate routed Docker networks and a simulated outbound site.

## Optional shared subnet with three full database hosts

For **new installations** select **Settings → Stratum Continuity → Shared subnet** in the platform organization. The [single-edge preset](#fresh-installation) below remains available for application-only failover. Both workflows leave device writes off.

| Host | Services |
|---|---|
| A and B | Active/standby Stratum, HAProxy, Keepalived, PostgreSQL 17 with Patroni, etcd |
| C | PostgreSQL 17 with Patroni and etcd. Give it enough disk, memory and CPU to become the writer. |
| Floating IP | Stratum Relay TLS on 443 and private console HTTP on 8080, owned by one healthy proxy |

Use three independent, time-synchronized Linux Docker Engine hosts with Compose 2.40+, the same release, separate local persistent disks and a trusted private LAN. Reserve four distinct IPv4 addresses. A and B must support unicast VRRP (IP protocol 112), gratuitous ARP and address movement. Confirm the VRRP group ID is unused. Routed reachability to monitored devices is fine. A routed-only path between proxies or a cloud network with address anti-spoofing requires a provider-managed redundant frontend. Do not deploy this floating IP there.

### Install

1. Review the plan in Settings. The form validates the inputs only. It cannot test firewalls, check a free IP or execute Docker. Run its command **once** from the release checkout on a trusted machine with Docker. Example

   ```sh
   ./stratumctl ha-init --nodes 10.80.0.11,10.80.0.12,10.80.0.13 --vip 10.80.0.20/24 --host hub.example.net --networks 10.40.0.0/16 --vrid 51
   ```

2. Copy the two files `.env` and `cluster-ca.pem` from each `ha-secrets/a`, `b` or `c` to the corresponding **fresh** checkout using a secure channel. Check ownership and mode 0600 on each .env. Store all three original bundles encrypted offline. They contain per-host private keys and shared credentials. The generated CA signing key is discarded. Plan a coordinated certificate replacement before the five-year expiry. Never paste Compose config output or share the environment.
3. In separate terminals on all three, run `./stratumctl ha-start`. Start the other hosts while the first waits for quorum. Docker builds the local images. On A create the first administrator with `./stratumctl admin`. Verify the cluster before configuring DNS.
4. Forward a TLS-terminating private reverse proxy to the floating IP on 8080 for the console. Set the same HTTPS `STRATUM_PUBLIC_URL` and trusted proxy addresses on A and B before public access. Point the Stratum Relay DNS name to the floating address or its TCP forwarding rule. Preserve TLS passthrough for Stratum Relay port 443.

### Network boundaries

Enforce these rules on each host **before** starting Docker, including Docker-published ports. Do not expose management ports to the public. Only the floating address service needs host network administration capabilities.

| Traffic | Allowed source |
|---|---|
| TCP 2379, 2380 (mutual TLS), 5432 (TLS), 8008 (Patroni) | Only cluster members and local Stratum containers as needed. Keep Patroni on a trusted isolated management network. |
| TCP 8000, 8443, 8090 | Only the two proxies, including local checks |
| IP protocol 112 | Only A and B to each other |
| TCP 8080 / 443 | Trusted TLS frontend / Stratum Relays respectively |
| TCP 8405 | Loopback proxy readiness only |

### Recovery and maintenance

The database tier uses [Patroni strict synchronous replication](https://patroni.readthedocs.io/en/latest/replication_modes.html) with one synchronous copy and three [etcd voters](https://etcd.io/docs/v3.6/op-guide/clustering/). Each application tries the three TLS endpoints for a writable primary. The independent application lease still elects the active Stratum instance. Keepalived follows HAProxy readiness. A brief interruption is expected during elections and Stratum Relay reconnection. With fewer than two voters or no synchronous standby, prioritize recovery of the missing member. Never force a second writer.

- Check `docker compose ps` on each host and **Settings → Cluster** for one active app, a standby and two streaming replicas. Check the floating IP on exactly one of A or B with `ip -4 addr`. Test loss of each host **one at a time on staging**, including the database writer, and reconnect an outbound fixture. Restore each host and both streams before the next test. The isolated Docker rehearsal is in `tests/redundant.sh`.
- Use `./stratumctl backup` and `./stratumctl backup verify` on A or B and copy backups off-site. Replication cannot undo accidental data changes. The single-host upgrade and restore commands are blocked on this preset. Rehearse database restoration separately with the original vault key and Stratum Relay identity. Never copy an empty cluster over an existing install.
- For application maintenance, take both app services offline for incompatible schema changes. Leave the database and quorum up. Use one release on both hosts and test in staging first. Coordinate database and voter upgrades separately, maintaining a majority. Never remove volumes or regenerate credentials to recover a failed member. No automatic migration from an existing deployment is included.

## Existing two-application-host preset

This optional deployment runs one active application stack and one standby. Both hosts use the same PostgreSQL writer, vault key, Stratum Relay DNS name and Stratum release. No floating IP or shared filesystem is required. Monitoring stays on, device writes stay off. Keep Stratum ChangeGuard, the updater and unrelated standalone workers off this database.

## What must survive a host outage

Use an independent PostgreSQL writer and a TCP load balancer. If either is unavailable, the pair cannot provide service. For end-to-end redundancy use an independently managed HA PostgreSQL writer with split-brain protection and a redundant load balancer. Connect directly to PostgreSQL with TLS verification on untrusted networks.

The included **edge** preset runs PostgreSQL and HAProxy together on a third independent Linux machine. It tolerates losing either application host. The edge remains a single point of failure. This preset requires a trusted private network or encrypted private VPN between all three hosts. Console and PostgreSQL traffic inside the preset use the private network. Do not expose those ports to the internet. Only site connections to TCP 443 are published externally. Host firewalls must limit access to the published ports, including Docker forwarding rules.

## Fresh installation

Use the same private checkout on all hosts, Docker Compose v2.40 or later and no previous .env. Pick two private application addresses and one independent edge address. On one trusted machine run this once with your own values, or without options to be asked for each.

```sh
./stratumctl ha-setup --edge 10.80.0.10 --node-a 10.80.0.11 --node-b 10.80.0.12 --host stratum.mydomain.com --networks 10.40.0.0/16
```

It checks that the three addresses are private and distinct, the host is a DNS name and the networks are valid CIDRs, calls `ha_setup.py` (with Python 3, or in a container when Python is missing) and prints the copy, DNS, firewall and start steps for each host. It never prints keys or passwords. Run `./stratumctl doctor` on each host after copying its file: on a node it also checks STRATUM_HA_NODE, that DATABASE_URL is the shared PostgreSQL and reachable, that STRATUM_KEY is set and that HA_BIND is an address of that host.

Protect and back up the generated ha-secrets directory. Securely copy **only** each machine's file (edge.env, node-a.env or node-b.env) into its checkout as `.env` with mode 0600. Never commit or paste these files into chat. The edge receives no vault key. Keep the same credentials for upgrades. The generator refuses to overwrite existing files.

Start the edge first, then run the same command on both application machines.

```sh
docker compose up -d --build --wait
```

1. Point the shared Stratum Relay hostname at the edge. Allow sites to reach edge TCP 443. Allow the two app hosts to reach edge TCP 5432. Allow only the edge to reach application TCP 8000, 8443 and 8090. Both app hosts need matching routes, management access and trust files.
2. On either application host create an administrator once with `docker compose exec node python db.py admin admin`. The login is stored in the shared database.
3. Use `ssh -L 8000:127.0.0.1:8000 user@10.80.0.10` and open http://127.0.0.1:8000. For a team, put an HTTPS proxy in front of the edge's loopback console on a separate address, set STRATUM_PUBLIC_URL on both nodes and configure trusted proxies for your topology. The shared Stratum Relay listener owns port 443 on the edge. TCP pass-through preserves mutual TLS.
4. Enroll sites from the console with the shared Stratum Relay address. Both hosts must use the same name. Site agents connect outbound and retry after loss of the connection. An open SSH console or in-progress request can drop on failover. Check the action's outcome before retrying.

## Existing installation

A fresh deployment cannot see the database or identity volumes on your existing Docker host. Do not point a new empty installation at existing Stratum Relays. Before migrating, back up PostgreSQL, the original vault key and state, and verify a restore separately. Drain outstanding changes. Stop the old services and restore the database to the independent writer. Use the original STRATUM_KEY and CONNECTOR_HOST on both nodes and set DATABASE_URL to the same restored database. Do not run two independent writable copies.

For the fleet preset with its built-in CA, copy the stopped data volume securely to a private staging directory on the first host, readable by UID 10001. It must contain key, connector-pki and connector-release including signing.key. Before starting either node, import once from that directory.

```sh
docker compose run --rm -v /absolute/path/to/staged-state:/original:ro node python ha.py --import-identity
```

A missing key, partial identity or different installation key stops import. Retain a protected backup and secure the staging copy. Operator-supplied certificates, Cloudflare Tunnel mode and live conversion from SQLite are outside this preset. Keep your current installation until those migrations have been rehearsed. Back up the shared PostgreSQL database and vault key together after import.

## Operation and recovery

Each node exposes `/live` and `/ready` on private port 8090. Both should answer /live with HTTP 200. A standby periodically decrypts the stored identity and checks its configured Stratum Relay hostname. If /live returns 503, check the PostgreSQL connection, vault key and Stratum Relay hostname before relying on that standby. Only the active stack returns HTTP 200 for /ready. Inspect either host locally with `docker compose exec node python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8090/live').read().decode())"`. For an existing load balancer check /ready every second on 8090 and forward to 8000 for HTTP and 8443 for raw TLS. Close sessions to a failed backend.

PostgreSQL time governs the 15-second lease. The supervisor checks it every two seconds. It drains or stops the local API, worker and hub on failure. A promotion changes the transaction token, waits for old database transactions to drain and restores the encrypted Stratum Relay CA, server certificate and signing key to memory-backed storage. The worker and hub are ready only after startup probes. Expect a short interruption for lease expiry, service startup and Stratum Relay retries. A returning host stays on standby while the new leader is healthy. A demoted process waits 20 seconds before campaigning again to avoid repeated takeover by a failing host. The lease does not guarantee exactly-once delivery of external notifications.

Back up from node A with `./stratumctl backup schedule on` and check the result with `./stratumctl backup verify`. The backup holds the shared database, which includes the encrypted Stratum Relay identity, and the key. Restore only with both nodes stopped, on node A with `./stratumctl restore NAME`, then start node B.

For a schema upgrade, stop node B (`docker compose stop node`), run `./stratumctl upgrade` on A, then run it on B using the same release. When the shared schema is already newer, B checks the candidate against it before startup. If the check or startup fails, leave B stopped and retry with A's release. Never restore the shared database to repair just B.

PostgreSQL restores lock the lease table and refuse replacement while a node holds the lease. Stop **both** nodes, allow up to 15 seconds for a stale lease to expire and confirm the backup name before retrying. The guard also applies to automatic rollback. For a multi-host database, the backup tools use the host order, ports and `target_session_attrs=read-write` from the application URL. Mount any referenced TLS files in both services.

Exercise failover on a staging pair by stopping the active node with `docker compose stop node`. Check /ready on the other node, sign in through the edge, confirm inventory and Stratum Relay recovery, then restart the stopped node with `docker compose up -d --wait`. Test recovery before onboarding sites. Take both hosts offline for schema upgrades unless compatibility is verified, as described above. Apply one release to both nodes. Keep the fleet's polling settings in sync and check storage and backlog as described in [fleet sizing](fleet.md).

## Network partitions and split-brain protection

Only the holder of the PostgreSQL lease may write. Every database transaction an active process opens first checks, in database time, that its own token still holds an unexpired lease, so a host that was cut off cannot write after another host takes over, even when the partition heals. A takeover also waits for the old host's open transactions to drain. On the active host each renewal must answer within four seconds or the host stands down at once, and /ready stops answering 200 eight seconds after the last good renewal. Both happen well before the 15-second lease can expire for the standby, so the load balancer never has two ready backends. The supervisor refuses a database that reports itself as a read-only replica.

A partition between the active host and the load balancer, while that host still reaches PostgreSQL, is not detected: the host keeps the lease and the edge has no ready backend. Watch the Cluster page and the `cluster.*` events for that case and stop the node (`docker compose stop node`) to hand over.

## Cluster health and alerts

Platform administrators see **Settings → Cluster**: the active and standby nodes with their last heartbeat, release, load, memory and disk; database role, size, connections, longest transaction and streaming replicas; the polling backlog and disconnected sites; and recent role changes. `GET /system/cluster` returns the same data. Each node writes a heartbeat every two seconds; a node silent for 15 seconds is shown as such.

Failover, demotion, an unavailable standby, replication problems and degraded service are written as events 1900–1905 (`cluster.*`) to the System log and forwarded with your log destinations, so route those IDs to your paging system. Set `STRATUM_DB_REPLICAS` to the number of streaming replicas you expect (the database account needs `pg_monitor` to read their state) and `STRATUM_DB_LAG_SECONDS` (default 30) for the lag warning. The checks run in the active worker every 30 seconds.

## Removing the remaining single points of failure

The application pair survives the loss of either application host. The edge preset's PostgreSQL and HAProxy remain single points of failure. For full redundancy:

- **Database.** Use an HA PostgreSQL service with automatic failover and fencing (a managed service, or Patroni with a quorum store). Give both nodes either its single read-write endpoint or a libpq multi-host URL that only connects to the writer, for example `postgresql+psycopg://stratum:PASSWORD@/stratum?host=10.80.0.20:5432&host=10.80.0.21:5432&target_session_attrs=read-write&sslmode=verify-full`. Prefer synchronous replication: an asynchronous failover can lose the last committed seconds, including a lease renewal, which only delays the next takeover. Stratum's lease lives in the same database, so a database failover never produces two writers.
- **Load balancer.** `ha-proxy.cfg` is stateless and identical on every edge. Run the `edge` service from compose.ha-edge.yaml on two hosts (`docker compose up -d edge`) and publish both behind a floating address (keepalived/VRRP or your cloud's load balancer), or list both addresses for the Stratum Relay DNS name. Stratum Relays try each resolved address in turn when they reconnect, waiting up to eight seconds for each.

## Lab evidence

In the [isolated Docker exercise](https://github.com/smontgomery-dev/stratum/actions/runs/50064793732), a frozen container was replaced in 19.3 seconds. The original host rejoined as a standby and took over in 19.1 seconds after the other host was killed. The test checked the same authenticated session, site inventory and TLS certificate through the proxy. These timings cover application recovery in a single-runner Docker lab. They exclude a physical host boot, database failover and WAN reconnection delays. Measure these in your staging environment.

The same exercise now also isolates the active host from every network. In a local run on 2026-12-17 the isolated host withdrew from /ready 5.4 seconds after the cut, the other host served through the proxy 12.8 seconds later, and the Stratum Relay re-authenticated 2.5 seconds after that. After reconnection the isolated host rejoined as a standby, and the Cluster page reported both roles and the failover event. `test_cluster.py` repeats the partition against a TCP relay with an isolated PostgreSQL and checks that the cut-off host's writes are fenced after the partition heals, that sessions and audit rows survive, and that failback works.
