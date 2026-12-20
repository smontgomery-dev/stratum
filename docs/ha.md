# High availability

Stratum offers a **scale-out cluster**: two to five instances, each on its own Ubuntu VM running Docker. All of them serve customers at the same time, and they share one external PostgreSQL database. Use it for new high availability installations. The older presets further down (the routed pair with a witness, the shared-subnet trio and the edge pair) run one active instance and one standby. They stay supported for existing installations.

## Scale-out cluster

### How it works

- **Every instance serves.** Each one answers the dashboard, accepts site connectors and polls devices. A load balancer such as a FortiGate spreads users and sites across all healthy instances. Adding an instance adds capacity.
- **One copy of the data.** Customers, sessions, sign-in flows, devices, connector work queues and history all live in the shared PostgreSQL database. Each instance reads it live. Customers see the same information in real time whichever instance answers, and a new instance serves everything as soon as it starts. Instances keep no data of their own, and nothing has to be copied. The only cache is the Cloudflare Access settings, which other instances pick up within 5 seconds of a change.
- **Polling is shared, never doubled.** Each instance runs device pollers. A poller leases each due device in the database (`FOR UPDATE SKIP LOCKED`), so no device is polled twice. Remote sites are polled by their own connector, whichever instance it reaches.
- **One leader for the work that must run once.** Alerts, automations, webhooks, scheduled tasks, threat feeds, history pruning and cluster health checks run only on the instance holding the lease in PostgreSQL: the leader. Its process is fenced: every transaction checks the lease first, so a leader cut off from the others can never write after another instance takes over. When the leader stops cleanly, another instance takes the lease at once. When it crashes or loses the database, another takes it within about 15 seconds. The dashboard, connectors and polling keep running on the other instances throughout.
- **Heartbeats on a private port.** Instances send signed UDP heartbeats to each other once a second on their private addresses, on port **47613** (`STRATUM_CLUSTER_PORT`). Settings › Cluster shows which instances hear each other and raises a warning when one goes quiet. Heartbeats never decide leadership, because the database lease does. A broken private link therefore cannot create two leaders.
- **Joining with a one-time code.** A new instance joins through any running instance on TCP 47613 with a join code from Settings › Cluster. The code works once and expires after an hour. The member sends the shared settings (database URL, installation key, connector name) encrypted with a key derived from the code. Neither the code nor the settings cross the network in the clear. The new instance then restores the shared connector certificates from the database.

### What you need

| Item | Requirement |
|---|---|
| Instances | 2 to 5 Ubuntu VMs (22.04 or 24.04) with Docker, 4 vCPU and 8 GB RAM each to start. Each needs its own private IPv4 address. |
| Database | One external PostgreSQL 13 to 17 database reachable from every instance. Put it behind your own failover, for example the FortiGate virtual server in [database.md](database.md). Size `max_connections` for 60 connections per instance plus your other clients (300 or more for five instances). |
| Clocks | NTP on every VM. Heartbeats more than 30 seconds off are dropped. |
| Load balancer | A FortiGate virtual server (or any TCP/HTTP load balancer) for the dashboard, and one for the site connectors. |

Ports on each instance's private address:

| Port | What | Allow from |
|---|---|---|
| TCP 8000 (`STRATUM_PORT`) | Dashboard and API, plain HTTP | The load balancer, and the other instances (console relays between instances) |
| TCP 8001 (`STRATUM_CONNECTOR_PORT`) | Site connectors arriving through Cloudflare (`CONNECTOR_TUNNEL=1`) | The load balancer |
| TCP 8443 | Site connectors with direct mutual TLS (when not through Cloudflare) | The load balancer |
| TCP 8090 | Health: `/ready`, `/ready/console`, `/ready/connectors`, `/leader`, `/live` | The load balancer |
| UDP and TCP 47613 (`STRATUM_CLUSTER_PORT`) | Heartbeats and joins | The other instances only |

Keep every one of these off the internet. The dashboard and connector ports are plain HTTP behind your load balancer and Cloudflare.

### Install

1. **First instance.** On the first VM, run the installer and choose **3) First instance of a new high availability cluster**. Alternatively, run `sudo sh stratum.run --cluster`. It asks for the shared PostgreSQL URL, the connector hostname (such as `connect.stratumnetops.com`), the dashboard address (`https://app.stratumnetops.com`), the management networks, and whether connectors come through Cloudflare. It then builds, starts and creates the first administrator.
2. **Join code.** Open **Settings › Cluster** and choose **Add instance**. Copy the code. On the command line, `./stratumctl cluster add` does the same.
3. **More instances.** On each additional VM, run the installer and choose **2) High availability instance: join an existing cluster**. Give the private address of a running instance and paste the code. The non-interactive form is `sudo STRATUM_JOIN_CODE=... sh stratum.run --join 10.20.40.21`. The instance writes its own `.env` (mode 0600) and starts.
4. Add each new instance's address to the load balancer pools.

To turn an existing standalone installation that already uses an external database into the first instance, run `./stratumctl cluster create` in its folder. It keeps the database, key and connector identity (paired sites reconnect unchanged), saves the old settings as `.env.standalone` and restarts as a cluster instance. Its bundled Cloudflare Tunnel container is not used by the cluster: point your tunnel at the load balancer instead. A standalone installation on the bundled database moves to an external one first with `./stratumctl move-database`.

### Dashboard and connectors on their own hostnames (Cloudflare)

With `CONNECTOR_TUNNEL=1`, each instance listens on two ports. The dashboard answers on 8000 and site connectors on 8001. Each port answers only its own routes: the connector port refuses dashboard pages and API calls, and the dashboard port refuses connector sessions and installer downloads.

| Hostname | Cloudflare tunnel service | FortiGate virtual server | Health check |
|---|---|---|---|
| `app.stratumnetops.com` | `http://<dashboard VIP>:8000` | Real servers: each instance on 8000 | HTTP 8090 `/ready/console` |
| `connect.stratumnetops.com` | `http://<connector VIP>:8001` | Real servers: each instance on 8001 | HTTP 8090 `/ready/connectors` |

In every instance's settings, set `STRATUM_PUBLIC_URL=https://app.stratumnetops.com`, `CONNECTOR_HOST=connect.stratumnetops.com` and `CONNECTOR_TUNNEL=1`. Set `STRATUM_TRUSTED_PROXIES` to the FortiGate address the instances see, so sign-in limits and the audit log use the visitor's address from Cloudflare. Without Cloudflare for connectors, forward TCP 443 to each instance's 8443 instead and check `/ready/connectors` the same way.

FortiGate example (adjust the VDOM, interfaces and addresses):

```
config firewall ldb-monitor
    edit "Stratum-Console"
        set type http
        set port 8090
        set http-get "/ready/console"
        set http-match "true}"
        set interval 5
        set timeout 2
        set retry 2
    next
    edit "Stratum-Connectors"
        set type http
        set port 8090
        set http-get "/ready/connectors"
        set http-match "true}"
        set interval 5
        set timeout 2
        set retry 2
    next
end
config firewall vip
    edit "Stratum-Dashboard"
        set type server-load-balance
        set server-type tcp
        set extip 10.20.99.21
        set extport 8000
        set ldb-method round-robin
        set monitor "Stratum-Console"
        config realservers
            edit 1
                set ip 10.20.40.21
                set port 8000
            next
            edit 2
                set ip 10.20.40.22
                set port 8000
            next
        end
    next
    edit "Stratum-Connect"
        set type server-load-balance
        set server-type tcp
        set extip 10.20.99.22
        set extport 8001
        set ldb-method round-robin
        set monitor "Stratum-Connectors"
        config realservers
            edit 1
                set ip 10.20.40.21
                set port 8001
            next
            edit 2
                set ip 10.20.40.22
                set port 8001
            next
        end
    next
end
```

TCP load balancing passes WebSockets (live terminals and connector sessions) unchanged. Every ready instance can take any request, so no persistence is needed. A terminal that reconnects to another instance opens a fresh SSH session. All health answers end in `"ready":true}` when healthy, so `http-match "true}"` works for every path. The older `Stratum-Ready` check on `/ready` keeps working and covers both listeners at once.

### Day to day

- **Status.** **Settings › Cluster** lists each instance with its address, role (Leader or Serving), heartbeats, release and resources. `./stratumctl cluster status` prints the same on any instance. Events 1906 to 1911 (`cluster.member.*`, `cluster.peer.*`, `cluster.join.refused`, `cluster.code.created`) go to the System log and your log destinations, together with 1900 to 1905.
- **Updates, one server at a time.** Run `sudo ./stratumctl upgrade` on each instance. You can start them all at once: instances take turns, and each waits until the one before it is serving again (`/ready`). While an instance updates, it fails its health check and the FortiGate sends its traffic to the others. If the leader is updating, another instance takes over the jobs at once. Database migrations are additive, so old and new releases run side by side during the rollout. A turn left behind by a failed upgrade lapses after 45 minutes.
- **Remove an instance.** On it, run `./stratumctl cluster leave` (stops it and takes it out). For an instance that is already gone for good, choose **Remove** next to it in Settings › Cluster, or run `./stratumctl cluster remove NAME`. A running instance cannot be removed from elsewhere. A removed instance refuses to start until it joins again with a new code.
- **Backups.** The cluster's data is the database. Back it up from one instance with `./stratumctl backup` and the schedule in [install.md](install.md#day-two-commands), and protect the `.env` of one instance, which holds the installation key. Each upgrade also takes a backup first.
- **Database outages.** Redundancy for the database belongs in the database: a Patroni pair behind a FortiGate virtual server ([database.md](database.md)). The onboard fallback that a single server uses during an outage is off in a cluster (`STRATUM_FALLBACK=off` in `compose.cluster.yaml`): an instance running on its own copy would show customers different data from the others, and could run alerts a second time. While the database is unreachable every instance fails `/ready`, and they all carry on by themselves once it answers again. **Settings › Database** shows each instance's view of the database; to move to another database server, change `DATABASE_URL` in `.env` on every instance and restart them one at a time.
- **Limits.** Up to five instances. Device writes (ChangeGuard) stay off in a cluster, as in every high availability preset. Remote-console sessions survive only on the instance that holds them: if an instance stops, its open terminals reconnect as new sessions.

### Testing

`bash tests/cluster.sh` on a Linux host with Docker starts a database and three instances on an isolated network. It joins two of them with codes, checks one sign-in on every instance, kills the leader, stops one cleanly, cuts one off the network and removes one. It measures that the survivors never stop serving and that exactly one leader remains. `STRATUM_TEST_POSTGRES=1 python -m pytest test_cluster_link.py` runs the unit checks, including three instances in tandem on one database.

## Other presets (active and standby)

### Routed networks with two servers and a small witness

Choose **Settings → HA setup → Routed networks** in the platform organization. The wizard checks addresses and generates a downloadable checklist. Use three independent Linux Docker Engine hosts, Compose 2.40+, persistent local disks, synchronized clocks and trusted private routed links or a VPN. Keep the witness outside the failure domain of either server. No shared subnet, floating IP, BGP or VRRP is needed.

| Machine | Services | Example private address |
|---|---|---|
| A | Stratum, HAProxy, PostgreSQL with Patroni, etcd | 10.71.1.11 |
| B | Same as A, sized for the full workload | 10.71.2.12 |
| C | Small VM with one etcd vote, no SQL data or application key | 10.71.3.13 |

#### Install the routed pair

1. Copy the same verified [stratum.run](install.md) to all three fresh hosts. Existing installations need a staged migration with their original database, vault key and connector identity. Do not overwrite an existing .env or point an empty deployment at existing sites.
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

#### Two routed endpoints

- Publish **both A and B** as A records for the connector hostname. Use the addresses reachable from the sites, with TCP 443 forwarded unchanged. Never publish C. Both proxies forward to whichever app holds the lease. The direct connector tries additional resolved addresses on failed connection or transport handshakes. Certificate verification still checks the shared name and fails closed on an invalid certificate. Update existing connectors to pick up the retry behavior.
- Use a TLS frontend on each console path to private HTTP port 8080. Set the same `STRATUM_PUBLIC_URL` and trusted proxy settings on both application hosts. Use health-checked DNS or an existing redundant frontend for browsers. Probe `/health` on each path and withdraw failed endpoints. Two static records alone cannot guarantee automatic failover for every client. DNS caches and reconnect delays affect recovery.
- Restrict TCP 2379/2380 to A, B and C. Only A and B need TCP 5432, 8008, 8000, 8443 and 8090 between them, including access for their local containers. Restrict 8080 to the console frontend and monitoring. Keep internal services off public networks. Apply rules to Docker forwarding as well as the host firewall.

#### Failure behavior

A majority of the three voters controls leadership. Losing C alone leaves both databases available. With A or B offline, the other server and C can elect a writer. [Patroni synchronous mode](https://patroni.readthedocs.io/en/latest/replication_modes.html) waits for the standby when healthy and allows a lone writer to continue after losing its peer. Writes made in this degraded interval have only one copy. Recover the missing member promptly and wait for synchronization before any other maintenance. Never promote a stale copy by hand.

Take and verify off-host backups from A or B. The single-host upgrade and restore commands are disabled. Rehearse restoration and upgrades in an isolated copy first. To test, disconnect one staging host, check the second console path and a fresh connector session, then restore the missing host and confirm streaming. Repeat for each server separately. The automated exercise in `tests/routed.sh` uses separate routed Docker networks and a simulated outbound site.

### Optional shared subnet with three full database hosts

For **new installations** select **Settings → HA setup → Shared subnet** in the platform organization. The [single-edge preset](#fresh-installation) below remains available for application-only failover. Both workflows leave device writes off.

| Host | Services |
|---|---|
| A and B | Active/standby Stratum, HAProxy, Keepalived, PostgreSQL 17 with Patroni, etcd |
| C | PostgreSQL 17 with Patroni and etcd. Give it enough disk, memory and CPU to become the writer. |
| Floating IP | Connector TLS on 443 and private console HTTP on 8080, owned by one healthy proxy |

Use three independent, time-synchronized Linux Docker Engine hosts with Compose 2.40+, the same release, separate local persistent disks and a trusted private LAN. Reserve four distinct IPv4 addresses. A and B must support unicast VRRP (IP protocol 112), gratuitous ARP and address movement. Confirm the VRRP group ID is unused. Routed reachability to monitored devices is fine. A routed-only path between proxies or a cloud network with address anti-spoofing requires a provider-managed redundant frontend. Do not deploy this floating IP there.

#### Install

1. Review the plan in Settings. The form validates the inputs only. It cannot test firewalls, check a free IP or execute Docker. Run its command **once** from the release checkout on a trusted machine with Docker. Example

   ```sh
   ./stratumctl ha-init --nodes 10.80.0.11,10.80.0.12,10.80.0.13 --vip 10.80.0.20/24 --host hub.example.net --networks 10.40.0.0/16 --vrid 51
   ```

2. Copy the two files `.env` and `cluster-ca.pem` from each `ha-secrets/a`, `b` or `c` to the corresponding **fresh** checkout using a secure channel. Check ownership and mode 0600 on each .env. Store all three original bundles encrypted offline. They contain per-host private keys and shared credentials. The generated CA signing key is discarded. Plan a coordinated certificate replacement before the five-year expiry. Never paste Compose config output or share the environment.
3. In separate terminals on all three, run `./stratumctl ha-start`. Start the other hosts while the first waits for quorum. Docker builds the local images. On A create the first administrator with `./stratumctl admin`. Verify the cluster before configuring DNS.
4. Forward a TLS-terminating private reverse proxy to the floating IP on 8080 for the console. Set the same HTTPS `STRATUM_PUBLIC_URL` and trusted proxy addresses on A and B before public access. Point the connector DNS name to the floating address or its TCP forwarding rule. Preserve TLS passthrough for connector port 443.

#### Network boundaries

Enforce these rules on each host **before** starting Docker, including Docker-published ports. Do not expose management ports to the public. Only the floating address service needs host network administration capabilities.

| Traffic | Allowed source |
|---|---|
| TCP 2379, 2380 (mutual TLS), 5432 (TLS), 8008 (Patroni) | Only cluster members and local Stratum containers as needed. Keep Patroni on a trusted isolated management network. |
| TCP 8000, 8443, 8090 | Only the two proxies, including local checks |
| IP protocol 112 | Only A and B to each other |
| TCP 8080 / 443 | Trusted TLS frontend / site connectors respectively |
| TCP 8405 | Loopback proxy readiness only |

#### Recovery and maintenance

The database tier uses [Patroni strict synchronous replication](https://patroni.readthedocs.io/en/latest/replication_modes.html) with one synchronous copy and three [etcd voters](https://etcd.io/docs/v3.6/op-guide/clustering/). Each application tries the three TLS endpoints for a writable primary. The independent application lease still elects the active Stratum instance. Keepalived follows HAProxy readiness. A brief interruption is expected during elections and connector reconnection. With fewer than two voters or no synchronous standby, prioritize recovery of the missing member. Never force a second writer.

- Check `docker compose ps` on each host and **Settings → Cluster** for one active app, a standby and two streaming replicas. Check the floating IP on exactly one of A or B with `ip -4 addr`. Test loss of each host **one at a time on staging**, including the database writer, and reconnect an outbound fixture. Restore each host and both streams before the next test. The isolated Docker rehearsal is in `tests/redundant.sh`.
- Use `./stratumctl backup` and `./stratumctl backup verify` on A or B and copy backups off-site. Replication cannot undo accidental data changes. The single-host upgrade and restore commands are blocked on this preset. Rehearse database restoration separately with the original vault key and connector identity. Never copy an empty cluster over an existing install.
- For application maintenance, take both app services offline for incompatible schema changes. Leave the database and quorum up. Use one release on both hosts and test in staging first. Coordinate database and voter upgrades separately, maintaining a majority. Never remove volumes or regenerate credentials to recover a failed member. No automatic migration from an existing deployment is included.

### Existing two-application-host preset

This optional deployment runs one active application stack and one standby. Both hosts use the same PostgreSQL writer, vault key, connector DNS name and Stratum release. No floating IP or shared filesystem is required. Monitoring stays on, device writes stay off. Keep ChangeGuard, the updater and unrelated standalone workers off this database.

### What must survive a host outage

Use an independent PostgreSQL writer and a TCP load balancer. If either is unavailable, the pair cannot provide service. For end-to-end redundancy use an independently managed HA PostgreSQL writer with split-brain protection and a redundant load balancer. Connect directly to PostgreSQL with TLS verification on untrusted networks.

The included **edge** preset runs PostgreSQL and HAProxy together on a third independent Linux machine. It tolerates losing either application host. The edge remains a single point of failure. This preset requires a trusted private network or encrypted private VPN between all three hosts. Console and PostgreSQL traffic inside the preset use the private network. Do not expose those ports to the internet. Only site connections to TCP 443 are published externally. Host firewalls must limit access to the published ports, including Docker forwarding rules.

### Fresh installation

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

1. Point the shared connector hostname at the edge. Allow sites to reach edge TCP 443. Allow the two app hosts to reach edge TCP 5432. Allow only the edge to reach application TCP 8000, 8443 and 8090. Both app hosts need matching routes, management access and trust files.
2. On either application host create an administrator once with `docker compose exec node python db.py admin admin`. The login is stored in the shared database.
3. Use `ssh -L 8000:127.0.0.1:8000 user@10.80.0.10` and open http://127.0.0.1:8000. For a team, put an HTTPS proxy in front of the edge's loopback console on a separate address, set STRATUM_PUBLIC_URL on both nodes and configure trusted proxies for your topology. The shared connector listener owns port 443 on the edge. TCP pass-through preserves mutual TLS.
4. Enroll sites from the console with the shared connector address. Both hosts must use the same name. Site agents connect outbound and retry after loss of the connection. An open SSH console or in-progress request can drop on failover. Check the action's outcome before retrying.

### Existing installation

A fresh deployment cannot see the database or identity volumes on your existing Docker host. Do not point a new empty installation at existing connectors. Before migrating, back up PostgreSQL, the original vault key and state, and verify a restore separately. Drain outstanding changes. Stop the old services and restore the database to the independent writer. Use the original STRATUM_KEY and CONNECTOR_HOST on both nodes and set DATABASE_URL to the same restored database. Do not run two independent writable copies.

For the fleet preset with its built-in CA, copy the stopped data volume securely to a private staging directory on the first host, readable by UID 10001. It must contain key, connector-pki and connector-release including signing.key. Before starting either node, import once from that directory.

```sh
docker compose run --rm -v /absolute/path/to/staged-state:/original:ro node python ha.py --import-identity
```

A missing key, partial identity or different installation key stops import. Retain a protected backup and secure the staging copy. Operator-supplied certificates, Cloudflare Tunnel mode and live conversion from SQLite are outside this preset. Keep your current installation until those migrations have been rehearsed. Back up the shared PostgreSQL database and vault key together after import.

### Operation and recovery

Each node exposes `/live` and `/ready` on private port 8090. Both should answer /live with HTTP 200. A standby periodically decrypts the stored identity and checks its configured connector hostname. If /live returns 503, check the PostgreSQL connection, vault key and connector hostname before relying on that standby. Only the active stack returns HTTP 200 for /ready. Inspect either host locally with `docker compose exec node python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8090/live').read().decode())"`. For an existing load balancer check /ready every second on 8090 and forward to 8000 for HTTP and 8443 for raw TLS. Close sessions to a failed backend.

PostgreSQL time governs the 15-second lease. The supervisor checks it every two seconds. It drains or stops the local API, worker and hub on failure. A promotion changes the transaction token, waits for old database transactions to drain and restores the encrypted connector CA, server certificate and signing key to memory-backed storage. The worker and hub are ready only after startup probes. Expect a short interruption for lease expiry, service startup and connector retries. A returning host stays on standby while the new leader is healthy. A demoted process waits 20 seconds before campaigning again to avoid repeated takeover by a failing host. The lease does not guarantee exactly-once delivery of external notifications.

Back up from node A with `./stratumctl backup schedule on` and check the result with `./stratumctl backup verify`. The backup holds the shared database, which includes the encrypted connector identity, and the key. Restore only with both nodes stopped, on node A with `./stratumctl restore NAME`, then start node B.

For a schema upgrade, stop node B (`docker compose stop node`), run `./stratumctl upgrade` on A, then run it on B using the same release. When the shared schema is already newer, B checks the candidate against it before startup. If the check or startup fails, leave B stopped and retry with A's release. Never restore the shared database to repair just B.

PostgreSQL restores lock the lease table and refuse replacement while a node holds the lease. Stop **both** nodes, allow up to 15 seconds for a stale lease to expire and confirm the backup name before retrying. The guard also applies to automatic rollback. For a multi-host database, the backup tools use the host order, ports and `target_session_attrs=read-write` from the application URL. Mount any referenced TLS files in both services.

Exercise failover on a staging pair by stopping the active node with `docker compose stop node`. Check /ready on the other node, sign in through the edge, confirm inventory and connector recovery, then restart the stopped node with `docker compose up -d --wait`. Test recovery before onboarding sites. Take both hosts offline for schema upgrades unless compatibility is verified, as described above. Apply one release to both nodes. Keep the fleet's polling settings in sync and check storage and backlog as described in [fleet sizing](fleet.md).

### Network partitions and split-brain protection

Only the holder of the PostgreSQL lease may write. Every database transaction an active process opens first checks, in database time, that its own token still holds an unexpired lease, so a host that was cut off cannot write after another host takes over, even when the partition heals. A takeover also waits for the old host's open transactions to drain. On the active host each renewal must answer within four seconds or the host stands down at once, and /ready stops answering 200 eight seconds after the last good renewal. Both happen well before the 15-second lease can expire for the standby, so the load balancer never has two ready backends. The supervisor refuses a database that reports itself as a read-only replica.

A partition between the active host and the load balancer, while that host still reaches PostgreSQL, is not detected: the host keeps the lease and the edge has no ready backend. Watch the Cluster page and the `cluster.*` events for that case and stop the node (`docker compose stop node`) to hand over.

### Cluster health and alerts

Platform administrators see **Settings → Cluster**: the active and standby nodes with their last heartbeat, release, load, memory and disk; database role, size, connections, longest transaction and streaming replicas; the polling backlog and disconnected sites; and recent role changes. `GET /system/cluster` returns the same data. Each node writes a heartbeat every two seconds; a node silent for 15 seconds is shown as such.

Failover, demotion, an unavailable standby, replication problems and degraded service are written as events 1900–1905 (`cluster.*`) to the System log and forwarded with your log destinations, so route those IDs to your paging system. Set `STRATUM_DB_REPLICAS` to the number of streaming replicas you expect (the database account needs `pg_monitor` to read their state) and `STRATUM_DB_LAG_SECONDS` (default 30) for the lag warning. The checks run in the active worker every 30 seconds.

### Removing the remaining single points of failure

The application pair survives the loss of either application host. The edge preset's PostgreSQL and HAProxy remain single points of failure. For full redundancy:

- **Database.** Use an HA PostgreSQL service with automatic failover and fencing (a managed service, or Patroni with a quorum store). Give both nodes either its single read-write endpoint or a libpq multi-host URL that only connects to the writer, for example `postgresql+psycopg://stratum:PASSWORD@/stratum?host=10.80.0.20:5432&host=10.80.0.21:5432&target_session_attrs=read-write&sslmode=verify-full`. Prefer synchronous replication: an asynchronous failover can lose the last committed seconds, including a lease renewal, which only delays the next takeover. Stratum's lease lives in the same database, so a database failover never produces two writers.
- **Load balancer.** `ha-proxy.cfg` is stateless and identical on every edge. Run the `edge` service from compose.ha-edge.yaml on two hosts (`docker compose up -d edge`) and publish both behind a floating address (keepalived/VRRP or your cloud's load balancer), or list both addresses for the connector DNS name. Site connectors try each resolved address in turn when they reconnect, waiting up to eight seconds for each.

### Lab evidence

In the [isolated Docker exercise](https://github.com/smontgomery-dev/stratum/actions/runs/50064793732), a frozen container was replaced in 19.3 seconds. The original host rejoined as a standby and took over in 19.1 seconds after the other host was killed. The test checked the same authenticated session, site inventory and TLS certificate through the proxy. These timings cover application recovery in a single-runner Docker lab. They exclude a physical host boot, database failover and WAN reconnection delays. Measure these in your staging environment.

The same exercise now also isolates the active host from every network. In a local run on 2026-12-17 the isolated host withdrew from /ready 5.4 seconds after the cut, the other host served through the proxy 12.8 seconds later, and the site connector re-authenticated 2.5 seconds after that. After reconnection the isolated host rejoined as a standby, and the Cluster page reported both roles and the failover event. `test_cluster.py` repeats the partition against a TCP relay with an isolated PostgreSQL and checks that the cut-off host's writes are fenced after the partition heals, that sessions and audit rows survive, and that failback works.
