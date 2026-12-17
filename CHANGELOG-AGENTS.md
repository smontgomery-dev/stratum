# Stratum agent change log

Shared log for every agent (Codex, ChatGPT, Claude). Rules and pickup steps are in [AGENTS.md](AGENTS.md); the current work queue is [docs/agents/NEXT.md](docs/agents/NEXT.md). Run `python handoff.py --since <commit>` to see the newest entry on each branch. Entries before 2026-12-17 deployment hardening are in [docs/agents/CHANGELOG-AGENTS-archive.md](docs/agents/CHANGELOG-AGENTS-archive.md) (search it, do not read it in full).

- Entry heading `## YYYY-MM-DD · <Claude|Codex> · <title>`, newest on top. Fields: branch with base and tip, `API and data`, `Migrations`, `Checks`, `- Next —`, `- Watch —`, plus public `- Feature —` / `- Fix —` lines for release notes.
- Migration numbers in use: 001–044 (030 `claude/issues-dashboard`, 031 and 033 `claude/syslog-logging`, 032 `claude/vxlan-evpn-wizards`, 034 `claude/switch-offboarding`, 035 `claude/meraki-orgs-sites`, 036 `claude/network-recommendations`, 037 `codex/features-next` release acknowledgement, 038 `codex/features-next` configured SSIDs, 039 `claude/unifi-api` UniFi actions, 040 `claude/sso-duo-entra` single sign-on, 041 `codex/release-candidate` fleet queue indexes, 042 `codex/release-candidate` HA coordination, 043 `claude/deployment-hardening` cluster health, 044 `claude/deployment-hardening` sample status and dashboard indexes). Next free 045. Check every branch before claiming the next one.

## 2026-12-17 · Codex · Guide administrators through HA setup in Settings

- Branch `codex/redundant-ha` · base `1c216e7` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Guide administrators through HA setup in Settings" -- CHANGELOG-AGENTS.md`).
- API and data — Platform-only POST /system/ha/plan validates public deployment inputs. No device access, persistent changes or credential generation in the console.
- Feature — Open Settings → HA setup to validate the three hosts, review roles and copy setup commands.
- Migrations — None. Next free 045.
- Checks — 11 focused tests on each engine, browser, Ruff, shell and Compose checks passed. First Docker lab passed VIP loss, DB promotion and rejoin. Added complete host outage check. Full CI on push.
- Next — Perform the staged LAN checks in docs/ha.md.
- Watch — Host reachability alone does not guarantee floating address support.

## 2026-12-17 · Codex · Add a redundant PostgreSQL and floating edge preset

- Branch `codex/redundant-ha` · base `8c1562a` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Add a redundant PostgreSQL and floating edge preset" -- CHANGELOG-AGENTS.md`).
- API and data — New opt-in Linux Compose deployment. Existing single-host and edge installs remain unchanged.
- Feature — Set up redundant PostgreSQL and a floating console and connector address across three Docker hosts.
- Migrations — None. Next free 045.
- Checks — Generated fixture bundles and validated all three Compose configurations, Ruff and shell syntax. Docker failover and full suites on push.
- Next — Validate the deployment on the intended network. Keep private bundles off GitHub.
- Watch — Fresh installations only. Existing state requires a planned migration.

## 2026-12-17 · Codex · Exercise PostgreSQL partitions on Linux and Windows

- Branch `codex/production-polish` · base `56c8b9c` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Exercise PostgreSQL partitions on Linux and Windows" -- CHANGELOG-AGENTS.md`).
- API and data — Test-only change. Route fixture traffic through a loopback relay to either the Linux pgserver socket or Windows TCP endpoint.
- Migrations — None. Next free 045.
- Checks — Ruff and all 15 PostgreSQL cluster/HA tests passed locally. On 56c8b9c SQLite 646 passed, all image, fleet, failover and both Docker rollback labs passed. Local pg_dump/psql passed writer fallback and active/locked lease refusal. Full Linux rerun on push.
- Next — Keep the two recovery jobs green and rehearse off-host restores on staging.
- Watch — The application pair still needs an independently redundant database and edge for full-site resilience.

## 2026-12-17 · Codex · Keep backup tools on the PostgreSQL writer and guard HA restores

- Branch `codex/production-polish` · base `e38f03a` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Keep backup tools on the PostgreSQL writer and guard HA restores" -- CHANGELOG-AGENTS.md`).
- API and data — Docker maintenance commands, PostgreSQL recovery and browser coverage for fixes-only releases. No schema or HTTP API changes.
- Fix — Backup and restore tools follow the configured PostgreSQL host list and writer preference.
- Fix — HA admin and status commands use the node service. A failed standby upgrade keeps incompatible code stopped on a newer shared schema.
- Fix — A restore stops before replacing a shared database while a failover node holds its lease.
- Migrations — None. Next free 045.
- Checks — Ruff, mypy, JS, browser, switch layouts, shell and two isolated PostgreSQL tests passed. Prior run passed SQLite recovery, fleet, HA and images. Pinned Compose 2.40.3 for the fleet rehearsal after runner 2.38 failed doctor. Full Linux checks on push.
- Next — Rehearse restoring off-host and upgrading a staging pair.
- Watch — Keep both HA nodes stopped for a restore.

## 2026-12-17 · Codex · Protect restores and rehearse Docker upgrade rollback

- Branch `codex/production-polish` · base `4e13ea4` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Protect restores and rehearse Docker upgrade rollback" -- CHANGELOG-AGENTS.md`).
- API and data — Compose recovery and release checks only. No device, API or schema changes.
- Fix — Restoring the latest backup keeps your selection when the safety copy is created. Damaged backups and mismatched installation keys are checked before shutdown.
- Fix — PostgreSQL backup verification refuses a populated target instead of clearing it.
- Migrations — None. Next free 045.
- Checks — Ruff, shell syntax, Compose config and Helm lint/templates passed. Windows pytest hit Linux-only fcntl, permissions and pruning errors. Both Linux suites, images and Docker labs run on push.
- Next — Check the recovery job on this branch before merging.
- Watch — Stacked on the open handoff PR. No live systems involved.

## 2026-12-17 · Claude · Make codex/release-candidate the shared base for both agents

- Branch `claude/agent-handoff-tidy` · base `3daa89b` · tip is the commit adding this entry. Opened as a pull request into `codex/release-candidate`; not merged.
- API and data — None. AGENTS.md and docs/agents/NEXT.md now send both agents to `codex/release-candidate` once this branch is merged, and to this branch only while the pull request is open.
- Migrations — None. Next free 045.
- Checks — Docs only since 3daa89b, where SQLite (638 passed, 18 skipped) and PostgreSQL (649 passed, 7 skipped) were run. `python release_notes.py --check` after the commit.
- Next — After Sam merges the pull request, branch from `codex/release-candidate` and start at docs/agents/NEXT.md work queue item 2.
- Watch — Until the pull request merges, `codex/release-candidate` lacks deployment hardening and migrations 043–044.

## 2026-12-17 · Claude · Organize agent docs for low-token handoff

- Branch `claude/agent-handoff-tidy` · base `8097d26` (origin/claude/deployment-hardening) · tip is the commit adding this entry. Not merged.
- API and data — None. Documentation and file moves only; no code, image, migration or path changes. AGENTS.md rewritten as the single entry point (pickup steps, reading budget, repository map, rules). New docs/agents/NEXT.md (current state, ordered work queue, checks, coordination files) and docs/README.md (docs index). CLAUDE.md now points to AGENTS.md. Log entries older than the deployment-hardening line (216 KB) moved unchanged to docs/agents/CHANGELOG-AGENTS-archive.md; STRATUM-CODEX-HANDOFF.md and docs/NETWORK-DISCOVERY-PLAN.md moved to docs/agents/archive/ with links fixed.
- Migrations — None. Next free 045.
- Checks — Full suites on this tree (Python 3.13, PostgreSQL 16 system binaries through a local pgserver shim): SQLite 638 passed, 18 skipped; PostgreSQL 649 passed, 7 skipped, identical to 8097d26. Ruff clean. Moved log entries verified byte-identical to the originals; every relative link in the new and moved docs resolves. Not run: Docker, Helm and browser checks (no code or packaged file changed; .dockerignore excludes all .md).
- Next — Read docs/agents/NEXT.md and start at work queue item 1 (merge this branch into codex/release-candidate). Keep NEXT.md current whenever the queue changes.
- Watch — handoff.py and release_notes.py read only the top of CHANGELOG-AGENTS.md, so the archive does not affect them. When the live log passes about 25 KB, move older entries to the top of the archive unchanged.

## 2026-12-17 · Claude · Hand off deployment hardening to Codex

- Branch `claude/deployment-hardening` · base `29c6d93` (origin/codex/release-candidate, release 2026.12.17.20) · previous tip `63ee6e0` · tip is the commit adding this entry. Not merged into codex/release-candidate or main.
- API and data — None in this commit. Documentation of the handoff only.
- Migrations — This branch claims 043 (`ha_nodes`, `ha_events`) and 044 (`samples.status` and dashboard indexes). Next free 045. Check every branch before claiming it.
- Checks — Final full runs on 63ee6e0 code: SQLite 638 passed, 18 skipped; PostgreSQL 16 649 passed, 7 skipped. Docker HA lab (tests/ha_failover.py) passed freeze, kill and full network isolation of the leader. Ruff, README mypy, node --check and `python release_notes.py --check` passed.
- Next — Follow "Start here", then pick from "Remaining work".
- Watch — Files listed under "Files requiring coordination".

### Start here (cold pickup)

```sh
git fetch origin
git switch -c codex/<your-branch> origin/claude/deployment-hardening   # or merge it into codex/release-candidate
git config --local core.hooksPath .githooks
python handoff.py --since 29c6d93        # changes on this branch since the Codex base
git log --oneline 29c6d93..HEAD          # 2754105 perf, 2bff990 deploy, ba9081f cluster/HA, b9b9088 security, 63ee6e0 log
```

Read, in order: this entry, the three Claude entries below it (performance and deployment, cluster health, security), docs/ha.md (partitions, cluster health, single points of failure), docs/fleet.md (sizing, retention, sustained load) and README "Upgrading" for the new `./stratumctl` commands.

Run the checks the same way (Python 3.12, repository root, `pip install -r requirements-dev.txt`):

```sh
python -m pytest -q                                   # SQLite, about 5 minutes
STRATUM_TEST_POSTGRES=1 python -m pytest -q           # needs pgserver 0.1.4 (see README), isolated clusters only
STRATUM_TEST_POSTGRES=1 python -m pytest -q test_cluster.py test_ha.py   # HA partition, failback and fencing
STRATUM_TEST_POSTGRES=1 STRATUM_FLEET_TEST=1 STRATUM_FLEET_SUSTAINED=1 python -m pytest -q -s test_fleet.py::test_fleet_sustained
ruff check .
mypy --ignore-missing-imports --check-untyped-defs <file list from README>
node --check settings.js
python release_notes.py --check
# Docker HA lab, disposable project only (the GitHub workflow "failover" job runs the same):
COMPOSE_FILE=compose.ha-test.yaml STRATUM_HA_LAB=1 ... docker compose up -d --build --wait && python3 tests/ha_failover.py
```

The Docker lab needs the environment values that `.github/workflows/release-candidate.yml` sets for the failover job (generated POSTGRES_PASSWORD, DATABASE_URL, STRATUM_KEY, HA_NODE_A/B, HA_BIND, CONNECTOR_HOST, MANAGEMENT_CIDRS). Never point tests or the lab at a real deployment or real switches.

What this branch added, in one line each:
- `GET /inventory/devices` paged, filtered device summaries (device_pages.py); bounded `/audit` and `/wired`; faster activity, talkers, overview; `STRATUM_SAMPLE_DAYS` retention with batched pruning (poll.py).
- `./stratumctl install | doctor | upgrade | backup [list|verify|prune|schedule] | restore | ha-setup`; system_backup.py runs in the updater image; restores require an exact migration match unless `--with-code`.
- Settings → Cluster and `GET /system/cluster` (cluster.py); heartbeats and role-change history (migration 043); events 1900–1905 to the System log and log forwarding; supervisor stand-down on renewal timeout; refusal of read-only replicas; libpq multi-host URLs work.
- Security fixes: contained identity restore, key check for older backups, ChangeGuard `reverting` timeout to `uncertain`, paging bounds, Cluster page escaping, no `eval` in stratumctl, test that shipped defaults keep device writes off, test that every imported module is in the API image.

### Next steps for Codex

**Remaining work**
1. Load balancer and database redundancy are documented (docs/ha.md "Removing the remaining single points of failure") but not packaged: add a second-edge preset (keepalived/VRRP or cloud LB) and a Patroni or managed-PostgreSQL rehearsal with `target_session_attrs=read-write`. The app side (multi-host URL, read-only replica refusal, replication checks via `STRATUM_DB_REPLICAS`) is done and tested.
2. A partition between the active node and the load balancer while the database is reachable is not detected. Options: have the edge expose a witness the node checks, or have the standby probe the edge.
3. Console pages still load the full `/inventory` (about 1 s p50 at 4,000 devices under load). Moving the device table to `/inventory/devices` needs server-side attention filter and numeric sorts.
4. 168 h activity (1.0 s) and 24 h talkers (1.6 s) scale with table size; add hourly rollup tables. Talker rows can reach ~90M on a full fleet.
5. `./stratumctl upgrade` rollback and the backup service image were tested with fake docker only; run them once on a staging host. Console-updater backups (state volume) and stratumctl backups (./backups) are separate lists; unify them.
6. Platform-level alerts go to the System log and log forwarding (events 1900–1905), not to the per-site email/webhook rules. Add a platform alert route if operators need email/Teams for failover.
7. `/audit?before=` pages by second and can skip same-second rows at a page boundary; switch to an id cursor.

**Architectural decisions**
- The PostgreSQL lease stays the single source of truth; heartbeats (043 `ha_nodes`) are display only and the lease overrides them for the active role.
- Cluster checks run inside the active polling worker (`cluster.watch`), so exactly one evaluator exists per installation and a failover re-reports open problems once.
- Pagination is additive (`/inventory/devices`); existing endpoints keep their defaults.
- Restores require an exact migration match unless `--with-code` rolls the code back too.

**Measured performance** (isolated PostgreSQL, 4 shared cores) — /activity 24 h 55 s → 0.30 s; /talkers 24 h 8.1 s → 1.6 s; /inventory 499 → 182 ms; paged list 21 ms; prune batch 3.2 s → 13 ms. Sustained 4,000 devices × 3 sweeps with two dashboard sessions: 69–79 reports/s, p95 exchange 253 ms. Docker HA lab: isolated leader withdrew in 5.4 s, standby served 12.8 s later, site re-authenticated in 2.5 s.

**Known limitations** — Real image builds of the updater/backup service and real Docker upgrade rollback untested; Docker builds here needed a local CA workaround outside the repo. No real WAN, real switches or sustained multi-day growth measured. Doctor fails on a world-readable .env (existing installs must `chmod 600 .env`).

**Files requiring coordination** — ha.py, cluster.py, db.py fence, poll.py `main()` task list, api.py (inventory, audit, wired, system routes), device_pages.py, settings.js tab list, events.py catalog with docs/logging.md, stratumctl, install.sh, updater.py, system_backup.py, Dockerfile COPY lists (test_deploy checks imports), compose*.yaml, migrations 043–044.

## 2026-12-17 · Claude · Harden backups, ChangeGuard recovery and paging bounds; handoff

- Branch `claude/deployment-hardening` · base `ba9081f` · includes b9b9088 (security review) · tip is the commit adding this entry.
- API and data — Restore of connector identity only clears and writes connector-pki and connector-release and rejects `..` members (a tampered backup could previously delete the state volume). Restores of backups older than manifest format 2 fingerprint the key file and refuse a different key. ChangeGuard: a change stuck in `reverting` with no worker for 300 s becomes `uncertain`, keeps its devices reserved, and a retry only re-checks switches. Paging: oversized `offset`, `before` and cursor values return 422 instead of 500. Settings → Cluster renders heartbeat numbers as numbers only. Backups folder is created 0700. stratumctl reads settings with `printenv` (no `eval`) and quotes the install folder in printed ha-setup steps. New test fails if any shipped default (Compose, Helm, k8s.yaml, install.sh, ha_setup.py) turns on device writes.
- Fix — Restoring a backup can no longer remove files outside the connector identity folders.
- Fix — A restore refuses a mismatched encryption key for older backups too.
- Fix — A rollback that no worker can confirm is shown as needing attention instead of staying in progress forever.
- Fix — Out-of-range paging values are rejected cleanly.
- Migrations — None. Next free 045.
- Checks — Security subagent: SQLite 160 passed, 8 skipped across app, cluster, device pages, changeguard, delegation, organizations, hardening, updater, deploy, remote guard, unifi api; PostgreSQL 91 passed. Ruff, README mypy, node --check, sh -n passed. Full suites on this code: SQLite 638 passed, 18 skipped; PostgreSQL 16 649 passed, 7 skipped.
- Next — See "Next steps for Codex" in the entry above.
- Watch — updater.py restore_identity, system_backup.py, changeguard.py reverting timeout, device_pages.py bounds.

## 2026-12-17 · Claude · Show cluster health and alert on failover, replication and degraded service

- Branch `claude/deployment-hardening` · base `d75180c` · tip is the commit adding this entry.
- API and data — `GET /system/cluster` (platform administrators of the default organization) returns lease holder, node roles and heartbeats, database role/size/connections/longest transaction/replicas, polling backlog, connector health, host resources, recent role changes and current problems. New `cluster.py`; **Settings → Cluster** tab in settings.js using existing panel, facts, table and badge styles. ha.py: lease functions take an optional engine, the supervisor writes a heartbeat every two seconds, records failover/promotion/demotion with a reason, refuses a read-only replica, and turns renewal timeouts into an immediate stand-down. The polling worker runs `cluster.watch()` every 30 s. Events 1900–1905 (`cluster.failover`, `cluster.demoted`, `cluster.standby.unavailable`, `cluster.standby.recovered`, `cluster.degraded`, `cluster.recovered`) go to the System log and log forwarding. Env: `STRATUM_DB_REPLICAS`, `STRATUM_DB_LAG_SECONDS`. Dockerfile copies cluster.py.
- Feature — Settings has a Cluster page with active and standby roles, database and replication health, polling backlog, site connector health and host resources.
- Feature — Failover, replication problems and degraded service are recorded as System log events that can be forwarded to monitoring.
- Fix — A failover node refuses to start on a read-only database replica.
- Migrations — 043 adds `ha_nodes` and `ha_events`. Next free 045.
- Checks — Docker HA lab (compose.ha-test.yaml, local daemon, images built from this tree): freeze, kill and full network isolation of the leader all recovered with the same session, inventory and connector certificate; the isolated leader withdrew from /ready in 5.4 s, the standby served 12.8 s later, the site re-authenticated in 2.5 s, and the Cluster API showed both roles and the failover. PostgreSQL 16: test_cluster (partition through a TCP relay with fencing after heal, failback, supervisor stand-down under 13 s, multi-host URL with a dead first host), test_ha, test_events, test_log_destinations passed. SQLite suite subsets passed. Ruff, README mypy, node --check passed.
- Next — Route event IDs 1900–1905 to paging. Decide on the database (managed HA PostgreSQL or Patroni) and a second edge with a floating address; see docs/ha.md.
- Watch — ha.py, cluster.py, poll.py `main()`, settings.js tabs, events.py catalog and docs/logging.md. A partition between the active host and the load balancer, with the database still reachable, is not detected automatically.

## 2026-12-17 · Claude · Speed up fleet dashboards and add one-command upgrades with verified backups

- Branch `claude/deployment-hardening` · base `29c6d93` (origin/codex/release-candidate) · tip is the commit adding this entry. Merges local work branches for performance (2754105) and deployment (2bff990).
- API and data — New `GET /inventory/devices` (limit ≤500, offset or cursor, q, site, platform, status, sort) returns compact device summaries with the same tenant and site scope as `/inventory`. `/audit` accepts `limit` and `before`, `/wired` accepts `limit` and `after`; existing calls unchanged. `STRATUM_SAMPLE_DAYS` (default 7, 1–400) bounds poll history; the worker prunes oldest-first in ten-minute slices and backfills `samples.status`. New `system_backup.py` (backup service in the updater image) and `./stratumctl install | doctor | upgrade | backup [list|verify|prune|schedule] | restore | ha-setup`. Backup manifests record release, image, migrations and row counts; restore is refused when migrations differ unless `--with-code` rolls the code back too, and when the key differs. Dockerfile now copies device_pages.py (the merged API imported it but the image lacked it) and a new test checks every imported module is in the image.
- Feature — Large device lists can be loaded a page at a time with search and filters.
- Feature — Activity charts, top talkers, the audit log and the organization overview load much faster on large fleets.
- Feature — Poll history retention is configurable and old history is removed in small batches.
- Feature — One command installs or upgrades Stratum, checks prerequisites first and rolls back automatically if the upgrade fails.
- Feature — Scheduled backups of the database, key and connector identity, with restore verification in a throwaway database.
- Feature — Guided setup for a two-host failover pair.
- Migrations — 044 adds `samples.status` and indexes `samples_activity`, `samples_unlabelled` (partial), `audit_recent`, `talker_usage_recent`. 043 is claimed on this branch for cluster health (next commit). Next free 045.
- Checks — Full SQLite suite after merge 625 passed, 14 skipped. PostgreSQL 16 (isolated, system binaries): app, fleet, device pages, issues, recommendations, offboard, unifi, organizations, connectors, wired, wireless, deploy, updater, backups, ha passed. Profiling on 120 sites / 3,000 devices / 8.6M samples: /activity 24h 55.0 s → 0.30 s, 1h 3.2 s → 26 ms; /talkers 24h 8.1 s → 1.6 s; /inventory 499 → 182 ms; paged list 21 ms; prune batch 3.2 s → 13 ms. Sustained 4,000 devices × 3 sweeps with two dashboard sessions: 69–79 reports/s, p95 exchange 253 ms, paged list p50 174 ms, full inventory p50 1.05 s. Ruff and README mypy clean. Not run: real image build of the backup service, real Docker upgrade rollback (fake docker only).
- Next — The console still loads the full inventory; moving each page to `/inventory/devices` needs the attention filter and numeric sorts on the server. 168 h activity and 24 h talkers need rollup tables. Run `./stratumctl upgrade` once on a staging host before relying on it.
- Watch — stratumctl, install.sh, updater.py, system_backup.py, api.py (inventory and audit), poll.py (history worker), docs/fleet.md. Doctor fails on a world-readable .env; existing installs must `chmod 600 .env`. Console-updater backups (state volume) and stratumctl backups (./backups) are separate lists.

